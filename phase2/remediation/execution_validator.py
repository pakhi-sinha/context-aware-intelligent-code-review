"""Static and sandboxed validation of eligible, in-memory patch proposals."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Mapping
import hashlib
import re
from typing import Any, Callable

from analyzer import analyze as analyze_custom
from bandit_runner import BanditScannerError, scan_with_bandit

from ..models import SourceUnit
from .docker_sandbox import DockerSandboxRunner
from .models import PatchExecutionValidationResult, PatchProposal
from .patch_validator import PatchValidator


class PatchExecutionValidator:
    """Re-check patch integrity, syntax, static security, and isolated tests.

    Dynamic tests are run only by a verified local Docker engine using a
    digest-pinned image. Missing isolation is explicitly SKIPPED; there is no
    host-execution fallback.
    """

    validator_id = "isolated_patch_execution_validator"

    def __init__(
        self,
        *,
        patch_validator: PatchValidator | None = None,
        sandbox: DockerSandboxRunner | None = None,
        bandit_scanner: Callable[..., Any] | None = None,
        custom_scanner: Callable[..., Any] | None = None,
    ) -> None:
        self.patch_validator = patch_validator or PatchValidator()
        self.sandbox = sandbox or DockerSandboxRunner()
        self.bandit_scanner = bandit_scanner or scan_with_bandit
        self.custom_scanner = custom_scanner or analyze_custom

    def validate(self, source_unit: SourceUnit, proposal: Mapping[str, Any]) -> PatchExecutionValidationResult:
        if not isinstance(source_unit, SourceUnit):
            raise TypeError("source_unit must be a SourceUnit")
        if not isinstance(proposal, Mapping):
            raise TypeError("proposal must be a mapping")
        proposal_id = proposal.get("proposal_id")
        patch_record = proposal.get("patch")
        if not isinstance(proposal_id, str) or not proposal_id.strip():
            raise ValueError("proposal requires a non-empty proposal_id")
        if not isinstance(patch_record, Mapping):
            raise ValueError("proposal does not contain a patch")
        patch_id = patch_record.get("patch_id")
        if not isinstance(patch_id, str) or not patch_id.strip():
            raise ValueError("patch requires a non-empty patch_id")

        patch = _patch_from_record(patch_record)
        integrity, proposed_source = self.patch_validator.validate(source_unit, patch)
        if integrity.status != "SYNTAX_VALIDATED" or proposed_source is None:
            return PatchExecutionValidationResult(
                "FAILED", proposal_id, patch_id, integrity.source_identity_verified,
                {"syntax": _syntax_status(source_unit.source, source_unit.file)},
                {"syntax": "FAILED"},
                {"status": "SKIPPED", "reason": "PATCH_INTEGRITY_CHECK_FAILED"},
                {"status": "SKIPPED", "available": False, "reason": "PATCH_INTEGRITY_CHECK_FAILED"},
                reasons=tuple(integrity.reasons or ("PATCH_INTEGRITY_CHECK_FAILED",)),
            )

        original_syntax = _syntax_status(source_unit.source, source_unit.file)
        patched_syntax = _syntax_status(proposed_source, source_unit.file)
        original_security = self._security_checks(source_unit)
        patched_unit = SourceUnit(proposed_source, source_unit.file, source_unit.commit_sha,
                                  language=source_unit.language, split=source_unit.split)
        patched_security = self._security_checks(patched_unit)
        regressions = _security_regressions(original_security, patched_security)

        dynamic = self._dynamic_tests(source_unit, proposed_source)
        sandbox_record = dynamic.pop("sandbox", {"status": "SKIPPED", "available": False})
        reasons: list[str] = []
        if patched_syntax == "FAILED":
            reasons.append("PATCHED_SOURCE_SYNTAX_FAILED")
        if patched_security["custom_rules"]["status"] == "ERROR" or patched_security["bandit"]["status"] == "ERROR":
            reasons.append("PATCHED_SECURITY_SCAN_ERROR")
        if dynamic.get("patched", {}).get("status") == "FAILED":
            reasons.append("PATCHED_TESTS_FAILED_OR_TIMED_OUT")
        if dynamic.get("status") == "ERROR":
            reasons.append("DYNAMIC_VALIDATION_ERROR")
        reasons.extend(regressions)

        if (patched_syntax == "FAILED" or regressions
                or dynamic.get("patched", {}).get("status") == "FAILED"):
            status = "FAILED"
        elif ("ERROR" in {original_syntax, patched_syntax}
              or any(check.get("status") == "ERROR" for checks in (original_security, patched_security)
                     for check in (checks["custom_rules"], checks["bandit"]))
              or dynamic.get("status") == "ERROR"):
            status = "ERROR"
        elif (dynamic.get("status") == "SKIPPED"
              or any(check.get("status") == "SKIPPED" for checks in (original_security, patched_security)
                     for check in (checks["custom_rules"], checks["bandit"]))):
            status = "SKIPPED"
        else:
            status = "PASSED"
        return PatchExecutionValidationResult(
            status, proposal_id, patch_id, True,
            {"syntax": original_syntax, **original_security},
            {"syntax": patched_syntax, **patched_security},
            dynamic, sandbox_record,
            security_regressions=tuple(sorted(regressions)),
            reasons=tuple(sorted(set(reasons))),
        )

    def _security_checks(self, source_unit: SourceUnit) -> dict[str, Any]:
        try:
            custom, _notes = self.custom_scanner(source_unit.source, source_unit.language, "")
            custom_results = [_legacy_finding(item, "custom") for item in custom]
            custom_check = {"status": "PASSED", "finding_count": len(custom_results), "findings": custom_results}
        except Exception as exc:
            custom_check = {"status": "ERROR", "finding_count": 0,
                            "reason": f"CUSTOM_SCANNER_{type(exc).__name__}"}
        try:
            bandit = self.bandit_scanner(source_unit.source)
            bandit_results = [_legacy_finding(item, "bandit") for item in bandit]
            bandit_check = {"status": "PASSED", "finding_count": len(bandit_results), "findings": bandit_results}
        except BanditScannerError as exc:
            status = "SKIPPED" if "Could not start Bandit" in str(exc) else "ERROR"
            bandit_check = {"status": status, "finding_count": 0,
                            "reason": "BANDIT_UNAVAILABLE" if status == "SKIPPED" else "BANDIT_SCAN_FAILED"}
        except Exception as exc:
            bandit_check = {"status": "ERROR", "finding_count": 0,
                            "reason": f"BANDIT_SCANNER_{type(exc).__name__}"}
        return {"custom_rules": custom_check, "bandit": bandit_check}

    def _dynamic_tests(self, source_unit: SourceUnit, proposed_source: str) -> dict[str, Any]:
        try:
            availability = self.sandbox.availability()
        except Exception as exc:
            return {"status": "ERROR", "sandbox": {"status": "ERROR", "available": False,
                    "reason": f"SANDBOX_PREFLIGHT_{type(exc).__name__}"},
                    "original": {"status": "SKIPPED", "tests_run": 0},
                    "patched": {"status": "SKIPPED", "tests_run": 0}}
        if not isinstance(availability, Mapping) or not isinstance(availability.get("available"), bool):
            return {"status": "ERROR", "sandbox": {"status": "ERROR", "available": False,
                    "reason": "SANDBOX_PREFLIGHT_MALFORMED"},
                    "original": {"status": "SKIPPED", "tests_run": 0},
                    "patched": {"status": "SKIPPED", "tests_run": 0}}
        if not availability["available"]:
            reason = str(availability.get("reason", "SANDBOX_UNAVAILABLE"))
            return {"status": "SKIPPED", "sandbox": dict(availability),
                    "original": {"status": "SKIPPED", "tests_run": 0, "reason": reason},
                    "patched": {"status": "SKIPPED", "tests_run": 0, "reason": reason}}
        filename = source_unit.file.replace("\\", "/").rsplit("/", 1)[-1]
        if not filename.casefold().startswith("test") or not filename.casefold().endswith(".py"):
            return {"status": "SKIPPED", "sandbox": dict(availability),
                    "original": {"status": "SKIPPED", "tests_run": 0, "reason": "NO_TEST_MODULE_IN_SOURCE_UNIT"},
                    "patched": {"status": "SKIPPED", "tests_run": 0, "reason": "NO_TEST_MODULE_IN_SOURCE_UNIT"}}
        try:
            original = self.sandbox.run_unittest(source_unit.source, filename)
            patched = self.sandbox.run_unittest(proposed_source, filename)
        except Exception as exc:
            return {"status": "ERROR", "sandbox": dict(availability),
                    "original": {"status": "ERROR", "tests_run": 0, "reason": f"SANDBOX_RUN_{type(exc).__name__}"},
                    "patched": {"status": "ERROR", "tests_run": 0, "reason": f"SANDBOX_RUN_{type(exc).__name__}"}}
        for item in (original, patched):
            if not isinstance(item, Mapping) or item.get("status") not in {"PASSED", "FAILED", "SKIPPED", "ERROR"}:
                return {"status": "ERROR", "sandbox": dict(availability),
                        "original": {"status": "ERROR", "tests_run": 0, "reason": "SANDBOX_RESULT_MALFORMED"},
                        "patched": {"status": "ERROR", "tests_run": 0, "reason": "SANDBOX_RESULT_MALFORMED"}}
        status = "ERROR" if "ERROR" in (original["status"], patched["status"]) else (
            "FAILED" if "FAILED" in (original["status"], patched["status"]) else (
                "SKIPPED" if "SKIPPED" in (original["status"], patched["status"]) else "PASSED"
            )
        )
        return {"status": status, "sandbox": dict(availability),
                "original": dict(original), "patched": dict(patched)}


def _patch_from_record(record: Mapping[str, Any]) -> PatchProposal:
    line_range = record.get("line_range")
    if not isinstance(line_range, Mapping):
        raise ValueError("patch requires a line_range mapping")
    required = (
        "original_source_hash", "proposed_source_hash", "unified_diff", "transformation_rule",
        "provenance", "patch_id", "start_offset", "end_offset", "expected_text",
        "replacement_text", "file", "commit_sha",
    )
    missing = [name for name in required if name not in record]
    if missing:
        raise ValueError("patch is missing integrity fields: " + ", ".join(missing))
    return PatchProposal(
        original_source_hash=record["original_source_hash"],
        proposed_source_hash=record["proposed_source_hash"],
        unified_diff=record["unified_diff"],
        start_line=line_range.get("start"),
        end_line=line_range.get("end"),
        transformation_rule=record["transformation_rule"],
        provenance=record["provenance"],
        patch_id=record["patch_id"],
        start_offset=record["start_offset"],
        end_offset=record["end_offset"],
        expected_text=record["expected_text"],
        replacement_text=record["replacement_text"],
        file=record["file"],
        commit_sha=record["commit_sha"],
    )


def _syntax_status(source: str, filename: str) -> str:
    try:
        ast.parse(source, filename=filename, mode="exec")
        return "PASSED"
    except (SyntaxError, ValueError, TypeError):
        return "FAILED"


def _legacy_finding(item: Any, scanner: str) -> dict[str, Any]:
    return {
        "scanner": scanner,
        "line": int(getattr(item, "line", 1)),
        "category": str(getattr(item, "category", "")),
        "title": str(getattr(item, "title", "")),
        "severity": str(getattr(item, "severity", "")),
        "test_id": str(getattr(item, "test_id", "")),
    }


def _security_regressions(original: Mapping[str, Any], patched: Mapping[str, Any]) -> list[str]:
    regressions: list[str] = []
    for scanner in ("custom_rules", "bandit"):
        old = original[scanner]
        new = patched[scanner]
        if old["status"] != "PASSED" or new["status"] != "PASSED":
            continue
        fingerprint = lambda record: (record["category"], record["title"], record["test_id"])
        old_counts = Counter(fingerprint(item) for item in old["findings"])
        new_counts = Counter(fingerprint(item) for item in new["findings"])
        for key, count in sorted(new_counts.items()):
            if count > old_counts.get(key, 0):
                regressions.append(f"NEW_{scanner.upper()}_FINDING:{key[0]}:{key[1]}:{key[2]}")
    return regressions
