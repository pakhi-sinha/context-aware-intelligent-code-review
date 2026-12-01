"""Conservative, deterministic correlation of existing Phase 2 findings.

Only findings and their embedded source identity/evidence are used. Exact
duplicate pairs require the same file revision, inclusive line range, a known
canonical operation fingerprint, compatible category family, and evidence
that identifies the same call site. Nearby lines and category alone never
establish duplication. Potential relationships are retained separately.

This module groups reports for review; it does not merge findings or decide
whether a vulnerability is present.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

from ..models import Finding, ValidationResult, normalize_file_path


_SUBPROCESS_TEST_IDS = {"B602"}
_PICKLE_TEST_IDS = {"B301"}
_SUBPROCESS_CALL = re.compile(r"\bsubprocess\.(run|Popen|call|check_call|check_output)\s*\(")
_PICKLE_CALL = re.compile(r"\b(?:c?pickle)\.(load|loads)\s*\(")
_SENSITIVE_NAME = re.compile(r"(?:password|passwd|secret|token|api[_]?key|access[_]?key|credential|private[_]?key)", re.I)


@dataclass(frozen=True, slots=True)
class _Operation:
    fingerprint: str | None
    family: str | None
    token: str | None
    call_location: tuple[int, int, int, int] | None
    complete: bool


def _category_family(category: str) -> str | None:
    normalized = " ".join(re.sub(r"[^a-z0-9]+", " ", category.casefold()).split())
    aliases = {
        "dynamic execution": "dynamic_execution",
        "code execution": "dynamic_execution",
        "command execution": "command_execution",
        "command injection": "command_execution",
        "shell execution": "command_execution",
        "unsafe deserialization": "deserialization",
        "pickle deserialization": "deserialization",
        "sensitive data handling": "sensitive_output",
        "secret handling": "sensitive_output",
        "sensitive data in logs": "sensitive_output",
        "sql injection": "injection",
        "sql security": "injection",
        "cryptography": "cryptography",
        "weak hash function": "cryptography",
    }
    return aliases.get(normalized)


def _operation_from_ast(finding: Finding, ast_data: Mapping[str, Any]) -> _Operation:
    rule_id = ast_data.get("rule_id") or finding.detector_metadata.get("rule_id")
    api = ast_data.get("qualified_api")
    api_text = api if isinstance(api, str) else ""
    rules = {
        "builtin_eval": ("python:eval", "dynamic_execution", "eval"),
        "builtin_exec": ("python:exec", "dynamic_execution", "exec"),
        "pillow_imagemath_eval": ("pillow:ImageMath.eval", "dynamic_execution", "ImageMath.eval"),
        "os_system": ("os:system", "command_execution", "os.system"),
        "pickle_deserialization": (None, "deserialization", None),
        "subprocess_shell_true": (None, "command_execution", None),
        "sensitive_value_output": (None, "sensitive_output", None),
    }
    if not isinstance(rule_id, str) or rule_id not in rules:
        return _Operation(None, _category_family(finding.category), None, _call_location(ast_data), False)

    fingerprint, family, token = rules[rule_id]
    if rule_id == "builtin_eval" and api_text != "builtins.eval":
        fingerprint = None
    elif rule_id == "builtin_exec" and api_text != "builtins.exec":
        fingerprint = None
    elif rule_id == "pillow_imagemath_eval" and api_text != "PIL.ImageMath.eval":
        fingerprint = None
    elif rule_id == "os_system" and api_text != "os.system":
        fingerprint = None
    elif rule_id == "subprocess_shell_true":
        method = api_text.rsplit(".", 1)[-1] if api_text else ""
        if api_text.startswith("subprocess.") and method in {"run", "Popen", "call", "check_call", "check_output"}:
            fingerprint = f"subprocess:{method}:shell_true"
            token = f"subprocess.{method}"
        else:
            fingerprint = None
    elif rule_id == "pickle_deserialization":
        method = api_text.rsplit(".", 1)[-1] if api_text else ""
        if api_text.startswith(("pickle.", "cPickle.")) and method in {"load", "loads"}:
            fingerprint = f"pickle:{method}"
            token = f"pickle.{method}"
        else:
            fingerprint = None
    elif rule_id == "sensitive_value_output":
        identifiers = ast_data.get("sensitive_identifiers", ())
        if isinstance(identifiers, Sequence) and not isinstance(identifiers, (str, bytes)):
            names = tuple(sorted(item.casefold() for item in identifiers if isinstance(item, str)))
        else:
            names = ()
        if (api_text == "builtins.print" or api_text.startswith(("logging.", "logger."))) and names:
            fingerprint = f"output:{api_text.casefold()}:{','.join(names)}"
            token = api_text.rsplit(".", 1)[-1]
        else:
            fingerprint = None
    if not fingerprint:
        return _Operation(None, family, token, _call_location(ast_data), False)
    return _Operation(fingerprint, family, token, _call_location(ast_data), True)


def _call_location(ast_data: Mapping[str, Any]) -> tuple[int, int, int, int] | None:
    location = ast_data.get("call_location")
    if not isinstance(location, Mapping):
        return None
    values = tuple(location.get(key) for key in ("start_line", "end_line", "start_column", "end_column"))
    if all(isinstance(value, int) and not isinstance(value, bool) for value in values):
        return values  # type: ignore[return-value]
    return None


def _operation(finding: Finding) -> _Operation:
    ast_data = finding.evidence.ast_evidence_dict()
    if ast_data:
        return _operation_from_ast(finding, ast_data)

    metadata = finding.detector_metadata
    detector_namespace, _, detector_rule = finding.detector_id.partition(":")
    title = finding.title.casefold()
    excerpt = finding.evidence.excerpt

    if detector_namespace == "baseline_pattern_rules":
        title_map = {
            "use of eval()": ("python:eval", "dynamic_execution", "eval"),
            "use of exec()": ("python:exec", "dynamic_execution", "exec"),
            "use of os.system()": ("os:system", "command_execution", "os.system"),
        }
        mapped = title_map.get(title)
        if mapped:
            return _Operation(*mapped, None, bool(excerpt.strip()))
        if title == "shell enabled in subprocess":
            match = _SUBPROCESS_CALL.search(excerpt)
            if match and re.search(r"\bshell\s*=\s*True\b", excerpt):
                method = match.group(1)
                return _Operation(f"subprocess:{method}:shell_true", "command_execution", f"subprocess.{method}", None, True)
        if title == "pickle deserialization":
            match = _PICKLE_CALL.search(excerpt)
            if match:
                method = match.group(1)
                return _Operation(f"pickle:{method}", "deserialization", f"pickle.{method}", None, True)
        if title == "possible sensitive data in logs":
            names = tuple(sorted({match.group(0).casefold() for match in _SENSITIVE_NAME.finditer(excerpt)}))
            if names and re.search(r"\bprint\s*\(", excerpt):
                return _Operation(f"output:builtins.print:{','.join(names)}", "sensitive_output", "print", None, True)

    if detector_namespace == "bandit":
        raw_test_id = metadata.get("test_id", detector_rule)
        test_id = raw_test_id.upper() if isinstance(raw_test_id, str) else ""
        if test_id == "B307":
            return _Operation("python:eval", "dynamic_execution", "eval", None, bool(excerpt.strip()))
        if test_id == "B102":
            return _Operation("python:exec", "dynamic_execution", "exec", None, bool(excerpt.strip()))
        if test_id in _SUBPROCESS_TEST_IDS:
            match = _SUBPROCESS_CALL.search(excerpt)
            if match and re.search(r"\bshell\s*=\s*True\b", excerpt):
                method = match.group(1)
                return _Operation(f"subprocess:{method}:shell_true", "command_execution", f"subprocess.{method}", None, True)
        if test_id in _PICKLE_TEST_IDS:
            match = _PICKLE_CALL.search(excerpt)
            if match:
                method = match.group(1)
                return _Operation(f"pickle:{method}", "deserialization", f"pickle.{method}", None, True)

    # Unknown detector rules are not assigned semantics from category alone.
    return _Operation(None, _category_family(finding.category), None, None, False)


def _source_identity(finding: Finding) -> tuple[str, str, str]:
    return (normalize_file_path(finding.file), finding.commit_sha, finding.source_hash)


def _detector_namespace(finding: Finding) -> str:
    return finding.detector_id.partition(":")[0]


def _ranges_overlap(left: Finding, right: Finding) -> bool:
    return left.start_line <= right.end_line and right.start_line <= left.end_line


def _category_compatible(left: Finding, right: Finding, left_op: _Operation, right_op: _Operation) -> bool:
    left_family = _category_family(left.category) or left_op.family
    right_family = _category_family(right.category) or right_op.family
    return left_family is None or right_family is None or left_family == right_family


def _token_count(excerpt: str, token: str | None) -> int:
    if not token:
        return 0
    return len(re.findall(r"(?<![\w.])" + re.escape(token) + r"\s*\(", excerpt))


def _callsite_relation(left: _Operation, right: _Operation, left_finding: Finding, right_finding: Finding) -> str:
    if left.call_location and right.call_location:
        a = left.call_location
        b = right.call_location
        same = a == b
        overlap = a[0] == b[0] and a[2] < b[3] and b[2] < a[3]
        return "same" if same else ("overlap" if overlap else "separate")
    excerpts_match = left_finding.evidence.excerpt.strip() == right_finding.evidence.excerpt.strip()
    token = left.token if left.token == right.token else None
    unique_call = excerpts_match and _token_count(left_finding.evidence.excerpt, token) == 1
    return "same" if unique_call else "unknown"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _plain_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain_json(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return [_plain_json(item) for item in value]
    return value


def _variant_signature(finding: Finding) -> str:
    """Fields excluded from finding_id that can change correlation semantics."""
    return _canonical_json({
        "evidence_detector_id": finding.evidence.detector_id,
        "ast_evidence": finding.evidence.ast_evidence_dict(),
        "detector_metadata": _plain_json(finding.detector_metadata),
    })


def _stable_id(prefix: str, relation_type: str, finding_ids: Sequence[str], identity: tuple[str, str, str]) -> str:
    payload = {"type": relation_type, "finding_ids": sorted(finding_ids), "source_identity": list(identity)}
    digest = hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def _assessment(value: ValidationResult | Mapping[str, Any] | None) -> dict[str, Any]:
    if value is None:
        return {"availability": "MISSING"}
    if isinstance(value, ValidationResult):
        return {
            "availability": "AVAILABLE",
            "status": value.status.value,
            "evidence_grade": value.evidence_grade.value,
            "recommended_decision": value.recommended_decision.value,
        }
    if not isinstance(value, Mapping):
        return {"availability": "INCOMPLETE"}
    status = value.get("status")
    grade = value.get("evidence_grade")
    decision = value.get("recommended_decision")
    if not all(isinstance(item, str) for item in (status, grade, decision)):
        return {"availability": "INCOMPLETE"}
    return {
        "availability": "AVAILABLE",
        "status": status,
        "evidence_grade": grade,
        "recommended_decision": decision,
    }


def _relationship(
    relation_type: str,
    left: Finding,
    right: Finding,
    reason: str,
    operations: tuple[_Operation, _Operation],
    validation_results: Mapping[str, ValidationResult | Mapping[str, Any]],
) -> dict[str, Any]:
    members = sorted((left.finding_id, right.finding_id))
    identity = _source_identity(left)
    return {
        "group_id": _stable_id("corr", relation_type, members, identity),
        "relationship_type": relation_type,
        "finding_ids": members,
        "source_identity": {"file": identity[0], "commit_sha": identity[1], "source_hash": identity[2]},
        "operation_fingerprints": sorted({item.fingerprint for item in operations if item.fingerprint}),
        "reason_codes": [reason],
        "assessments": {
            finding_id: _assessment(validation_results.get(finding_id))
            for finding_id in members
        },
    }


class FindingCorrelator:
    """Produce stable pairwise correlation groups without changing findings."""

    correlator_id = "deterministic_finding_correlator"

    def correlate(
        self,
        findings: Sequence[Finding],
        validation_results: Mapping[str, ValidationResult | Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if isinstance(findings, (str, bytes)) or not isinstance(findings, Sequence):
            raise TypeError("findings must be a sequence of Finding instances")
        if any(not isinstance(finding, Finding) for finding in findings):
            raise TypeError("findings must contain only Finding instances")
        if validation_results is not None and not isinstance(validation_results, Mapping):
            raise TypeError("validation_results must be a mapping or None")
        validation_results = validation_results or {}

        variants: dict[str, list[Finding]] = {}
        for finding in findings:
            variants.setdefault(finding.finding_id, []).append(finding)
        ordered = [
            sorted(items, key=_variant_signature)[0]
            for _, items in sorted(variants.items())
        ]
        ambiguous_ids = {
            finding_id
            for finding_id, items in variants.items()
            if len({_variant_signature(item) for item in items}) > 1
        }
        operations = {
            item.finding_id: (
                _Operation(None, _category_family(item.category), None, None, False)
                if item.finding_id in ambiguous_ids else _operation(item)
            )
            for item in ordered
        }
        exact: list[dict[str, Any]] = []
        potential: list[dict[str, Any]] = []
        pairs: list[tuple[Finding, Finding, str, tuple[_Operation, _Operation]]] = []

        for index, left in enumerate(ordered):
            for right in ordered[index + 1:]:
                if left.finding_id == right.finding_id:
                    continue
                if _source_identity(left) != _source_identity(right):
                    continue
                left_op, right_op = operations[left.finding_id], operations[right.finding_id]
                if not _ranges_overlap(left, right):
                    continue
                if not _category_compatible(left, right, left_op, right_op):
                    continue

                callsite = _callsite_relation(left_op, right_op, left, right)
                same_operation = left_op.fingerprint is not None and left_op.fingerprint == right_op.fingerprint
                exact_location = (left.start_line, left.end_line) == (right.start_line, right.end_line)
                detectors_differ = _detector_namespace(left) != _detector_namespace(right)
                if (
                    same_operation and exact_location and detectors_differ
                    and left_op.complete and right_op.complete and callsite == "same"
                ):
                    record = _relationship("EXACT_DUPLICATE", left, right, "SAME_SOURCE_OPERATION_LOCATION", (left_op, right_op), validation_results)
                    exact.append(record)
                    pairs.append((left, right, record["group_id"], (left_op, right_op)))
                    continue

                related_reason = None
                if same_operation:
                    if callsite == "separate":
                        continue
                    related_reason = "SAME_OPERATION_WITH_INCOMPLETE_OR_DIFFERENT_RANGE_EVIDENCE"
                elif (
                    left_op.fingerprint is not None and right_op.fingerprint is not None
                    and left_op.family == right_op.family and callsite in {"same", "overlap"}
                ):
                    related_reason = "OVERLAPPING_CALLSITE_WITH_DIFFERENT_OPERATION_IDENTITIES"
                elif (
                    (left_op.fingerprint is None) != (right_op.fingerprint is None)
                    and left_op.family == right_op.family and left_op.family is not None
                    and left.evidence.excerpt.strip()
                    and left.evidence.excerpt.strip() == right.evidence.excerpt.strip()
                    and callsite != "separate"
                ):
                    related_reason = "INCOMPLETE_OPERATION_EVIDENCE_AT_SHARED_SOURCE_EXCERPT"
                if related_reason:
                    record = _relationship("POTENTIALLY_RELATED", left, right, related_reason, (left_op, right_op), validation_results)
                    potential.append(record)
                    pairs.append((left, right, record["group_id"], (left_op, right_op)))

        exact.sort(key=lambda item: item["group_id"])
        potential.sort(key=lambda item: item["group_id"])
        disagreements = []
        for left, right, group_id, _ in pairs:
            left_assessment = _assessment(validation_results.get(left.finding_id))
            right_assessment = _assessment(validation_results.get(right.finding_id))
            if left_assessment["availability"] != "AVAILABLE" or right_assessment["availability"] != "AVAILABLE":
                continue
            fields = ("status", "evidence_grade", "recommended_decision")
            differences = {
                field: {left.finding_id: left_assessment[field], right.finding_id: right_assessment[field]}
                for field in fields if left_assessment[field] != right_assessment[field]
            }
            if differences:
                disagreement_id = _stable_id("dis", "ASSESSMENT_DISAGREEMENT", [left.finding_id, right.finding_id], _source_identity(left))
                disagreements.append({
                    "disagreement_id": disagreement_id,
                    "relationship_group_id": group_id,
                    "finding_ids": sorted((left.finding_id, right.finding_id)),
                    "differences": differences,
                    "interpretation": "Independent validation assessments differ; this does not establish which assessment is correct.",
                })
        disagreements.sort(key=lambda item: item["disagreement_id"])

        memberships: dict[str, list[dict[str, str]]] = {}
        for group in (*exact, *potential):
            for finding_id in group["finding_ids"]:
                memberships.setdefault(finding_id, []).append({
                    "group_id": group["group_id"],
                    "relationship_type": group["relationship_type"],
                })
        return {
            "schema_version": "1.0",
            "correlator_id": self.correlator_id,
            "exact_duplicate_groups": exact,
            "potential_relationships": potential,
            "assessment_disagreements": disagreements,
            "finding_relationships": {
                finding_id: sorted(relations, key=lambda item: (item["relationship_type"], item["group_id"]))
                for finding_id, relations in sorted(memberships.items())
            },
        }
