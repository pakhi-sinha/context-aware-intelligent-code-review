"""Immutable JSON-compatible remediation contracts."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from collections.abc import Mapping
from typing import Any

from ..models import _freeze_json, _thaw_json


def _digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class PatchValidationResult:
    status: str
    syntax_check: bool | None
    patch_applicability: bool
    source_identity_verified: bool
    invariant_checks: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in {"SYNTAX_VALIDATED", "REJECTED", "MANUAL_REVIEW_REQUIRED"}:
            raise ValueError("invalid patch validation status")
        if self.syntax_check is not None and not isinstance(self.syntax_check, bool):
            raise TypeError("syntax_check must be bool or None")
        for name in ("patch_applicability", "source_identity_verified"):
            if not isinstance(getattr(self, name), bool):
                raise TypeError(f"{name} must be a boolean")
        for name in ("invariant_checks", "reasons"):
            value = tuple(getattr(self, name))
            if any(not isinstance(item, str) for item in value):
                raise TypeError(f"{name} must contain strings")
            object.__setattr__(self, name, value)

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "syntax_check": self.syntax_check,
                "patch_applicability": self.patch_applicability,
                "source_identity_verified": self.source_identity_verified,
                "invariant_checks": list(self.invariant_checks), "reasons": list(self.reasons)}


@dataclass(frozen=True, slots=True)
class PatchExecutionValidationResult:
    """Machine-readable checks for an eligible in-memory patch proposal."""

    status: str
    proposal_id: str
    patch_id: str
    source_identity_verified: bool
    original_checks: Mapping[str, Any]
    patched_checks: Mapping[str, Any]
    dynamic_tests: Mapping[str, Any]
    sandbox: Mapping[str, Any]
    security_regressions: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in {"PASSED", "FAILED", "SKIPPED", "ERROR"}:
            raise ValueError("invalid isolated patch validation status")
        for name in ("proposal_id", "patch_id"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.source_identity_verified, bool):
            raise TypeError("source_identity_verified must be a boolean")
        for name in ("original_checks", "patched_checks", "dynamic_tests", "sandbox"):
            if not isinstance(getattr(self, name), Mapping):
                raise TypeError(f"{name} must be a JSON-compatible mapping")
            object.__setattr__(self, name, _freeze_json(getattr(self, name), _path=name))
        for name in ("security_regressions", "reasons"):
            value = tuple(getattr(self, name))
            if any(not isinstance(item, str) for item in value):
                raise TypeError(f"{name} must contain strings")
            object.__setattr__(self, name, value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "proposal_id": self.proposal_id,
            "patch_id": self.patch_id,
            "source_identity_verified": self.source_identity_verified,
            "original_checks": _thaw_json(self.original_checks),
            "patched_checks": _thaw_json(self.patched_checks),
            "dynamic_tests": _thaw_json(self.dynamic_tests),
            "sandbox": _thaw_json(self.sandbox),
            "security_regressions": list(self.security_regressions),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True, slots=True)
class PatchProposal:
    original_source_hash: str
    proposed_source_hash: str
    unified_diff: str
    start_line: int
    end_line: int
    transformation_rule: str
    provenance: str
    patch_id: str
    start_offset: int
    end_offset: int
    expected_text: str
    replacement_text: str
    file: str
    commit_sha: str

    def __post_init__(self) -> None:
        for name in ("original_source_hash", "proposed_source_hash", "unified_diff", "transformation_rule",
                     "provenance", "patch_id", "expected_text", "replacement_text", "file", "commit_sha"):
            if not isinstance(getattr(self, name), str):
                raise TypeError(f"{name} must be a string")
        for name in ("start_line", "end_line", "start_offset", "end_offset"):
            if isinstance(getattr(self, name), bool) or not isinstance(getattr(self, name), int):
                raise TypeError(f"{name} must be an integer")
        if self.start_line < 1 or self.end_line < self.start_line or self.start_offset < 0 or self.end_offset < self.start_offset:
            raise ValueError("invalid patch location")
        if not self.patch_id.startswith("patch_"):
            raise ValueError("patch_id must use the patch_ prefix")

    def to_dict(self) -> dict[str, Any]:
        return {"original_source_hash": self.original_source_hash,
                "proposed_source_hash": self.proposed_source_hash, "unified_diff": self.unified_diff,
                "line_range": {"start": self.start_line, "end": self.end_line},
                "transformation_rule": self.transformation_rule, "provenance": self.provenance,
                "patch_id": self.patch_id, "start_offset": self.start_offset,
                "end_offset": self.end_offset, "expected_text": self.expected_text,
                "replacement_text": self.replacement_text, "file": self.file,
                "commit_sha": self.commit_sha}


@dataclass(frozen=True, slots=True)
class RemediationProposal:
    proposal_id: str
    finding_id: str
    finding_ids: tuple[str, ...]
    file: str
    commit_sha: str
    source_hash: str
    policy_version: str
    outcome_reference: str
    rule_id: str
    detector_id: str
    status: str
    explanation: str
    safer_approach: str
    assumptions: tuple[str, ...]
    preconditions: tuple[str, ...]
    patch: PatchProposal | None = None
    patch_validation: PatchValidationResult | None = None
    correlation_references: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    declared_finding_ids: tuple[str, ...] = ()
    unresolved_finding_ids: tuple[str, ...] = ()
    declared_member_values: tuple[Any, ...] = ()
    unresolved_member_values: tuple[Any, ...] = ()
    canonical_group_id: str | None = None

    def __post_init__(self) -> None:
        for name in ("proposal_id", "finding_id", "file", "commit_sha", "source_hash", "policy_version",
                     "outcome_reference", "rule_id", "detector_id", "status", "explanation", "safer_approach"):
            if not isinstance(getattr(self, name), str):
                raise TypeError(f"{name} must be a string")
        for name in ("finding_ids", "assumptions", "preconditions", "correlation_references", "reason_codes",
                     "declared_finding_ids", "unresolved_finding_ids"):
            value = tuple(getattr(self, name))
            if any(not isinstance(item, str) for item in value):
                raise TypeError(f"{name} must contain strings")
            object.__setattr__(self, name, value)
        if not isinstance(self.declared_member_values, tuple):
            object.__setattr__(self, "declared_member_values", tuple(self.declared_member_values))
        object.__setattr__(self, "declared_member_values", tuple(
            _freeze_json(item, _path="declared_member_values") for item in self.declared_member_values
        ))
        if not isinstance(self.unresolved_member_values, tuple):
            object.__setattr__(self, "unresolved_member_values", tuple(self.unresolved_member_values))
        object.__setattr__(self, "unresolved_member_values", tuple(
            _freeze_json(item, _path="unresolved_member_values") for item in self.unresolved_member_values
        ))
        if self.canonical_group_id is not None and not isinstance(self.canonical_group_id, str):
            raise TypeError("canonical_group_id must be a string or None")
        if self.patch is not None and not isinstance(self.patch, PatchProposal):
            raise TypeError("patch must be a PatchProposal or None")
        if self.patch_validation is not None and not isinstance(self.patch_validation, PatchValidationResult):
            raise TypeError("patch_validation must be a PatchValidationResult or None")

    def to_dict(self) -> dict[str, Any]:
        return {"proposal_id": self.proposal_id, "finding_id": self.finding_id,
                "finding_ids": list(self.finding_ids), "source_identity": {"file": self.file,
                "commit_sha": self.commit_sha, "source_hash": self.source_hash},
                "policy_version": self.policy_version, "outcome_reference": self.outcome_reference,
                "rule_id": self.rule_id, "detector_id": self.detector_id, "status": self.status,
                "explanation": self.explanation, "safer_approach": self.safer_approach,
                "assumptions": list(self.assumptions), "preconditions": list(self.preconditions),
                "patch": self.patch.to_dict() if self.patch else None,
                "patch_validation": self.patch_validation.to_dict() if self.patch_validation else None,
                "correlation_references": list(self.correlation_references),
                "reason_codes": list(self.reason_codes),
                "declared_finding_ids": list(self.declared_finding_ids),
                "unresolved_finding_ids": list(self.unresolved_finding_ids),
                "declared_member_values": [_thaw_json(item) for item in self.declared_member_values],
                "unresolved_member_values": [_thaw_json(item) for item in self.unresolved_member_values],
                "canonical_group_id": self.canonical_group_id}


def stable_id(prefix: str, value: Any) -> str:
    return f"{prefix}_{_digest(value)[:24]}"


def freeze_metadata(value: Any) -> Any:
    """Validate extension output using the shared strict JSON contract."""
    return _thaw_json(_freeze_json(value, _path="remediation"))
