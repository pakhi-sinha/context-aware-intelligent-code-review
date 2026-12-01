"""Immutable, serializable data contracts for Phase 2.

These models describe findings and decisions; they do not implement detection or
claim that a finding is semantically correct.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import math
import posixpath
from collections.abc import Mapping, Sequence
from typing import Any

SCHEMA_VERSION = "1.0"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True, slots=True)
class _FrozenDict(Mapping[str, Any]):
    """Immutable mapping wrapper that remains distinguishable from a list."""

    entries: tuple[tuple[str, Any], ...]

    def __getitem__(self, key: str) -> Any:
        for item_key, value in self.entries:
            if item_key == key:
                return value
        raise KeyError(key)

    def __iter__(self):
        return (key for key, _ in self.entries)

    def __len__(self) -> int:
        return len(self.entries)


@dataclass(frozen=True, slots=True)
class _FrozenList(Sequence[Any]):
    items: tuple[Any, ...]

    def __getitem__(self, index):
        return self.items[index]

    def __len__(self) -> int:
        return len(self.items)


def _freeze_json(value: Any, *, _path: str = "value") -> Any:
    """Copy strictly JSON-compatible values into recursively immutable wrappers."""
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{_path} contains a non-finite float")
        return value
    if isinstance(value, Mapping):
        frozen_items = []
        for key, child in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{_path} dictionary keys must be strings")
            frozen_items.append((key, _freeze_json(child, _path=f"{_path}.{key}")))
        return _FrozenDict(tuple(sorted(frozen_items, key=lambda item: item[0])))
    if isinstance(value, list):
        return _FrozenList(tuple(_freeze_json(child, _path=f"{_path}[{index}]") for index, child in enumerate(value)))
    raise TypeError(f"{_path} must contain only JSON values; got {type(value).__name__}")


def _thaw_json(value: Any) -> Any:
    if isinstance(value, _FrozenDict):
        return {key: _thaw_json(item) for key, item in value.entries}
    if isinstance(value, _FrozenList):
        return [_thaw_json(item) for item in value.items]
    return value


def _string_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"{field_name} must be a sequence of strings")
    result = tuple(value)
    if any(not isinstance(item, str) for item in result):
        raise TypeError(f"{field_name} must contain only strings")
    return result


@dataclass(frozen=True, slots=True)
class SourceUnit:
    source: str
    file: str
    commit_sha: str
    language: str = "Python"
    split: str | None = None
    source_hash: str = field(init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.source, str):
            raise TypeError("source must be text")
        for name in ("file", "commit_sha", "language"):
            if not isinstance(getattr(self, name), str):
                raise TypeError(f"{name} must be a string")
        if self.split is not None and not isinstance(self.split, str):
            raise TypeError("split must be a string or None")
        if not self.file.strip():
            raise ValueError("file must be a non-empty path")
        if not self.commit_sha.strip():
            raise ValueError("commit_sha must be non-empty")
        object.__setattr__(self, "source_hash", hashlib.sha256(self.source.encode("utf-8")).hexdigest())


@dataclass(frozen=True, slots=True)
class Evidence:
    start_line: int
    end_line: int
    excerpt: str
    detector_id: str
    ast_evidence: Mapping[str, Any] = field(default_factory=dict)
    validation_reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in ("start_line", "end_line"):
            if isinstance(getattr(self, name), bool) or not isinstance(getattr(self, name), int):
                raise TypeError(f"{name} must be an integer")
        if not isinstance(self.excerpt, str):
            raise TypeError("excerpt must be a string")
        _validate_identifier(self.detector_id, "detector_id")
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ValueError("Evidence requires a valid inclusive line range")
        if not isinstance(self.ast_evidence, Mapping):
            raise TypeError("ast_evidence must be a mapping")
        object.__setattr__(self, "ast_evidence", _freeze_json(self.ast_evidence, _path="ast_evidence"))
        object.__setattr__(self, "validation_reasons", _string_tuple(self.validation_reasons, "validation_reasons"))

    def ast_evidence_dict(self) -> dict[str, Any]:
        return _thaw_json(self.ast_evidence)


def _validate_identifier(value: Any, field_name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip():
        raise ValueError(f"{field_name} must be non-empty")


class Decision(str, Enum):
    REPORT = "REPORT"
    REJECT = "REJECT"
    ABSTAIN = "ABSTAIN"


class EvidenceGrade(str, Enum):
    STRONG = "STRONG"
    PARTIAL = "PARTIAL"
    WEAK = "WEAK"
    NONE = "NONE"
    UNASSESSED = "UNASSESSED"


def normalize_file_path(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/"))


@dataclass(frozen=True, slots=True)
class Finding:
    file: str
    commit_sha: str
    source_hash: str
    start_line: int
    end_line: int
    category: str
    title: str
    evidence: Evidence
    severity: str = "unknown"
    detector_id: str = "unknown"
    decision: Decision = Decision.ABSTAIN
    decision_reason: str = "Not yet validated"
    evidence_grade: EvidenceGrade = EvidenceGrade.UNASSESSED
    detector_metadata: Mapping[str, Any] = field(default_factory=dict)
    calibrated_probability: float | None = None
    finding_id: str = field(init=False)

    def __post_init__(self) -> None:
        for name in ("file", "commit_sha", "source_hash", "category", "title", "severity", "decision_reason"):
            if not isinstance(getattr(self, name), str):
                raise TypeError(f"{name} must be a string")
        _validate_identifier(self.detector_id, "detector_id")
        if not isinstance(self.evidence, Evidence):
            raise TypeError("evidence must be an Evidence instance")
        if not isinstance(self.decision, Decision):
            raise TypeError("decision must be a Decision value")
        if not isinstance(self.evidence_grade, EvidenceGrade):
            raise TypeError("evidence_grade must be an EvidenceGrade value")
        if not isinstance(self.detector_metadata, Mapping):
            raise TypeError("detector_metadata must be a mapping")
        object.__setattr__(self, "detector_metadata", _freeze_json(self.detector_metadata, _path="detector_metadata"))
        if self.calibrated_probability is not None:
            if isinstance(self.calibrated_probability, bool) or not isinstance(self.calibrated_probability, (int, float)):
                raise TypeError("calibrated_probability must be a finite number or None")
            if not math.isfinite(self.calibrated_probability):
                raise ValueError("calibrated_probability must be finite")
            if not 0.0 <= self.calibrated_probability <= 1.0:
                raise ValueError("calibrated_probability must be between 0 and 1")
        for name in ("start_line", "end_line"):
            if isinstance(getattr(self, name), bool) or not isinstance(getattr(self, name), int):
                raise TypeError(f"{name} must be an integer")
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ValueError("Finding requires a valid inclusive line range")
        if (self.evidence.start_line, self.evidence.end_line) != (self.start_line, self.end_line):
            raise ValueError("Finding and evidence line ranges must agree")
        for name in ("file", "commit_sha", "source_hash"):
            _validate_identifier(getattr(self, name), name)
        identity = {
            "file": self.file.replace("\\", "/"), "commit_sha": self.commit_sha,
            "source_hash": self.source_hash, "start_line": self.start_line,
            "end_line": self.end_line, "category": self.category,
            "title": self.title, "detector_id": self.detector_id,
            "evidence": self.evidence.excerpt,
        }
        digest = hashlib.sha256(_canonical_json(identity).encode("utf-8")).hexdigest()[:24]
        object.__setattr__(self, "finding_id", f"f_{digest}")


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    source_unit: SourceUnit
    findings: tuple[Finding, ...] = ()
    run_id: str = ""
    engine_version: str = "2.1-contracts"
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.source_unit, SourceUnit):
            raise TypeError("source_unit must be a SourceUnit instance")
        if isinstance(self.findings, (str, bytes)) or not isinstance(self.findings, Sequence):
            raise TypeError("findings must be a sequence of Finding instances")
        findings = tuple(self.findings)
        if any(not isinstance(finding, Finding) for finding in findings):
            raise TypeError("findings must contain only Finding instances")
        object.__setattr__(self, "findings", findings)
        if not isinstance(self.run_id, str) or not isinstance(self.engine_version, str):
            raise TypeError("run_id and engine_version must be strings")
        if not isinstance(self.metadata, Mapping):
            raise TypeError("metadata must be a string-keyed mapping")
        for finding in findings:
            if normalize_file_path(finding.file) != normalize_file_path(self.source_unit.file):
                raise ValueError(f"Finding {finding.finding_id} file does not match its SourceUnit file")
            if finding.commit_sha != self.source_unit.commit_sha:
                raise ValueError(f"Finding {finding.finding_id} commit_sha does not match its SourceUnit")
            if finding.source_hash != self.source_unit.source_hash:
                raise ValueError(f"Finding {finding.finding_id} source_hash does not match its SourceUnit")
        object.__setattr__(self, "metadata", _freeze_json(self.metadata, _path="metadata"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "engine_version": self.engine_version,
            "run_id": self.run_id,
            "source": {
                "file": self.source_unit.file,
                "commit_sha": self.source_unit.commit_sha,
                "source_hash": self.source_unit.source_hash,
                "language": self.source_unit.language,
                "split": self.source_unit.split,
                "line_count": len(self.source_unit.source.splitlines()),
            },
            "findings": [_finding_dict(f) for f in sorted(self.findings, key=lambda x: x.finding_id)],
            "metadata": _thaw_json(self.metadata),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "finding_id": finding.finding_id,
        "file": finding.file,
        "commit_sha": finding.commit_sha,
        "source_hash": finding.source_hash,
        "line_range": {"start": finding.start_line, "end": finding.end_line},
        "category": finding.category,
        "title": finding.title,
        "severity": finding.severity,
        "detector_provenance": {"detector_id": finding.detector_id, "evidence_detector_id": finding.evidence.detector_id},
        "evidence": {
            "excerpt": finding.evidence.excerpt,
            "ast": _thaw_json(finding.evidence.ast_evidence),
            "validation_reasons": list(finding.evidence.validation_reasons),
        },
        "decision": finding.decision.value,
        "decision_reason": finding.decision_reason,
        "evidence_grade": finding.evidence_grade.value,
        "detector_metadata": _thaw_json(finding.detector_metadata),
        # This is a reserved optional measurement field. None means no calibration claim.
        "calibrated_probability": finding.calibrated_probability,
    }


class ValidationStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True, slots=True)
class ValidationResult:
    status: ValidationStatus
    evidence_grade: EvidenceGrade
    supporting_observations: tuple[str, ...] = ()
    missing_evidence: tuple[str, ...] = ()
    validation_reasons: tuple[str, ...] = ()
    recommended_decision: Decision = Decision.ABSTAIN

    def __post_init__(self) -> None:
        if not isinstance(self.status, ValidationStatus):
            raise TypeError("status must be a ValidationStatus value")
        if not isinstance(self.evidence_grade, EvidenceGrade):
            raise TypeError("evidence_grade must be an EvidenceGrade value")
        if not isinstance(self.recommended_decision, Decision):
            raise TypeError("recommended_decision must be a Decision value")
        for name in ("supporting_observations", "missing_evidence", "validation_reasons"):
            object.__setattr__(self, name, _string_tuple(getattr(self, name), name))
