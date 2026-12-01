"""Independent execution and deterministic combination of baseline detectors."""

from __future__ import annotations

from dataclasses import dataclass
import math
import logging
from collections.abc import Mapping
import re
from typing import Sequence

from .detectors.bandit_adapter import BanditAdapter
from .detectors.baseline_adapter import BaselineRuleAdapter
from .detectors.ast_context import ASTContextDetector
from .detectors.java_context import JavaContextDetector
from .interfaces import Detector
from .interfaces import DecisionPolicy, Validator
from .llm.interface import LLMReviewer
from .detectors.llm_adapter import LLMReviewAdapter
from .logging_config import configure_logging
from .models import (
    AnalysisReport,
    Decision,
    Evidence,
    EvidenceGrade,
    Finding,
    SourceUnit,
    ValidationResult,
    ValidationStatus,
    _FrozenDict,
    _FrozenList,
    _freeze_json,
    _thaw_json,
    normalize_file_path,
)
from .policy import DecisionEngine
from .remediation import RemediationEngine
from .remediation.execution_validator import PatchExecutionValidator
from .reconciliation.finding_correlator import FindingCorrelator
from .validators.evidence_validator import EvidenceValidator


_POLICY_OUTCOMES = {"HUMAN_REVIEW", "CONFLICT_REVIEW", "UNSUPPORTED_EVIDENCE", "ABSTAIN"}
_POLICY_RELATIONSHIPS = {"EXACT_DUPLICATE", "POTENTIALLY_RELATED"}
_DISAGREEMENT_ID_PATTERN = re.compile(r"dis_[0-9a-f]{24}\Z")
_CORRELATION_ID_PATTERN = re.compile(r"corr_[0-9a-f]{24}\Z")
_DISAGREEMENT_VALUE_DOMAINS = {
    "status": {"SUPPORTED", "UNSUPPORTED", "INCONCLUSIVE"},
    "evidence_grade": {"STRONG", "PARTIAL", "WEAK", "NONE", "UNASSESSED"},
    "recommended_decision": {item.value for item in Decision},
}


def _component_identifier(component: object, attribute: str) -> str:
    """Return a JSON-safe identifier for diagnostics from injected components."""
    try:
        value = getattr(component, attribute, None)
    except Exception:
        value = None
    if isinstance(value, str) and value.strip():
        return value
    return type(component).__name__


def _exception_message(exc: Exception) -> str:
    try:
        message = str(exc)
    except Exception:
        message = f"<unprintable {type(exc).__name__}>"
    return message[:1000]


def _is_frozen_json(value: object) -> bool:
    """Check the recursively immutable JSON representation used by the models."""
    if value is None or type(value) in (str, bool, int):
        return True
    if type(value) is float:
        return math.isfinite(value)
    if type(value) is _FrozenDict:
        entries = value.entries
        if type(entries) is not tuple:
            return False
        keys = tuple(key for key, _ in entries if type(key) is str)
        return (
            len(keys) == len(entries)
            and len(set(keys)) == len(keys)
            and all(type(entry) is tuple and len(entry) == 2 and type(entry[0]) is str
                    and _is_frozen_json(entry[1]) for entry in entries)
            and keys == tuple(sorted(keys))
        )
    if type(value) is _FrozenList:
        return type(value.items) is tuple and all(_is_frozen_json(item) for item in value.items)
    return False


def _validate_finding_output(source_unit: SourceUnit, finding: Finding) -> None:
    """Revalidate a detector candidate without modifying the supplied object."""
    if not isinstance(finding, Finding):
        raise TypeError("detector result contains a non-Finding value")
    for name in ("start_line", "end_line"):
        value = getattr(finding, name)
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"finding {name} must be an integer")
    source_line_count = len(source_unit.source.splitlines())
    if not 1 <= finding.start_line <= finding.end_line <= source_line_count:
        raise ValueError(
            f"detector finding has invalid line range "
            f"{finding.start_line}-{finding.end_line} for {source_line_count} source lines"
        )
    if not isinstance(finding.file, str):
        raise TypeError("finding file must be a string")
    if normalize_file_path(finding.file) != normalize_file_path(source_unit.file):
        raise ValueError("detector finding file does not match source unit")
    if finding.commit_sha != source_unit.commit_sha or finding.source_hash != source_unit.source_hash:
        raise ValueError("detector finding source identity does not match source unit")
    evidence = finding.evidence
    if not isinstance(evidence, Evidence):
        raise TypeError("finding evidence must be an Evidence instance")
    if not isinstance(evidence.ast_evidence, Mapping) or not _is_frozen_json(evidence.ast_evidence):
        raise TypeError("finding AST evidence must be recursively immutable JSON metadata")
    if not isinstance(finding.detector_metadata, Mapping) or not _is_frozen_json(finding.detector_metadata):
        raise TypeError("finding detector metadata must be recursively immutable JSON metadata")
    if not isinstance(evidence.validation_reasons, tuple) or any(
        not isinstance(item, str) for item in evidence.validation_reasons
    ):
        raise TypeError("finding evidence validation_reasons must be an immutable string tuple")

    # Reconstructing temporary model instances exercises the complete constructor
    # contracts and recomputes the stable finding ID without touching the original.
    checked_evidence = Evidence(
        evidence.start_line,
        evidence.end_line,
        evidence.excerpt,
        evidence.detector_id,
        _thaw_json(evidence.ast_evidence),
        evidence.validation_reasons,
    )

    def reconstruct(file: str) -> Finding:
        return Finding(
            file=file,
            commit_sha=finding.commit_sha,
            source_hash=finding.source_hash,
            start_line=finding.start_line,
            end_line=finding.end_line,
            category=finding.category,
            title=finding.title,
            evidence=checked_evidence,
            severity=finding.severity,
            detector_id=finding.detector_id,
            decision=finding.decision,
            decision_reason=finding.decision_reason,
            evidence_grade=finding.evidence_grade,
            detector_metadata=_thaw_json(finding.detector_metadata),
            calibrated_probability=finding.calibrated_probability,
        )
    checked = reconstruct(finding.file)
    if finding.finding_id != checked.finding_id and finding.file != source_unit.file:
        # Existing path identity accepts normalized equivalents. If the path
        # was normalized after immutable construction, verify against the
        # report's canonical source spelling as well.
        checked = reconstruct(source_unit.file)
    if finding.finding_id != checked.finding_id:
        raise ValueError("finding_id does not match the finding's stable identity fields")
    # Exercise report serialization while still inside detector failure isolation.
    AnalysisReport(source_unit=source_unit, findings=(finding,)).to_json()


def _validation_result_record(result: object) -> dict[str, object]:
    """Validate and normalize the complete ValidationResult contract."""
    if not isinstance(result, ValidationResult):
        raise TypeError("validator result must be a ValidationResult instance")
    if not isinstance(result.status, ValidationStatus):
        raise TypeError("validation result status must be a ValidationStatus value")
    if not isinstance(result.evidence_grade, EvidenceGrade):
        raise TypeError("validation result evidence_grade must be an EvidenceGrade value")
    if not isinstance(result.recommended_decision, Decision):
        raise TypeError("validation result recommended_decision must be a Decision value")
    details: dict[str, list[str]] = {}
    for name in ("supporting_observations", "missing_evidence", "validation_reasons"):
        values = getattr(result, name)
        if not isinstance(values, tuple) or any(not isinstance(item, str) for item in values):
            raise TypeError(f"validation result {name} must be an immutable string tuple")
        details[name] = list(values)
    record: dict[str, object] = {
        "status": result.status.value,
        "evidence_grade": result.evidence_grade.value,
        **details,
        "recommended_decision": result.recommended_decision.value,
    }
    _freeze_json(record, _path="validation_result")
    return record


def _isolated_patch_eligibility(
    source_unit: SourceUnit,
    proposal: Mapping[str, object],
    findings: Sequence[Finding],
    metadata: Mapping[str, object],
    *,
    validation_enabled: bool,
    policy_enabled: bool,
) -> tuple[bool, str]:
    """Recheck remediation authorization before any dynamic test execution."""
    if proposal.get("status") != "PATCH_SYNTAX_VALIDATED":
        return False, "PATCH_NOT_STATICALLY_VALIDATED"
    if not validation_enabled or not policy_enabled:
        return False, "VALIDATION_AND_POLICY_PREREQUISITES_REQUIRED"
    if proposal.get("rule_id") != "builtin_eval":
        return False, "PATCH_FAMILY_NOT_APPROVED_FOR_EXECUTION_VALIDATION"
    patch = proposal.get("patch")
    if not isinstance(patch, Mapping) or patch.get("transformation_rule") != "builtin_eval_literal":
        return False, "PATCH_TRANSFORMATION_NOT_APPROVED"
    source_identity = proposal.get("source_identity")
    if (not isinstance(source_identity, Mapping)
            or source_identity.get("source_hash") != source_unit.source_hash
            or source_identity.get("commit_sha") != source_unit.commit_sha
            or not isinstance(source_identity.get("file"), str)
            or normalize_file_path(source_identity["file"]) != normalize_file_path(source_unit.file)
            or patch.get("original_source_hash") != source_unit.source_hash
            or patch.get("proposed_source_hash") == source_unit.source_hash
            or patch.get("commit_sha") != source_unit.commit_sha
            or not isinstance(patch.get("file"), str)
            or normalize_file_path(patch["file"]) != normalize_file_path(source_unit.file)):
        return False, "SOURCE_IDENTITY_MISMATCH"
    finding_ids = proposal.get("finding_ids")
    if (not isinstance(finding_ids, Sequence) or isinstance(finding_ids, (str, bytes))
            or not finding_ids or any(not isinstance(item, str) or not item for item in finding_ids)
            or len(set(finding_ids)) != len(finding_ids)):
        return False, "FINDING_MEMBERSHIP_INVALID"
    if proposal.get("finding_id") not in finding_ids:
        return False, "PROPOSAL_PRIMARY_FINDING_MISMATCH"
    finding_by_id = {item.finding_id: item for item in findings}
    validations = metadata.get("validation_results")
    policy = metadata.get("decision_policy")
    if not isinstance(validations, Mapping) or not isinstance(policy, Mapping) or policy.get("status") == "ERROR":
        return False, "VALIDATION_OR_POLICY_RESULT_MISSING"
    decisions = policy.get("decisions")
    if not isinstance(decisions, Mapping):
        return False, "POLICY_DECISIONS_MISSING"
    for finding_id in finding_ids:
        finding = finding_by_id.get(finding_id)
        validation = validations.get(finding_id)
        decision = decisions.get(finding_id)
        if finding is None:
            return False, "FINDING_PROVENANCE_MISMATCH"
        if (not isinstance(validation, Mapping) or validation.get("status") != "SUPPORTED"
                or validation.get("evidence_grade") != "STRONG"
                or validation.get("recommended_decision") != Decision.REPORT.value):
            return False, "STRONG_SUPPORTED_VALIDATION_REQUIRED"
        if (not isinstance(decision, Mapping) or decision.get("outcome") != "HUMAN_REVIEW"
                or decision.get("recommended_decision") != Decision.REPORT.value
                or decision.get("finding_id") != finding_id
                or decision.get("policy_version") != proposal.get("policy_version")):
            return False, "HUMAN_REVIEW_POLICY_AUTHORIZATION_REQUIRED"
    reconciliation = metadata.get("finding_reconciliation")
    if isinstance(reconciliation, Mapping):
        if reconciliation.get("status") == "ERROR":
            return False, "RECONCILIATION_ERROR_BLOCKS_PATCH_VALIDATION"
        disagreements = reconciliation.get("assessment_disagreements", ())
        if isinstance(disagreements, Sequence) and not isinstance(disagreements, (str, bytes)):
            for item in disagreements:
                if isinstance(item, Mapping):
                    members = item.get("finding_ids", ())
                    if isinstance(members, Sequence) and not isinstance(members, (str, bytes)) and set(members) & set(finding_ids):
                        return False, "RECONCILIATION_DISAGREEMENT_BLOCKS_PATCH_VALIDATION"
    reasons = proposal.get("reason_codes", ())
    if isinstance(reasons, Sequence) and not isinstance(reasons, (str, bytes)):
        if any(isinstance(item, str) and ("INCOMPLETE" in item or "DISAGREEMENT" in item or "CONFLICT" in item)
               for item in reasons):
            return False, "REMEDIATION_BLOCKER_PRESENT"
    return True, ""


def _validate_policy_output(
    result: Mapping[str, object],
    *,
    finding_ids: set[str],
    configured_version: object,
) -> None:
    """Validate the versioned policy result against the findings being reported."""
    schema_version = result.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip():
        raise ValueError("decision policy output must contain a non-empty schema_version")
    if not isinstance(configured_version, str) or not configured_version.strip():
        raise ValueError("configured decision policy must expose a non-empty policy_version")
    version = result.get("policy_version")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("decision policy output must contain a non-empty policy_version")
    if version != configured_version:
        raise ValueError("decision policy output policy_version does not match the configured policy")

    decisions = result.get("decisions")
    if not isinstance(decisions, Mapping):
        raise TypeError("decision policy output must contain a decisions mapping")
    keys = set(decisions)
    if any(not isinstance(key, str) for key in keys):
        raise TypeError("decision policy decision keys must be finding ID strings")
    missing = finding_ids - keys
    unknown = keys - finding_ids
    if missing:
        raise ValueError("decision policy output is missing finding IDs: " + ", ".join(sorted(missing)))
    if unknown:
        raise ValueError("decision policy output contains unknown finding IDs: " + ", ".join(sorted(unknown)))

    expected_recommendations = {
        "HUMAN_REVIEW": "REPORT",
        "CONFLICT_REVIEW": "ABSTAIN",
        "UNSUPPORTED_EVIDENCE": "REJECT",
        "ABSTAIN": "ABSTAIN",
    }
    valid_statuses = {"SUPPORTED", "UNSUPPORTED", "INCONCLUSIVE", "MISSING"}
    valid_grades = {"STRONG", "PARTIAL", "WEAK", "NONE", "UNASSESSED"}
    for finding_id in sorted(finding_ids):
        record = decisions[finding_id]
        if not isinstance(record, Mapping):
            raise TypeError(f"policy decision for {finding_id} must be a mapping")
        if record.get("finding_id") != finding_id:
            raise ValueError(f"policy decision key and finding_id disagree for {finding_id}")
        if record.get("policy_version") != version:
            raise ValueError(f"policy decision for {finding_id} has a mismatched policy_version")
        outcome = record.get("outcome")
        if not isinstance(outcome, str) or outcome not in _POLICY_OUTCOMES:
            raise ValueError(f"policy decision for {finding_id} has an invalid outcome")
        recommendation = record.get("recommended_decision")
        if not isinstance(recommendation, str) or recommendation not in {item.value for item in Decision}:
            raise ValueError(f"policy decision for {finding_id} has an invalid recommendation")
        if recommendation != expected_recommendations[outcome]:
            raise ValueError(f"policy decision for {finding_id} has an outcome/recommendation mismatch")
        if not isinstance(record.get("validation_status"), str) or record["validation_status"] not in valid_statuses:
            raise ValueError(f"policy decision for {finding_id} has an invalid validation_status")
        if not isinstance(record.get("evidence_grade"), str) or record["evidence_grade"] not in valid_grades:
            raise ValueError(f"policy decision for {finding_id} has an invalid evidence_grade")
        if not isinstance(record.get("explanation"), str) or not record["explanation"].strip():
            raise ValueError(f"policy decision for {finding_id} requires an explanation")
        for field_name in ("reason_codes", "missing_evidence", "validation_reasons", "supporting_observations", "review_unit_members"):
            values = record.get(field_name)
            if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
                raise ValueError(f"policy decision for {finding_id} requires a string-list {field_name}")
        if not record["reason_codes"] or any(not item.strip() for item in record["reason_codes"]):
            raise ValueError(f"policy decision for {finding_id} requires non-empty reason codes")
        if outcome == "CONFLICT_REVIEW" and (
            not record.get("disagreement_references")
            or "RELATED_ASSESSMENTS_DISAGREE" not in record["reason_codes"]
        ):
            raise ValueError(f"conflict review for {finding_id} requires a complete disagreement reference")
        if record.get("review_unit_id") != "finding_" + finding_id and not (
            isinstance(record.get("review_unit_id"), str) and record["review_unit_id"].startswith("review_")
        ):
            raise ValueError(f"policy decision for {finding_id} has an invalid review_unit_id")
        if finding_id not in record["review_unit_members"]:
            raise ValueError(f"policy decision for {finding_id} is absent from its review unit")
        for field_name in ("correlation_references", "disagreement_references"):
            references = record.get(field_name)
            if not isinstance(references, list):
                raise ValueError(f"policy decision for {finding_id} requires a list of {field_name}")
            for reference in references:
                if not isinstance(reference, Mapping):
                    raise TypeError(f"policy decision {field_name} entries must be mappings")
        for reference in record["correlation_references"]:
            if not isinstance(reference.get("group_id"), str) or reference.get("relationship_type") not in _POLICY_RELATIONSHIPS:
                raise ValueError(f"policy decision for {finding_id} has an invalid correlation reference")
        seen_disagreement_ids: set[str] = set()
        seen_disagreement_groups: set[str] = set()
        correlation_group_ids = {
            reference["group_id"] for reference in record["correlation_references"]
            if isinstance(reference.get("group_id"), str)
        }
        for reference in record["disagreement_references"]:
            disagreement_id = reference.get("disagreement_id")
            relationship_group_id = reference.get("relationship_group_id")
            conflicting_fields = reference.get("conflicting_fields")
            differences = reference.get("differences")
            if (
                not isinstance(disagreement_id, str)
                or not _DISAGREEMENT_ID_PATTERN.fullmatch(disagreement_id)
                or disagreement_id in seen_disagreement_ids
                or not isinstance(relationship_group_id, str)
                or not _CORRELATION_ID_PATTERN.fullmatch(relationship_group_id)
                or relationship_group_id not in correlation_group_ids
                or relationship_group_id in seen_disagreement_groups
                or not isinstance(conflicting_fields, list)
                or not conflicting_fields
                or any(not isinstance(item, str) or item not in _DISAGREEMENT_VALUE_DOMAINS for item in conflicting_fields)
                or len(conflicting_fields) != len(set(conflicting_fields))
                or not isinstance(differences, Mapping)
                or set(differences) != set(conflicting_fields)
            ):
                raise ValueError(f"policy decision for {finding_id} has an invalid disagreement reference")
            seen_disagreement_ids.add(disagreement_id)
            seen_disagreement_groups.add(relationship_group_id)
            for field_name, field_differences in differences.items():
                if (
                    not isinstance(field_differences, Mapping)
                    or len(field_differences) != 2
                    or finding_id not in field_differences
                    or any(not isinstance(member, str) or not member.strip() for member in field_differences)
                    or any(not isinstance(value, str) or value not in _DISAGREEMENT_VALUE_DOMAINS[field_name]
                           for value in field_differences.values())
                    or len(set(field_differences.values())) != 2
                ):
                    raise ValueError(f"policy decision for {finding_id} has invalid differences for {field_name}")


@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    """Detector settings.

    ``bandit_timeout_seconds`` configures the default BanditAdapter. An
    explicitly injected BanditAdapter keeps its constructor-configured timeout.
    """

    run_custom_analyzer: bool = True
    run_bandit: bool = True
    run_ast_context: bool = False
    run_java_context: bool = False
    bandit_timeout_seconds: int = 15
    run_id: str = ""
    run_evidence_validation: bool = False
    run_finding_reconciliation: bool = False
    run_decision_policy: bool = False
    run_remediation: bool = False
    run_llm_review: bool = False
    llm_context: str = ""
    run_isolated_patch_validation: bool = False

    def __post_init__(self) -> None:
        if not all(isinstance(value, bool) for value in (
            self.run_custom_analyzer, self.run_bandit, self.run_ast_context, self.run_java_context,
        )):
            raise TypeError("detector options must be booleans")
        if isinstance(self.bandit_timeout_seconds, bool) or not isinstance(self.bandit_timeout_seconds, int):
            raise TypeError("bandit_timeout_seconds must be an integer")
        if self.bandit_timeout_seconds <= 0:
            raise ValueError("bandit_timeout_seconds must be positive")
        if not isinstance(self.run_id, str):
            raise TypeError("run_id must be a string")
        if not isinstance(self.run_evidence_validation, bool):
            raise TypeError("run_evidence_validation must be a boolean")
        if not isinstance(self.run_finding_reconciliation, bool):
            raise TypeError("run_finding_reconciliation must be a boolean")
        if not isinstance(self.run_decision_policy, bool):
            raise TypeError("run_decision_policy must be a boolean")
        if not isinstance(self.run_remediation, bool):
            raise TypeError("run_remediation must be a boolean")
        if not isinstance(self.run_llm_review, bool):
            raise TypeError("run_llm_review must be a boolean")
        if not isinstance(self.llm_context, str):
            raise TypeError("llm_context must be a string")
        if not isinstance(self.run_isolated_patch_validation, bool):
            raise TypeError("run_isolated_patch_validation must be a boolean")


class AnalysisOrchestrator:
    def __init__(
        self,
        *,
        custom_detector: Detector | None = None,
        bandit_detector: Detector | None = None,
        ast_detector: Detector | None = None,
        java_detector: Detector | None = None,
        logger: logging.Logger | None = None,
        validator: Validator | None = None,
        finding_correlator: FindingCorrelator | None = None,
        decision_engine: DecisionPolicy | None = None,
        remediation_engine: RemediationEngine | None = None,
        llm_reviewer: LLMReviewer | None = None,
        patch_execution_validator: PatchExecutionValidator | None = None,
    ) -> None:
        self.custom_detector = custom_detector if custom_detector is not None else BaselineRuleAdapter()
        self._bandit_detector_injected = bandit_detector is not None
        self.bandit_detector = bandit_detector if bandit_detector is not None else BanditAdapter()
        self.ast_detector = ast_detector if ast_detector is not None else ASTContextDetector()
        self.java_detector = java_detector if java_detector is not None else JavaContextDetector()
        self.llm_reviewer = llm_reviewer
        self.validator = validator if validator is not None else EvidenceValidator()
        self.finding_correlator = finding_correlator if finding_correlator is not None else FindingCorrelator()
        self.decision_engine = decision_engine if decision_engine is not None else DecisionEngine()
        self.remediation_engine = remediation_engine if remediation_engine is not None else RemediationEngine()
        self.patch_execution_validator = patch_execution_validator or PatchExecutionValidator()
        self.logger = logger or configure_logging()

    def analyze(self, source_unit: SourceUnit, options: AnalysisOptions | None = None) -> AnalysisReport:
        options = options or AnalysisOptions()
        if not isinstance(source_unit, SourceUnit):
            raise TypeError("source_unit must be a SourceUnit instance")

        requested: list[tuple[str, Detector]] = []
        language = source_unit.language.casefold()
        java_input = language == "java"
        python_input = language == "python"
        if python_input:
            if options.run_custom_analyzer:
                requested.append(("baseline_pattern_rules", self.custom_detector))
            if options.run_bandit:
                requested.append(("bandit", self._bandit_for_timeout(options.bandit_timeout_seconds)))
            if options.run_ast_context:
                requested.append(("ast_context", self.ast_detector))
            if options.run_java_context:
                # A Java parser must not be used as a Python stage.
                pass
        elif java_input:
            if options.run_custom_analyzer:
                # Explicit unsupported-stage records are created below; never
                # treat a language-gated empty detector result as a pass.
                pass
            if options.run_bandit:
                pass
            if options.run_ast_context:
                pass
            if options.run_java_context:
                requested.append(("java_context", self.java_detector))
        else:
            # Unknown language input is not routed through any language parser.
            pass
        if options.run_llm_review:
            requested.append((
                "llm_review",
                LLMReviewAdapter(reviewer=self.llm_reviewer, context=options.llm_context),
            ))

        all_findings: list[Finding] = []
        succeeded: list[str] = []
        failures: list[dict[str, str]] = []
        for detector_id, detector in requested:
            try:
                results = detector.detect(source_unit)
                if isinstance(results, (str, bytes)) or not isinstance(results, Sequence):
                    raise TypeError("detector result must be a sequence of Finding instances")
                detector_had_failures = False
                for finding in results:
                    try:
                        _validate_finding_output(source_unit, finding)
                        all_findings.append(finding)
                    except Exception as exc:
                        detector_had_failures = True
                        failure = {
                            "detector_id": detector_id,
                            "error_type": type(exc).__name__,
                            "message": _exception_message(exc),
                        }
                        provider_error = getattr(exc, "provider_error", None)
                        if detector_id == "llm_review" and isinstance(provider_error, Mapping):
                            failure["provider_error"] = _thaw_json(_freeze_json(provider_error, _path="provider_error"))
                        failures.append(failure)
                        self.logger.error(
                            "Detector returned an invalid finding",
                            extra={"detector_id": detector_id, "stage": "detection",
                                   "error_type": type(exc).__name__},
                            exc_info=True,
                        )
                if not detector_had_failures:
                    succeeded.append(detector_id)
                self.logger.info("Detector completed", extra={"detector_id": detector_id, "stage": "detection"})
            except Exception as exc:  # detector failures are isolated by design
                failure = {
                    "detector_id": detector_id,
                    "error_type": type(exc).__name__,
                    "message": _exception_message(exc),
                }
                provider_error = getattr(exc, "provider_error", None)
                if detector_id == "llm_review" and isinstance(provider_error, Mapping):
                    failure["provider_error"] = _thaw_json(_freeze_json(provider_error, _path="provider_error"))
                failures.append(failure)
                self.logger.error(
                    "Detector failed",
                    extra={"detector_id": detector_id, "stage": "detection", "error_type": type(exc).__name__},
                    exc_info=True,
                )

        all_findings.sort(key=lambda finding: (finding.finding_id, finding.detector_id))
        metadata = {
            "detectors_requested": [detector_id for detector_id, _ in requested],
            "detectors_succeeded": succeeded,
            "detector_failures": failures,
            "scope": "annotated source-file unit; not whole-repository analysis",
        }
        if java_input:
            detector_failures_by_id = {failure["detector_id"] for failure in failures}
            metadata["language_stage_support"] = {
                "language": "Java",
                "parser": "javalang Java 8 grammar",
                "stages": {
                    "baseline_pattern_rules": "UNSUPPORTED_LANGUAGE",
                    "bandit": "UNSUPPORTED_LANGUAGE",
                    "python_ast_context": "UNSUPPORTED_LANGUAGE",
                    "java_context": (
                        "ERROR" if "java_context" in detector_failures_by_id
                        else "COMPLETED" if "java_context" in succeeded
                        else "DISABLED"
                    ),
                    "llm_review": (
                        "ERROR" if "llm_review" in detector_failures_by_id
                        else "COMPLETED" if "llm_review" in succeeded
                        else "DISABLED"
                    ),
                    "evidence_validation": "ENABLED" if options.run_evidence_validation else "DISABLED",
                    "finding_reconciliation": "ENABLED" if options.run_finding_reconciliation else "DISABLED",
                    "decision_policy": "ENABLED" if options.run_decision_policy else "DISABLED",
                    "remediation": "GUIDANCE_ONLY" if options.run_remediation else "DISABLED",
                    "isolated_patch_validation": (
                        "UNSUPPORTED_LANGUAGE" if options.run_isolated_patch_validation else "DISABLED"
                    ),
                },
            }
        elif python_input and options.run_java_context:
            metadata["language_stage_support"] = {
                "language": "Python",
                "stages": {"java_context": "UNSUPPORTED_LANGUAGE"},
            }
        elif not (python_input or java_input):
            metadata["language_stage_support"] = {
                "language": source_unit.language,
                "stages": {"all_language_specific_detectors": "UNSUPPORTED_LANGUAGE"},
            }
        validation_results: dict[str, dict[str, object]] = {}
        if options.run_evidence_validation:
            validation_failures: list[dict[str, str]] = []
            for finding in all_findings:
                try:
                    result = self.validator.validate(source_unit, finding)
                    validation_results[finding.finding_id] = _validation_result_record(result)
                except Exception as exc:  # each candidate validation is isolated
                    validation_failures.append({
                        "finding_id": finding.finding_id,
                        "validator_id": _component_identifier(self.validator, "validator_id"),
                        "error_type": type(exc).__name__,
                        "message": _exception_message(exc),
                    })
                    self.logger.error(
                        "Finding validation failed",
                        extra={"finding_id": finding.finding_id, "stage": "validation",
                               "error_type": type(exc).__name__},
                        exc_info=True,
                    )
            metadata["validation_results"] = validation_results
            metadata["validation_failures"] = validation_failures
        if options.run_finding_reconciliation:
            try:
                relationships = self.finding_correlator.correlate(
                    tuple(all_findings),
                    validation_results=validation_results if options.run_evidence_validation else None,
                )
                if not isinstance(relationships, Mapping):
                    raise TypeError("finding correlator result must be a JSON-compatible mapping")
                # Match AnalysisReport's strict metadata contract before placing
                # extension output outside this exception-isolation boundary.
                _freeze_json(relationships, _path="finding_reconciliation")
                metadata["finding_reconciliation"] = relationships
            except Exception as exc:  # reconciliation cannot discard findings or validation data
                metadata["finding_reconciliation"] = {
                    "status": "ERROR",
                    "correlator_id": _component_identifier(self.finding_correlator, "correlator_id"),
                    "error_type": type(exc).__name__,
                    "message": _exception_message(exc),
                }
                self.logger.error(
                    "Finding reconciliation failed",
                    extra={"stage": "reconciliation", "error_type": type(exc).__name__},
                    exc_info=True,
                )
        if options.run_decision_policy:
            try:
                policy_result = self.decision_engine.evaluate(
                    tuple(all_findings),
                    validation_results=validation_results if options.run_evidence_validation else None,
                    reconciliation=(
                        metadata.get("finding_reconciliation")
                        if options.run_finding_reconciliation
                        and isinstance(metadata.get("finding_reconciliation"), Mapping)
                        and metadata["finding_reconciliation"].get("status") != "ERROR"
                        else None
                    ),
                )
                if not isinstance(policy_result, Mapping):
                    raise TypeError("decision policy result must be a JSON-compatible mapping")
                _freeze_json(policy_result, _path="decision_policy")
                _validate_policy_output(
                    policy_result,
                    finding_ids={finding.finding_id for finding in all_findings},
                    configured_version=getattr(self.decision_engine, "policy_version", None),
                )
                metadata["decision_policy"] = policy_result
            except Exception as exc:  # policy errors cannot erase prior report stages
                policy_version = _component_identifier(self.decision_engine, "policy_version")
                metadata["decision_policy"] = {
                    "status": "ERROR",
                    "policy_id": policy_version,
                    "error_type": type(exc).__name__,
                    "message": _exception_message(exc),
                }
                self.logger.error(
                    "Decision policy failed",
                    extra={"stage": "decision_policy", "error_type": type(exc).__name__},
                    exc_info=True,
                )
        if options.run_remediation:
            try:
                remediation = self.remediation_engine.propose(
                    source_unit,
                    tuple(all_findings),
                    validation_results=validation_results if options.run_evidence_validation else None,
                    reconciliation=(
                        metadata.get("finding_reconciliation")
                        if options.run_finding_reconciliation
                        and isinstance(metadata.get("finding_reconciliation"), Mapping)
                        else None
                    ),
                    policy_result=(
                        metadata.get("decision_policy")
                        if options.run_decision_policy
                        and isinstance(metadata.get("decision_policy"), Mapping)
                        and metadata["decision_policy"].get("status") != "ERROR"
                        else None
                    ),
                )
                if not isinstance(remediation, Mapping):
                    raise TypeError("remediation result must be a JSON-compatible mapping")
                _freeze_json(remediation, _path="remediation")
                metadata["remediation"] = remediation
            except Exception as exc:  # remediation must not erase prior analysis stages
                metadata["remediation"] = {
                    "status": "ERROR",
                    "engine_id": _component_identifier(self.remediation_engine, "engine_id"),
                    "error_type": type(exc).__name__,
                    "message": _exception_message(exc),
                }
                self.logger.error(
                    "Remediation failed",
                    extra={"stage": "remediation", "error_type": type(exc).__name__},
                    exc_info=True,
                )
        if options.run_isolated_patch_validation:
            try:
                remediation = metadata.get("remediation")
                if java_input:
                    metadata["patch_execution_validation"] = {
                        "status": "SKIPPED", "validator_id": _component_identifier(
                            self.patch_execution_validator, "validator_id"),
                        "reason": "JAVA_REMEDIATION_IS_GUIDANCE_ONLY", "results": {},
                    }
                elif not options.run_remediation:
                    metadata["patch_execution_validation"] = {
                        "status": "SKIPPED", "validator_id": _component_identifier(
                            self.patch_execution_validator, "validator_id"),
                        "reason": "REMEDIATION_STAGE_DISABLED", "results": {},
                    }
                elif not isinstance(remediation, Mapping) or remediation.get("status") == "ERROR":
                    metadata["patch_execution_validation"] = {
                        "status": "SKIPPED", "validator_id": _component_identifier(
                            self.patch_execution_validator, "validator_id"),
                        "reason": "REMEDIATION_STAGE_UNAVAILABLE", "results": {},
                    }
                else:
                    results: dict[str, object] = {}
                    for proposal in remediation.get("proposals", ()):
                        if not isinstance(proposal, Mapping):
                            raise TypeError("remediation proposals must be mappings")
                        proposal_id = proposal.get("proposal_id")
                        if not isinstance(proposal_id, str) or not proposal_id.strip():
                            raise ValueError("remediation proposal requires a proposal_id")
                        eligible, gate_reason = _isolated_patch_eligibility(
                            source_unit, proposal, all_findings, metadata,
                            validation_enabled=options.run_evidence_validation,
                            policy_enabled=options.run_decision_policy,
                        )
                        if not eligible:
                            results[proposal_id] = {
                                "status": "SKIPPED", "proposal_id": proposal_id,
                                "patch_id": (proposal.get("patch") or {}).get("patch_id", ""),
                                "reason": gate_reason,
                            }
                            continue
                        try:
                            result = self.patch_execution_validator.validate(source_unit, proposal)
                            if not hasattr(result, "to_dict"):
                                raise TypeError("patch execution validator must return a structured result")
                            record = result.to_dict()
                            if not isinstance(record, Mapping):
                                raise TypeError("patch execution validator result must be a mapping")
                            _freeze_json(record, _path="patch_execution_validation")
                            results[proposal_id] = record
                        except Exception as exc:
                            results[proposal_id] = {
                                "status": "ERROR", "proposal_id": proposal_id,
                                "patch_id": (proposal.get("patch") or {}).get("patch_id", ""),
                                "reason": "PATCH_EXECUTION_VALIDATOR_FAILED",
                                "error_type": type(exc).__name__,
                            }
                    statuses = [value.get("status") for value in results.values() if isinstance(value, Mapping)]
                    if not statuses or all(value == "SKIPPED" for value in statuses):
                        overall = "SKIPPED"
                    elif "ERROR" in statuses:
                        overall = "ERROR"
                    elif "FAILED" in statuses:
                        overall = "FAILED"
                    elif "SKIPPED" in statuses:
                        overall = "SKIPPED"
                    else:
                        overall = "PASSED"
                    metadata["patch_execution_validation"] = {
                        "status": overall,
                        "validator_id": _component_identifier(self.patch_execution_validator, "validator_id"),
                        "results": results,
                    }
                _freeze_json(metadata["patch_execution_validation"], _path="patch_execution_validation")
            except Exception as exc:  # isolated validation cannot remove proposals or prior stages
                metadata["patch_execution_validation"] = {
                    "status": "ERROR", "validator_id": _component_identifier(
                        self.patch_execution_validator, "validator_id"),
                    "error_type": type(exc).__name__, "message": _exception_message(exc), "results": {},
                }
                self.logger.error(
                    "Isolated patch validation failed",
                    extra={"stage": "patch_execution_validation", "error_type": type(exc).__name__},
                    exc_info=True,
                )
        return AnalysisReport(
            source_unit=source_unit,
            findings=tuple(all_findings),
            run_id=options.run_id,
            metadata=metadata,
        )

    def _bandit_for_timeout(self, timeout_seconds: int) -> Detector:
        if self._bandit_detector_injected:
            return self.bandit_detector
        if isinstance(self.bandit_detector, BanditAdapter):
            if self.bandit_detector.timeout_seconds == timeout_seconds:
                return self.bandit_detector
            return BanditAdapter(timeout_seconds=timeout_seconds)
        return self.bandit_detector
