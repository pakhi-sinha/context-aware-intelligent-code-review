"""Deterministic source-evidence checks for Phase 2 findings.

This validator confirms source correspondence and, for AST findings, the
reported syntax-level construct. It does not prove exploitability, trust flow,
runtime reachability, or security impact.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
import re
from typing import Any

from ..detectors.ast_context import ASTContextDetector, ASTDetectorError
from ..detectors.java_context import JavaContextDetector, JavaDetectorError
from ..interfaces import Validator
from ..models import (
    Decision,
    EvidenceGrade,
    Finding,
    SourceUnit,
    ValidationResult,
    ValidationStatus,
    normalize_file_path,
)


_SENSITIVE_NAME = re.compile(
    r"(?:password|passwd|secret|token|api[_]?key|access[_]?key|credential|private[_]?key)",
    re.IGNORECASE,
)
_AST_DETECTOR_PREFIX = "ast_context:"
def _plain(value: Any) -> Any:
    """Copy the contract's frozen JSON containers into ordinary JSON containers."""
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return [_plain(item) for item in value]
    return value


def _result(
    status: ValidationStatus,
    grade: EvidenceGrade,
    *,
    supporting: Sequence[str] = (),
    missing: Sequence[str] = (),
    reasons: Sequence[str] = (),
    decision: Decision = Decision.ABSTAIN,
) -> ValidationResult:
    return ValidationResult(
        status=status,
        evidence_grade=grade,
        supporting_observations=tuple(supporting),
        missing_evidence=tuple(missing),
        validation_reasons=tuple(reasons),
        recommended_decision=decision,
    )


class EvidenceValidator(Validator):
    """Validate source identity, location and supported AST rule evidence."""

    validator_id = "deterministic_source_evidence"

    def validate(self, source_unit: SourceUnit, finding: Finding) -> ValidationResult:
        if not isinstance(source_unit, SourceUnit):
            raise TypeError("source_unit must be a SourceUnit instance")
        if not isinstance(finding, Finding):
            raise TypeError("finding must be a Finding instance")

        identity_errors = []
        if normalize_file_path(finding.file) != normalize_file_path(source_unit.file):
            identity_errors.append("Finding file does not match the SourceUnit file.")
        if finding.commit_sha != source_unit.commit_sha:
            identity_errors.append("Finding commit SHA does not match the SourceUnit.")
        if finding.source_hash != source_unit.source_hash:
            identity_errors.append("Finding source hash does not match the SourceUnit.")
        if identity_errors:
            return _result(
                ValidationStatus.UNSUPPORTED,
                EvidenceGrade.NONE,
                reasons=identity_errors,
                missing=("A matching source identity is required for validation.",),
                decision=Decision.REJECT,
            )

        lines = source_unit.source.splitlines()
        if not 1 <= finding.start_line <= finding.end_line <= len(lines):
            return _result(
                ValidationStatus.UNSUPPORTED,
                EvidenceGrade.NONE,
                reasons=("Finding line range is outside the supplied source unit.",),
                missing=("A valid source line range is required.",),
                decision=Decision.REJECT,
            )

        actual_excerpt = "\n".join(lines[finding.start_line - 1:finding.end_line]).strip()
        supplied_excerpt = finding.evidence.excerpt.strip()
        if not supplied_excerpt:
            return _result(
                ValidationStatus.INCONCLUSIVE,
                EvidenceGrade.WEAK,
                reasons=("Finding contains no source excerpt to compare.",),
                missing=("A source excerpt corresponding to the finding location is required.",),
            )
        if supplied_excerpt != actual_excerpt:
            if supplied_excerpt in actual_excerpt:
                return _result(
                    ValidationStatus.INCONCLUSIVE,
                    EvidenceGrade.PARTIAL,
                    supporting=("Supplied excerpt appears within the reported source lines.",),
                    missing=("The evidence excerpt does not cover the complete reported line range.",),
                    reasons=("Excerpt correspondence is partial.",),
                )
            return _result(
                ValidationStatus.UNSUPPORTED,
                EvidenceGrade.NONE,
                reasons=("Finding excerpt contradicts the source at the reported line range.",),
                missing=("Source-matching evidence is required.",),
                decision=Decision.REJECT,
            )

        if source_unit.language.casefold() == "java":
            return self._validate_java_candidate(source_unit, finding, actual_excerpt)

        base_observation = (
            f"Source identity matches and the excerpt exactly matches lines {finding.start_line}-{finding.end_line}.",
        )
        is_ast_candidate = finding.detector_id.startswith(_AST_DETECTOR_PREFIX)
        if not is_ast_candidate:
            return _result(
                ValidationStatus.INCONCLUSIVE,
                EvidenceGrade.PARTIAL,
                supporting=base_observation,
                missing=("The adapter did not supply AST evidence sufficient to independently verify its rule-specific claim.",),
                reasons=("Only source identity, location and excerpt correspondence were verified.",),
            )

        try:
            candidates = ASTContextDetector().detect(source_unit)
        except ASTDetectorError as exc:
            return _result(
                ValidationStatus.INCONCLUSIVE,
                EvidenceGrade.UNASSESSED,
                supporting=base_observation,
                missing=("Supported Python syntax could not be parsed for AST validation.",),
                reasons=(f"AST validation unavailable: {exc}",),
            )

        candidate = next((item for item in candidates if item.finding_id == finding.finding_id), None)
        if candidate is None:
            return _result(
                ValidationStatus.UNSUPPORTED,
                EvidenceGrade.NONE,
                supporting=base_observation,
                missing=("No supported AST rule matched the reported finding at this location.",),
                reasons=("Finding metadata does not correspond to a supported AST candidate in the supplied source.",),
                decision=Decision.REJECT,
            )

        expected_ast = candidate.evidence.ast_evidence_dict()
        supplied_ast = finding.evidence.ast_evidence_dict()
        metadata = _plain(finding.detector_metadata)
        rule_id = expected_ast["rule_id"]

        detector_provenance_mismatches = []
        if finding.detector_id != candidate.detector_id:
            detector_provenance_mismatches.append("finding detector ID")
        if finding.evidence.detector_id != candidate.evidence.detector_id:
            detector_provenance_mismatches.append("evidence detector ID")
        supplied_ast_rule = supplied_ast.get("rule_id")
        supplied_metadata_rule = metadata.get("rule_id")
        rule_provenance_mismatches = [
            field_name
            for field_name, value in (
                ("AST evidence rule ID", supplied_ast_rule),
                ("detector metadata rule ID", supplied_metadata_rule),
            )
            if value is not None and value != rule_id
        ]
        if detector_provenance_mismatches or rule_provenance_mismatches:
            mismatches = detector_provenance_mismatches + rule_provenance_mismatches
            return _result(
                ValidationStatus.UNSUPPORTED,
                EvidenceGrade.NONE,
                supporting=base_observation,
                missing=("Detector and rule provenance matching the regenerated AST candidate is required.",),
                reasons=("Finding provenance contradicts the source-derived candidate: " + ", ".join(mismatches) + ".",),
                decision=Decision.REJECT,
            )

        missing_fields = [key for key in expected_ast if key not in supplied_ast]
        mismatched_fields = [
            key for key, value in supplied_ast.items()
            if key not in expected_ast or value != expected_ast[key]
        ]
        if mismatched_fields:
            return _result(
                ValidationStatus.UNSUPPORTED,
                EvidenceGrade.NONE,
                supporting=base_observation,
                missing=("AST evidence consistent with the supplied source is required.",),
                reasons=("AST evidence contradicts source-derived fields: " + ", ".join(mismatched_fields) + ".",),
                decision=Decision.REJECT,
            )

        # Missing provenance is distinct from conflicting provenance: without
        # either rule ID, the claim cannot be fully attributed, so abstain.
        missing_provenance = []
        if supplied_ast_rule is None:
            missing_provenance.append("AST evidence rule ID")
        if supplied_metadata_rule is None:
            missing_provenance.append("detector metadata rule ID")
        if missing_provenance:
            return _result(
                ValidationStatus.INCONCLUSIVE,
                EvidenceGrade.PARTIAL,
                supporting=(*base_observation, "A supported AST candidate exists at the same finding identity."),
                missing=("Rule provenance is absent: " + ", ".join(missing_provenance) + ".",),
                reasons=("Missing rule provenance is incomplete evidence, not a source contradiction.",),
            )
        if missing_fields:
            return _result(
                ValidationStatus.INCONCLUSIVE,
                EvidenceGrade.PARTIAL,
                supporting=(*base_observation, "A supported AST candidate exists at the same finding identity."),
                missing=("Required AST evidence fields are absent: " + ", ".join(missing_fields) + ".",),
                reasons=("The code construct is present, but the finding's AST evidence is incomplete.",),
            )

        try:
            module = ast.parse(source_unit.source, filename=source_unit.file, mode="exec")
        except (SyntaxError, ValueError, TypeError) as exc:
            return _result(
                ValidationStatus.INCONCLUSIVE,
                EvidenceGrade.UNASSESSED,
                supporting=base_observation,
                missing=("The reported AST call could not be reparsed.",),
                reasons=(f"AST evidence validation unavailable: {type(exc).__name__}.",),
            )
        call = self._find_call(module, expected_ast["call_location"])
        if call is None:
            return _result(
                ValidationStatus.UNSUPPORTED,
                EvidenceGrade.NONE,
                supporting=base_observation,
                missing=("The reported call node must exist at the recorded AST location.",),
                reasons=("No AST call node matches the recorded location.",),
                decision=Decision.REJECT,
            )
        missing_argument = self._missing_required_argument(rule_id, call, expected_ast["qualified_api"])
        if missing_argument:
            return _result(
                ValidationStatus.UNSUPPORTED,
                EvidenceGrade.NONE,
                supporting=(*base_observation, f"The source contains the reported {expected_ast['qualified_api']} call."),
                missing=(f"Required argument '{missing_argument}' is absent.",),
                reasons=("The call does not provide a required argument for the reported API.",),
                decision=Decision.REJECT,
            )

        support = (
            *base_observation,
            f"The AST confirms the {rule_id} construct and its reported API at the recorded location.",
        )
        if rule_id == "sensitive_value_output":
            return _result(
                ValidationStatus.SUPPORTED,
                EvidenceGrade.PARTIAL,
                supporting=support,
                missing=(
                    "Identifier naming does not establish that the value is sensitive.",
                    "The validator does not establish external observation, reachability or impact.",
                ),
                reasons=("The output-call shape and sensitive-looking identifier are present; sensitivity remains heuristic.",),
            )

        missing = self._missing_security_context(rule_id)
        return _result(
            ValidationStatus.SUPPORTED,
            EvidenceGrade.STRONG,
            supporting=(*support, "Strong evidence applies to the reported code construct, not to exploitability."),
            missing=missing,
            reasons=("Source and AST evidence support the specific reported construct.",),
            decision=Decision.REPORT,
        )

    @staticmethod
    def _validate_java_candidate(
        source_unit: SourceUnit, finding: Finding, actual_excerpt: str,
    ) -> ValidationResult:
        base = (f"Source identity matches and the excerpt exactly matches lines {finding.start_line}-{finding.end_line}.",)
        if not finding.detector_id.startswith("java_context:"):
            return _result(
                ValidationStatus.INCONCLUSIVE, EvidenceGrade.PARTIAL,
                supporting=base,
                missing=("No independent Java rule-specific evidence was supplied by this detector.",),
                reasons=("Only source identity, location and excerpt correspondence were verified.",),
            )
        try:
            candidates = JavaContextDetector().detect(source_unit)
        except JavaDetectorError as exc:
            return _result(
                ValidationStatus.INCONCLUSIVE, EvidenceGrade.UNASSESSED,
                supporting=base,
                missing=("Supported Java syntax could not be parsed for evidence validation.",),
                reasons=(f"Java evidence validation unavailable: {type(exc).__name__}.",),
            )
        candidate = next((item for item in candidates if (
            item.start_line == finding.start_line
            and item.end_line == finding.end_line
            and item.category == finding.category
            and item.title == finding.title
            and item.evidence.excerpt.strip() == actual_excerpt
        )), None)
        if candidate is None:
            return _result(
                ValidationStatus.UNSUPPORTED, EvidenceGrade.NONE,
                supporting=base,
                missing=("A source-derived Java candidate matching this location and rule is required.",),
                reasons=("No supported Java rule matched the supplied finding.",),
                decision=Decision.REJECT,
            )

        expected = candidate.evidence.ast_evidence_dict()
        supplied = finding.evidence.ast_evidence_dict()
        expected_rule = expected["rule_id"]
        metadata = _plain(finding.detector_metadata)
        expected_metadata = _plain(candidate.detector_metadata)
        provenance_mismatch = (
            finding.detector_id != candidate.detector_id
            or finding.evidence.detector_id != candidate.evidence.detector_id
            or supplied.get("rule_id") not in (None, expected_rule)
            or metadata.get("rule_id") not in (None, expected_rule)
            or metadata.get("engine") not in (None, expected_metadata.get("engine"))
        )
        if provenance_mismatch:
            return _result(
                ValidationStatus.UNSUPPORTED, EvidenceGrade.NONE,
                supporting=base,
                missing=("Detector and rule provenance matching the regenerated Java candidate is required.",),
                reasons=("Finding provenance contradicts the source-derived Java candidate.",),
                decision=Decision.REJECT,
            )

        mismatched = [key for key, value in supplied.items() if key not in expected or expected[key] != value]
        mismatched_metadata = [
            key for key, value in metadata.items()
            if key not in expected_metadata or expected_metadata[key] != value
        ]
        if mismatched or mismatched_metadata:
            return _result(
                ValidationStatus.UNSUPPORTED, EvidenceGrade.NONE,
                supporting=base,
                missing=("Java AST evidence consistent with the supplied source is required.",),
                reasons=("Java source-derived metadata contradicts fields: " +
                         ", ".join(sorted(set(mismatched + mismatched_metadata))) + ".",),
                decision=Decision.REJECT,
            )
        missing = [key for key in expected if key not in supplied]
        missing_metadata = [key for key in expected_metadata if key not in metadata]
        missing_provenance = [
            name for name, value in (("AST evidence rule ID", supplied.get("rule_id")),
                                     ("detector metadata rule ID", metadata.get("rule_id")))
            if value is None
        ]
        if missing or missing_metadata or missing_provenance:
            details = []
            if missing:
                details.append("AST fields absent: " + ", ".join(sorted(missing)))
            if missing_metadata:
                details.append("Detector metadata absent: " + ", ".join(sorted(missing_metadata)))
            if missing_provenance:
                details.append("Rule provenance absent: " + ", ".join(missing_provenance))
            return _result(
                ValidationStatus.INCONCLUSIVE, EvidenceGrade.PARTIAL,
                supporting=(*base, "A source-derived Java candidate exists at the reported location."),
                missing=("; ".join(details) + ".",),
                reasons=("Java finding metadata is incomplete; absence is not treated as a source contradiction.",),
            )
        return _result(
            ValidationStatus.SUPPORTED, EvidenceGrade.STRONG,
            supporting=(*base, f"The Java parser confirms the {expected_rule} construct and reported API."),
            missing=(
                "The validator does not establish whether input is attacker controlled.",
                "Reachability, sanitization, runtime configuration and impact remain unassessed.",
            ),
            reasons=("Source and Java AST evidence support the specific reported construct; exploitability is not established.",),
            decision=Decision.REPORT,
        )

    @staticmethod
    def _find_call(module: ast.Module, location: Mapping[str, Any]) -> ast.Call | None:
        expected = (
            location.get("start_line"), location.get("end_line"),
            location.get("start_column"), location.get("end_column"),
        )
        for node in ast.walk(module):
            if isinstance(node, ast.Call):
                found = (
                    getattr(node, "lineno", None), getattr(node, "end_lineno", None),
                    getattr(node, "col_offset", None), getattr(node, "end_col_offset", None),
                )
                if found == expected:
                    return node
        return None

    @staticmethod
    def _missing_required_argument(rule_id: str, call: ast.Call, qualified_api: str) -> str | None:
        if rule_id in {"builtin_eval", "builtin_exec"}:
            return None if call.args else "expression"
        if rule_id == "pillow_imagemath_eval":
            return None if call.args or any(keyword.arg == "expression" for keyword in call.keywords) else "expression"
        if rule_id == "subprocess_shell_true":
            return None if call.args or any(keyword.arg == "args" for keyword in call.keywords) else "args"
        if rule_id == "os_system":
            return None if call.args else "command"
        if rule_id == "pickle_deserialization":
            keyword_name = "file" if qualified_api.rsplit(".", 1)[-1] == "load" else "data"
            return None if call.args or any(keyword.arg == keyword_name for keyword in call.keywords) else keyword_name
        if rule_id == "sensitive_value_output":
            names = {
                item.id
                for argument in (*call.args, *(keyword.value for keyword in call.keywords))
                for item in ast.walk(argument)
                if isinstance(item, ast.Name) and _SENSITIVE_NAME.search(item.id)
            }
            return None if names else "sensitive-looking value"
        return None

    @staticmethod
    def _qualified_name(node: ast.AST) -> str | None:
        parts: list[str] = []
        current = node
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
            return ".".join(reversed(parts))
        return None

    @staticmethod
    def _missing_security_context(rule_id: str) -> tuple[str, ...]:
        if rule_id in {"builtin_eval", "builtin_exec", "pillow_imagemath_eval"}:
            return (
                "Whether an attacker can influence the evaluated expression is unknown.",
                "Reachability, validation and sanitization context are not assessed.",
            )
        if rule_id == "subprocess_shell_true":
            return (
                "Whether command arguments are attacker-controlled is unknown.",
                "Reachability and runtime shell impact are not assessed.",
            )
        if rule_id == "os_system":
            return (
                "Whether the command is attacker-controlled is unknown.",
                "Reachability and runtime impact are not assessed.",
            )
        if rule_id == "pickle_deserialization":
            return (
                "The trust origin and integrity of the deserialized bytes are unknown.",
                "Reachability and runtime impact are not assessed.",
            )
        return ("Additional program context is required to assess security impact.",)
