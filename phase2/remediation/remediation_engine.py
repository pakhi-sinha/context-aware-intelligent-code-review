"""Deterministic rule guidance and narrowly constrained in-memory patches."""

from __future__ import annotations

import ast
import difflib
import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any

from ..detectors.ast_context import ASTContextDetector
from ..models import Decision, EvidenceGrade, Finding, SourceUnit, ValidationResult, ValidationStatus, _freeze_json, _thaw_json, normalize_file_path
from ..reconciliation.finding_correlator import FindingCorrelator
from .models import PatchProposal, PatchValidationResult, RemediationProposal, stable_id
from .patch_validator import PatchValidator


_GUIDANCE = {
    "builtin_eval": ("Built-in eval interprets a string as a Python expression; this candidate alone does not establish attacker control.", "Prefer a fixed parser or an explicit mapping from accepted inputs to operations.", "Confirm the expression is data-only and identify all callers and input constraints.", "Replacing evaluation can change accepted syntax and result types."),
    "builtin_exec": ("Built-in exec executes Python statements represented as text.", "Replace dynamic execution with explicit, reviewed operations and structured data.", "Inventory required behavior and determine whether the text is trusted and constrained.", "Removing execution can change application behavior; manual security review is required."),
    "pillow_imagemath_eval": ("PIL.ImageMath.eval evaluates image expressions in its own API context.", "Use fixed, reviewed image operations or a constrained expression grammar.", "Verify Pillow version, expression origin and permitted operators.", "A constrained alternative may not support all ImageMath expressions; review is mandatory."),
    "subprocess_shell_true": ("shell=True delegates command interpretation to a shell; the finding does not establish untrusted input.", "Prefer an argument sequence with shell=False and explicit executable selection.", "Verify argument boundaries, platform behavior, quoting and required shell features.", "Shell expansion, pipes and redirection will no longer work; review is mandatory."),
    "os_system": ("os.system delegates a command string to the system shell.", "Prefer subprocess with an argument sequence and shell=False.", "Verify command construction, exit-status handling and platform-specific behavior.", "Shell syntax and return semantics may change; review is mandatory."),
    "pickle_deserialization": ("Pickle loading can invoke object reconstruction behavior; source evidence does not establish data trust.", "Use a non-executable data format or restrict loading to authenticated trusted data.", "Establish provenance, integrity and compatibility requirements for serialized data.", "Alternative formats may not preserve Python object graphs; review is mandatory."),
    "sensitive_value_output": ("An identifier name looks sensitive and is passed to output; this heuristic does not prove value sensitivity or external exposure.", "Avoid logging secrets; redact or omit sensitive values at the output boundary.", "Confirm the identifier's value, logger destinations, retention and access controls.", "Redaction can reduce diagnostic detail; manual review is required."),
    "java_sql_string_concatenation": ("A Java SQL execution call receives a SQL expression built with string concatenation. This source pattern does not establish attacker-controlled input or exploitability.", "Use PreparedStatement placeholders for values and keep SQL structure separate from data.", "Check all query construction paths, parameter binding, identifiers that cannot be parameterized, and database driver behavior.", "Converting to prepared statements can change query construction and database-specific behavior; manual review and tests are required."),
    "java_runtime_exec": ("Runtime.exec launches a process from supplied command data. The candidate does not establish the origin or controllability of that data.", "Prefer an explicit executable and argument array, validate allowed operations, and avoid shell-mediated command strings.", "Check argument boundaries, operating-system behavior, permissions, and whether the command is necessary.", "Argument splitting and shell behavior differ; Java remediation is guidance-only and requires manual review."),
    "java_process_builder": ("ProcessBuilder starts an operating-system process using its configured command and arguments.", "Use a fixed executable with separately validated arguments and a narrow allowlist of operations.", "Check command construction, environment variables, working directory, inherited streams and process permissions.", "Changing command construction can alter platform-specific behavior; Java remediation is guidance-only."),
    "java_objectinputstream_readobject": ("ObjectInputStream.readObject or readUnshared deserializes Java object data and may invoke reconstruction behavior.", "Prefer a data-only format; where serialization is unavoidable, apply a strict ObjectInputFilter allowlist and authenticate the data.", "Verify JDK support, filter coverage, input provenance, class graph requirements and compatibility.", "Filters can reject required types and format changes may affect compatibility; manual review is mandatory."),
}
# Explicit, conservative mapping from AST provenance to guidance identifiers.
# Unknown detector rules keep the existing manual-review fallback.
_AST_RULE_TO_REMEDIATION_RULE = {
    "builtin_eval": "builtin_eval",
    "builtin_exec": "builtin_exec",
    "pillow_imagemath_eval": "pillow_imagemath_eval",
    "subprocess_shell_true": "subprocess_shell_true",
    "os_system": "os_system",
    "pickle_deserialization": "pickle_deserialization",
    "sensitive_value_output": "sensitive_value_output",
}
_JAVA_RULES = {
    "java_sql_string_concatenation", "java_runtime_exec",
    "java_process_builder", "java_objectinputstream_readobject",
}
# Deliberately narrow: constants only. Calls, operators (including unary
# operators), names, attributes, comprehensions, Ellipsis and non-finite floats
# are never transformed.
_SUPPORTED_EVAL_CONSTANT_TYPES = (str, bytes, int, float, bool, type(None))
_DISAGREEMENT_ID = re.compile(r"dis_[0-9a-f]{24}\Z")
_CORRELATION_ID = re.compile(r"corr_[0-9a-f]{24}\Z")
_FINDING_ID = re.compile(r"f_[0-9a-f]{24}\Z")
_ASSESSMENT_VALUES = {
    "status": {"SUPPORTED", "UNSUPPORTED", "INCONCLUSIVE"},
    "evidence_grade": {"STRONG", "PARTIAL", "WEAK", "NONE", "UNASSESSED"},
    "recommended_decision": {"REPORT", "REJECT", "ABSTAIN"},
}


def _resolve_remediation_rule(finding: Finding, ast_evidence: Mapping[str, Any]) -> str:
    """Resolve only explicitly supported AST provenance; never guess from prose."""
    if finding.detector_id.startswith("java_context:"):
        detector_rule = finding.detector_id.removeprefix("java_context:")
        if (
            finding.evidence.detector_id == "java_context"
            and ast_evidence.get("language") == "Java"
            and ast_evidence.get("rule_id") == detector_rule
            and finding.detector_metadata.get("rule_id") == detector_rule
            and finding.detector_metadata.get("engine") == "javalang_java8_parser"
            and detector_rule in _JAVA_RULES
        ):
            return detector_rule
        return "unknown"
    prefix = "ast_context:"
    if (not finding.detector_id.startswith(prefix)
            or finding.evidence.detector_id != "ast_context"):
        return "unknown"
    detector_rule = finding.detector_id[len(prefix):]
    evidence_rule = ast_evidence.get("rule_id")
    metadata_rule = finding.detector_metadata.get("rule_id")
    # Each supplied provenance value must agree with the AST detector suffix.
    for supplied in (evidence_rule, metadata_rule):
        if supplied is not None and (not isinstance(supplied, str) or supplied != detector_rule):
            return "unknown"
    return _AST_RULE_TO_REMEDIATION_RULE.get(detector_rule, "unknown")


def _line_offset(source: str, line: int, byte_column: int) -> int:
    lines = source.splitlines(keepends=True)
    prefix = sum(len(item) for item in lines[:line - 1])
    content = lines[line - 1] if line <= len(lines) else ""
    char_column = len(content.encode("utf-8")[:byte_column].decode("utf-8", errors="ignore"))
    return prefix + char_column


def _safe_eval_replacement(source: SourceUnit, finding: Finding) -> tuple[int, int, str, str, int, int] | None:
    if finding.detector_id != "ast_context:builtin_eval":
        return None
    try:
        tree = ast.parse(source.source, filename=source.file, mode="exec")
    except (SyntaxError, ValueError, TypeError):
        return None
    evidence = finding.evidence.ast_evidence_dict()
    location = evidence.get("call_location", {})
    expected_location = (location.get("start_line"), location.get("end_line"), location.get("start_column"), location.get("end_column"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name) or node.func.id != "eval":
            continue
        actual = (node.lineno, node.end_lineno, node.col_offset, node.end_col_offset)
        if actual != expected_location or len(node.args) != 1 or node.keywords:
            continue
        argument = node.args[0]
        if not isinstance(argument, ast.Constant) or not isinstance(argument.value, str):
            continue
        try:
            parsed = ast.parse(argument.value, mode="eval")
        except (SyntaxError, ValueError, TypeError):
            continue
        if not isinstance(parsed.body, ast.Constant) or type(parsed.body.value) not in _SUPPORTED_EVAL_CONSTANT_TYPES:
            continue
        if isinstance(parsed.body.value, float) and not math.isfinite(parsed.body.value):
            continue
        replacement = ast.get_source_segment(argument.value, parsed.body)
        if not replacement:
            continue
        start = _line_offset(source.source, node.lineno, node.col_offset)
        end = _line_offset(source.source, node.end_lineno, node.end_col_offset)
        expected = source.source[start:end]
        if not expected:
            continue
        return start, end, expected, replacement, node.lineno, node.end_lineno
    return None


class RemediationEngine:
    engine_id = "deterministic_remediation_engine"

    def __init__(self, patch_validator: PatchValidator | None = None) -> None:
        self.patch_validator = patch_validator or PatchValidator()
        self.ast_detector = ASTContextDetector()

    def propose(
        self,
        source_unit: SourceUnit,
        findings: Sequence[Finding],
        *,
        validation_results: Mapping[str, ValidationResult | Mapping[str, Any]] | None = None,
        reconciliation: Mapping[str, Any] | None = None,
        policy_result: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(source_unit, SourceUnit):
            raise TypeError("source_unit must be a SourceUnit")
        if isinstance(findings, (str, bytes)) or not isinstance(findings, Sequence) or any(not isinstance(item, Finding) for item in findings):
            raise TypeError("findings must be a sequence of Finding instances")
        validation_results = validation_results or {}
        policy_decisions = policy_result.get("decisions", {}) if isinstance(policy_result, Mapping) else {}
        policy_version = policy_result.get("policy_version", "") if isinstance(policy_result, Mapping) else ""
        if not isinstance(policy_decisions, Mapping) or not isinstance(policy_version, str):
            policy_decisions, policy_version = {}, ""
        ast_candidates = {item.finding_id: item for item in self.ast_detector.detect(source_unit)}
        relationships = reconciliation if isinstance(reconciliation, Mapping) else {}
        findings_by_id: dict[str, list[Finding]] = {}
        for item in findings:
            findings_by_id.setdefault(item.finding_id, []).append(item)
        components, component_diagnostics, component_refs, unscoped_diagnostics = _canonical_duplicate_components(
            source_unit, findings, findings_by_id, relationships,
        )
        proposals: list[dict[str, Any]] = []
        reconciliation_diagnostics: dict[str, dict[str, Any]] = {}
        for related in components:
            group_findings = [candidate for item in related for candidate in findings_by_id.get(item, ())]
            if not group_findings:
                continue
            # Emit one record for an exact duplicate review unit, retaining every
            # member ID. Prefer the AST-backed candidate when its evidence exists.
            candidate = min(group_findings, key=lambda item: (
                item.finding_id not in ast_candidates, item.finding_id,
                item.detector_id, item.title, item.evidence.excerpt,
            ))
            group_eligible = all(
                self._eligible(member, validation_results.get(item),
                               policy_decisions.get(item), policy_result)
                for item in related for member in findings_by_id[item]
            )
            refs = component_refs.get(related, ())
            disagreement_blocked, disagreement_reason, gate_diagnostics = _disagreement_gate(
                related, reconciliation if reconciliation is not None else None,
            )
            for diagnostic in gate_diagnostics:
                key = json.dumps(diagnostic, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False, allow_nan=False)
                reconciliation_diagnostics[key] = diagnostic
            duplicate_diagnostics = component_diagnostics.get(related, ())
            duplicate_blocked = bool(duplicate_diagnostics)
            policy_record = policy_decisions.get(candidate.finding_id)
            policy_valid = _policy_record_is_valid(policy_result, candidate.finding_id, policy_record)
            canonical_group_id = stable_id("dup", {
                "finding_ids": list(related), "source_identities": sorted({
                    (normalize_file_path(item.file), item.commit_sha, item.source_hash)
                    for group_finding in group_findings
                    for item in (group_finding,)
                }), "relationship_group_ids": list(refs),
            }) if len(related) > 1 or refs or duplicate_blocked else None
            proposals.append(self._proposal(
                source_unit, candidate, related,
                validation_results.get(candidate.finding_id), policy_record,
                policy_result, policy_version, refs, ast_candidates.get(candidate.finding_id),
                allow_patch=(len(related) == 1 or group_eligible) and not disagreement_blocked
                    and not duplicate_blocked and policy_valid,
                disagreement_reason=disagreement_reason,
                incomplete_duplicate_groups=duplicate_diagnostics,
                policy_metadata_valid=policy_valid,
                canonical_group_id=canonical_group_id,
            ).to_dict())
        # Orphan reconciliation diagnostics are report-level data and must be
        # collected even when there are no finding components to iterate over.
        if not components and reconciliation is not None:
            _, _, gate_diagnostics = _disagreement_gate((), reconciliation)
            for diagnostic in gate_diagnostics:
                key = json.dumps(diagnostic, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False, allow_nan=False)
                reconciliation_diagnostics[key] = diagnostic
        proposals.sort(key=lambda item: item["proposal_id"])
        ordered_reconciliation_diagnostics = [reconciliation_diagnostics[key]
                                              for key in sorted(reconciliation_diagnostics)]
        return {
            "schema_version": "1.0",
            "engine_id": self.engine_id,
            "proposals": proposals,
            # Keep unresolved declarations visible at report level. They have
            # no reliable membership edge and therefore cannot block a component.
            "unscoped_duplicate_group_diagnostics": unscoped_diagnostics,
            "reconciliation_diagnostics": ordered_reconciliation_diagnostics,
            "unscoped_reconciliation_diagnostics": [
                item for item in ordered_reconciliation_diagnostics
                if not item["affected_finding_ids"]
            ],
        }

    @staticmethod
    def _eligible(finding: Finding, validation: Any, policy: Any,
                  policy_result: Any = None) -> bool:
        if isinstance(validation, ValidationResult):
            validation_status = validation.status.value
            validation_grade = validation.evidence_grade.value
            validation_recommendation = validation.recommended_decision.value
        elif isinstance(validation, Mapping):
            validation_status = validation.get("status")
            validation_grade = validation.get("evidence_grade")
            validation_recommendation = validation.get("recommended_decision")
        else:
            return False
        return (
            _policy_record_is_valid(policy_result, finding.finding_id, policy)
            and isinstance(policy, Mapping) and policy.get("outcome") == "HUMAN_REVIEW"
            and policy.get("recommended_decision") == Decision.REPORT.value
            and validation_status == ValidationStatus.SUPPORTED.value
            and validation_grade == EvidenceGrade.STRONG.value
            and validation_recommendation == Decision.REPORT.value
        )

    def _proposal(self, source: SourceUnit, finding: Finding, finding_ids: tuple[str, ...],
                  validation: Any, policy: Any, policy_result: Any, policy_version: str, correlation_refs: tuple[str, ...],
                  ast_candidate: Finding | None, *, allow_patch: bool,
                  disagreement_reason: str | None = None,
                  incomplete_duplicate_groups: Sequence[Mapping[str, Any]] = (),
                  policy_metadata_valid: bool = True,
                  canonical_group_id: str | None = None) -> RemediationProposal:
        ev = finding.evidence.ast_evidence_dict()
        rule_id = _resolve_remediation_rule(finding, ev)
        guidance = _GUIDANCE.get(rule_id)
        outcome = policy.get("outcome") if isinstance(policy, Mapping) else None
        reason_codes: list[str] = []
        if not guidance:
            reason_codes.append("UNRECOGNIZED_REMEDIATION_RULE")
            status = "MANUAL_REVIEW_REQUIRED"
            explanation = "No rule-specific remediation guidance is available for this candidate."
            safer = "Review the source and applicable security requirements manually."
            assumption = "The detector rule and source semantics have not been established by this remediation engine."
            compatibility = "No transformation is proposed."
        else:
            explanation, safer, assumption, compatibility = guidance
            api_name = ev.get("qualified_api")
            if isinstance(api_name, str) and api_name:
                explanation += f" Candidate operation: {api_name} at {finding.file}:{finding.start_line}-{finding.end_line}."
            if outcome == "CONFLICT_REVIEW":
                status = "MANUAL_REVIEW_REQUIRED"
                reason_codes.append("POLICY_CONFLICT_REVIEW")
                explanation += " Related validation assessments conflict; resolve the disagreement before remediation."
            elif outcome == "UNSUPPORTED_EVIDENCE":
                status = "NO_SAFE_AUTOMATIC_FIX"
                reason_codes.append("UNSUPPORTED_EVIDENCE")
                explanation += " Supplied evidence is unsupported; no patch is proposed from this finding."
            elif outcome != "HUMAN_REVIEW":
                status = "MANUAL_REVIEW_REQUIRED"
                reason_codes.append("POLICY_OR_VALIDATION_NOT_ELIGIBLE")
                explanation += " Policy or validation evidence is missing or abstained; eligibility is not assumed."
            else:
                status = "GUIDANCE_AVAILABLE"
                if not self._eligible(finding, validation, policy, policy_result):
                    status = "MANUAL_REVIEW_REQUIRED"
                    reason_codes.append("PATCH_ELIGIBILITY_NOT_MET")
                    explanation += " Strong supported validation and an eligible human-review policy result are required before proposing a patch."
        identity_matches = (
            normalize_file_path(finding.file) == normalize_file_path(source.file)
            and finding.commit_sha == source.commit_sha
            and finding.source_hash == source.source_hash
        )
        if not identity_matches:
            status = "NO_SAFE_AUTOMATIC_FIX"
            reason_codes.append("SOURCE_IDENTITY_MISMATCH")
            explanation += " Finding source identity does not match the supplied SourceUnit."
        if disagreement_reason:
            status = "MANUAL_REVIEW_REQUIRED"
            reason_codes.append(disagreement_reason)
            explanation += " Reconciliation disagreement metadata blocks automatic patching pending human review."
        if not policy_metadata_valid:
            status = "MANUAL_REVIEW_REQUIRED"
            reason_codes.append("INCOMPLETE_POLICY_METADATA")
            explanation += " The policy record is missing or fails the remediation boundary contract; patch eligibility is not assumed."
        if incomplete_duplicate_groups:
            status = "MANUAL_REVIEW_REQUIRED"
            reason_codes.append("INCOMPLETE_DUPLICATE_GROUP_METADATA")
            explanation += " An exact-duplicate group contains invalid, unresolved, or ambiguous member IDs; manual review is required."
        patch = None
        patch_validation = None
        preconditions = ["Source path, commit SHA and content hash match the finding.", "Human review is required; no patch is applied automatically."]
        if disagreement_reason:
            pass
        elif not allow_patch and len(finding_ids) > 1:
            status = "MANUAL_REVIEW_REQUIRED"
            reason_codes.append("DUPLICATE_GROUP_NOT_FULLY_ELIGIBLE")
            explanation += " Exact-duplicate group members do not all independently meet patch eligibility."
        elif status == "GUIDANCE_AVAILABLE" and allow_patch and rule_id == "builtin_eval" and ast_candidate is not None:
            location = _safe_eval_replacement(source, ast_candidate)
            if location and normalize_file_path(finding.file) == normalize_file_path(source.file) and finding.commit_sha == source.commit_sha and finding.source_hash == source.source_hash:
                start, end, expected, replacement, start_line, end_line = location
                proposed = source.source[:start] + replacement + source.source[end:]
                proposed_hash = hashlib.sha256(proposed.encode("utf-8")).hexdigest()
                diff = "".join(difflib.unified_diff(source.source.splitlines(keepends=True), proposed.splitlines(keepends=True), fromfile=finding.file, tofile=finding.file + ".proposed"))
                patch_id = stable_id("patch", {"original": source.source_hash, "start": start, "end": end, "expected": expected, "replacement": replacement, "rule": "builtin_eval_literal"})
                patch = PatchProposal(source.source_hash, proposed_hash, diff, start_line, end_line,
                                     "builtin_eval_literal", "ast_context:builtin_eval + deterministic literal-only rule",
                                     patch_id, start, end, expected, replacement, source.file, source.commit_sha)
                try:
                    validated = self.patch_validator.validate(source, patch)
                    if (not isinstance(validated, tuple) or len(validated) != 2
                            or not isinstance(validated[0], PatchValidationResult)):
                        raise TypeError("patch validator must return (PatchValidationResult, proposed_source)")
                    patch_validation, _ = validated
                except Exception as exc:
                    patch_validation = PatchValidationResult(
                        "MANUAL_REVIEW_REQUIRED", None, False, False, (),
                        (f"PATCH_VALIDATOR_ERROR: {type(exc).__name__}",),
                    )
                if patch_validation.status == "SYNTAX_VALIDATED":
                    status = "PATCH_SYNTAX_VALIDATED"
                elif patch_validation.status == "REJECTED":
                    status = "PATCH_REJECTED"
                    reason_codes.append("PATCH_VALIDATION_REJECTED")
                else:
                    status = "MANUAL_REVIEW_REQUIRED"
                    reason_codes.append("PATCH_VALIDATION_INCONCLUSIVE")
                preconditions.extend(("Call resolves to built-in eval with exactly one string-literal argument.",
                                      "The string parses to a single AST Constant; no computed expression is transformed."))
            else:
                status = "NO_SAFE_AUTOMATIC_FIX"
                explanation += " This eval call is not a literal-only expression with a demonstrably equivalent replacement."
        elif status == "GUIDANCE_AVAILABLE":
            status = "MANUAL_REVIEW_REQUIRED" if rule_id in {
                "builtin_exec", "pillow_imagemath_eval", "subprocess_shell_true", "os_system",
                "pickle_deserialization", "sensitive_value_output", *_JAVA_RULES,
            } else "NO_SAFE_AUTOMATIC_FIX"
            reason_codes.append("NO_SAFE_AUTOMATIC_FIX")
        proposal_id = stable_id("rem", {"source_hash": source.source_hash, "finding_ids": sorted(finding_ids),
                                         "rule_id": rule_id, "policy_version": policy_version, "status": status,
                                         "canonical_group_id": canonical_group_id,
                                         "correlation_references": list(correlation_refs),
                                         "patch_id": patch.patch_id if patch else None})
        return RemediationProposal(
            proposal_id=proposal_id, finding_id=finding.finding_id, finding_ids=finding_ids,
            file=finding.file, commit_sha=finding.commit_sha, source_hash=finding.source_hash,
            policy_version=policy_version, outcome_reference=outcome or "MISSING", rule_id=rule_id,
            detector_id=finding.detector_id, status=status, explanation=explanation,
            safer_approach=safer + " " + compatibility, assumptions=(assumption,),
            preconditions=tuple(preconditions), patch=patch, patch_validation=patch_validation,
            correlation_references=correlation_refs, reason_codes=tuple(sorted(set(reason_codes))),
            declared_finding_ids=tuple(sorted(
                value for diagnostic in incomplete_duplicate_groups
                for value in diagnostic.get("declared_finding_ids", ()) if isinstance(value, str)
            )) or finding_ids,
            unresolved_finding_ids=tuple(sorted(
                value for diagnostic in incomplete_duplicate_groups
                for value in diagnostic.get("unresolved_finding_ids", ()) if isinstance(value, str)
            )),
            declared_member_values=tuple(
                value for diagnostic in incomplete_duplicate_groups
                for value in diagnostic.get("declared_member_values", ())
            ),
            unresolved_member_values=tuple(
                value for diagnostic in incomplete_duplicate_groups
                for value in diagnostic.get("unresolved_member_values", ())
            ),
            canonical_group_id=canonical_group_id,
        )


def _canonical_duplicate_components(
    source: SourceUnit,
    findings: Sequence[Finding],
    findings_by_id: Mapping[str, Sequence[Finding]],
    reconciliation: Mapping[str, Any],
) -> tuple[
    tuple[tuple[str, ...], ...],
    dict[tuple[str, ...], tuple[dict[str, Any], ...]],
    dict[tuple[str, ...], tuple[str, ...]],
    list[dict[str, Any]],
]:
    """Validate exact edges, then build compatible connected components.

    Each edge must match a freshly reconstructed FindingCorrelator result,
    including source identity and the source-derived operation fingerprint.
    Invalid visible edges still connect their visible members so the whole
    affected component is blocked, while their declarations remain diagnostic.
    Potential relationships are intentionally excluded.
    """
    raw_groups = reconciliation.get("exact_duplicate_groups", ())
    if not isinstance(raw_groups, Sequence) or isinstance(raw_groups, (str, bytes)):
        raw_groups = (raw_groups,)
    try:
        generated = FindingCorrelator().correlate(tuple(findings))["exact_duplicate_groups"]
    except Exception:
        generated = ()
    expected = {
        (item.get("group_id"), tuple(sorted(item.get("finding_ids", ())))): item
        for item in generated if isinstance(item, Mapping)
    }
    unscoped_diagnostics: list[dict[str, Any]] = []

    parent = {finding_id: finding_id for finding_id in findings_by_id}

    def find(item: str) -> str:
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    def union(left: str, right: str) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            first, second = sorted((root_left, root_right))
            parent[second] = first

    records: list[dict[str, Any]] = []
    for group in raw_groups:
        if not isinstance(group, Mapping):
            unscoped_diagnostics.append({
                "group_id": "", "declared_finding_ids": [], "unresolved_finding_ids": [],
                "declared_member_values": [_json_safe_diagnostic_value(group)],
                "unresolved_member_values": [_json_safe_diagnostic_value(group)],
                "reason": "MALFORMED_EXACT_GROUP_RECORD",
            })
            continue
        declared = group.get("finding_ids", ())
        if isinstance(declared, (str, bytes)):
            values = (declared,)
            member_ids = (declared,) if isinstance(declared, str) else ()
            declared_is_sequence = False
        elif isinstance(declared, Sequence):
            values = tuple(declared)
            member_ids = tuple(item for item in values if isinstance(item, str))
            declared_is_sequence = True
        else:
            values = (declared,)
            member_ids = ()
            declared_is_sequence = False
        raw_members = tuple(_json_safe_diagnostic_value(item) for item in values)
        visible = tuple(sorted({item for item in member_ids if item in findings_by_id}))
        group_id = group.get("group_id")
        expected_group = expected.get((group_id, tuple(sorted(member_ids))) if isinstance(group_id, str) else (None, ()))
        identity_matches = all(
            normalize_file_path(member.file) == normalize_file_path(source.file)
            and member.commit_sha == source.commit_sha
            and member.source_hash == source.source_hash
            for member_id in visible for member in findings_by_id[member_id]
        )
        group_valid = (
            isinstance(group_id, str) and bool(_CORRELATION_ID.fullmatch(group_id))
            and declared_is_sequence and len(values) == 2 and len(member_ids) == 2
            and all(bool(_FINDING_ID.fullmatch(item)) for item in member_ids)
            and len(set(member_ids)) == 2
            and all(len(findings_by_id.get(item, ())) == 1 for item in member_ids)
            and identity_matches and expected_group is not None
            and group.get("relationship_type") == "EXACT_DUPLICATE"
            and group.get("source_identity") == expected_group.get("source_identity")
            and group.get("operation_fingerprints") == expected_group.get("operation_fingerprints")
        )
        if visible:
            for member_id in visible[1:]:
                union(visible[0], member_id)
        unresolved = tuple(sorted(
            item for item in member_ids
            if not _FINDING_ID.fullmatch(item) or len(findings_by_id.get(item, ())) != 1
        ))
        duplicate_ids = {item for item in member_ids if member_ids.count(item) > 1}
        unresolved_values = [
            _json_safe_diagnostic_value(item) for item in values
            if (not declared_is_sequence or not isinstance(item, str) or not _FINDING_ID.fullmatch(item)
                or len(findings_by_id.get(item, ())) != 1 or item in duplicate_ids)
        ]
        diagnostic = {
            "group_id": group_id if isinstance(group_id, str) else "",
            "declared_finding_ids": list(member_ids),
            "unresolved_finding_ids": list(unresolved),
            "declared_member_values": list(raw_members),
            "unresolved_member_values": unresolved_values,
            "reason": "" if group_valid else "INVALID_OR_INCOMPLETE_EXACT_GROUP",
        }
        records.append({
            "group_id": group_id if isinstance(group_id, str) else "",
            "members": visible,
            "valid": group_valid,
            "signature": (
                json.dumps(expected_group.get("source_identity"), sort_keys=True, separators=(",", ":")),
                json.dumps(expected_group.get("operation_fingerprints"), sort_keys=True, separators=(",", ":")),
            ) if group_valid and expected_group else None,
            "diagnostic": diagnostic,
        })
        if not visible:
            unscoped_diagnostics.append(diagnostic)

    # Duplicate source identities in the supplied Finding collection are
    # ambiguous even if no reconciliation group references them.
    for finding_id, members in findings_by_id.items():
        if len(members) > 1:
            records.append({
                "group_id": "", "members": (finding_id,), "valid": False, "signature": None,
                "diagnostic": {
                    "group_id": "", "declared_finding_ids": [finding_id],
                    "unresolved_finding_ids": [finding_id],
                    "declared_member_values": [finding_id],
                    "unresolved_member_values": [finding_id],
                    "reason": "AMBIGUOUS_DUPLICATE_FINDING_ID",
                },
            })

    grouped_records: dict[str, list[dict[str, Any]]] = {}
    for item in parent:
        grouped_records.setdefault(find(item), [])
    for record in records:
        members = record["members"]
        if members:
            grouped_records.setdefault(find(members[0]), []).append(record)

    components: list[tuple[str, ...]] = []
    diagnostics_by_component: dict[tuple[str, ...], tuple[dict[str, Any], ...]] = {}
    refs_by_component: dict[tuple[str, ...], tuple[str, ...]] = {}
    for root, group_records in grouped_records.items():
        members = tuple(sorted(item for item in parent if find(item) == root))
        if not members:
            continue
        components.append(members)
        signatures = {item["signature"] for item in group_records if item["valid"]}
        diagnostic_records = [item["diagnostic"] for item in group_records if not item["valid"]]
        if len(signatures) > 1:
            diagnostic_records.append({
                "group_id": "", "declared_finding_ids": list(members),
                "unresolved_finding_ids": [], "declared_member_values": list(members),
                "unresolved_member_values": list(members),
                "reason": "INCOMPATIBLE_OVERLAPPING_EXACT_GROUPS",
            })
        diagnostic_records.sort(key=_diagnostic_sort_key)
        if diagnostic_records:
            diagnostics_by_component[members] = tuple(diagnostic_records)
        refs_by_component[members] = tuple(sorted({
            item["group_id"] for item in group_records if item["group_id"]
        }))
    components.sort()
    unscoped_diagnostics.sort(key=_diagnostic_sort_key)
    return tuple(components), diagnostics_by_component, refs_by_component, unscoped_diagnostics


def _json_safe_diagnostic_value(value: Any) -> Any:
    """Freeze accepted JSON values; represent unsupported values by stable type."""
    try:
        return _thaw_json(_freeze_json(value, _path="declared_member"))
    except (TypeError, ValueError):
        return {"invalid_value_type": type(value).__name__}


def _diagnostic_sort_key(value: Mapping[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _policy_record_is_valid(policy_result: Any, finding_id: str, record: Any) -> bool:
    """Validate the standalone policy boundary contract before permitting a patch.

    This intentionally mirrors the public report contract without pinning a
    particular policy version; both top-level and per-finding versions must be
    present and agree.
    """
    if not isinstance(policy_result, Mapping) or not isinstance(record, Mapping):
        return False
    try:
        _freeze_json(policy_result, _path="policy_result")
    except (TypeError, ValueError):
        return False
    version = policy_result.get("policy_version")
    if (not isinstance(policy_result.get("schema_version"), str)
            or not policy_result["schema_version"].strip()
            or not isinstance(version, str) or not version.strip()
            or record.get("policy_version") != version
            or record.get("finding_id") != finding_id
            or not _FINDING_ID.fullmatch(finding_id)):
        return False
    decisions = policy_result.get("decisions")
    if not isinstance(decisions, Mapping) or decisions.get(finding_id) != record:
        return False
    compatible = {"HUMAN_REVIEW": "REPORT", "CONFLICT_REVIEW": "ABSTAIN",
                  "UNSUPPORTED_EVIDENCE": "REJECT", "ABSTAIN": "ABSTAIN"}
    outcome = record.get("outcome")
    if not isinstance(outcome, str) or outcome not in compatible or record.get("recommended_decision") != compatible[outcome]:
        return False
    if record.get("validation_status") not in {"SUPPORTED", "UNSUPPORTED", "INCONCLUSIVE", "MISSING"}:
        return False
    if record.get("evidence_grade") not in {"STRONG", "PARTIAL", "WEAK", "NONE", "UNASSESSED"}:
        return False
    if not isinstance(record.get("explanation"), str) or not record["explanation"].strip():
        return False
    list_fields = ("reason_codes", "missing_evidence", "validation_reasons",
                   "supporting_observations", "review_unit_members")
    if any(not isinstance(record.get(name), list)
           or any(not isinstance(item, str) for item in record[name]) for name in list_fields):
        return False
    if not record["reason_codes"] or any(not item.strip() for item in record["reason_codes"]):
        return False
    if (finding_id not in record["review_unit_members"]
            or not isinstance(record.get("review_unit_id"), str)
            or not (record["review_unit_id"] == "finding_" + finding_id
                    or record["review_unit_id"].startswith("review_"))):
        return False
    correlations = record.get("correlation_references")
    disagreements = record.get("disagreement_references")
    if not isinstance(correlations, list) or not isinstance(disagreements, list):
        return False
    correlation_ids: set[str] = set()
    for reference in correlations:
        if (not isinstance(reference, Mapping)
                or not isinstance(reference.get("group_id"), str)
                or not _CORRELATION_ID.fullmatch(reference["group_id"])
                or reference.get("relationship_type") not in {"EXACT_DUPLICATE", "POTENTIALLY_RELATED"}):
            return False
        correlation_ids.add(reference["group_id"])
    if outcome == "CONFLICT_REVIEW" and (
            not disagreements or "RELATED_ASSESSMENTS_DISAGREE" not in record["reason_codes"]):
        return False
    seen_disagreements: set[str] = set()
    seen_groups: set[str] = set()
    for reference in disagreements:
        if not isinstance(reference, Mapping):
            return False
        disagreement_id, group_id = reference.get("disagreement_id"), reference.get("relationship_group_id")
        fields, differences = reference.get("conflicting_fields"), reference.get("differences")
        if (not isinstance(disagreement_id, str) or not _DISAGREEMENT_ID.fullmatch(disagreement_id)
                or disagreement_id in seen_disagreements
                or not isinstance(group_id, str) or not _CORRELATION_ID.fullmatch(group_id)
                or group_id not in correlation_ids or group_id in seen_groups
                or not isinstance(fields, list) or not fields
                or any(not isinstance(field, str) for field in fields)
                or len(fields) != len(set(fields)) or not isinstance(differences, Mapping)
                or set(fields) != set(differences)):
            return False
        for field, values in differences.items():
            if (field not in _ASSESSMENT_VALUES or not isinstance(values, Mapping) or len(values) != 2
                    or finding_id not in values
                    or any(not isinstance(member, str) or not member.strip() for member in values)
                    or any(not isinstance(value, str) or value not in _ASSESSMENT_VALUES[field]
                           for value in values.values())
                    or len(set(values.values())) != 2):
                return False
        seen_disagreements.add(disagreement_id)
        seen_groups.add(group_id)
    if outcome == "CONFLICT_REVIEW" and not seen_disagreements:
        return False
    return True


def _disagreement_gate(
    finding_ids: tuple[str, ...], reconciliation: Mapping[str, Any] | None,
) -> tuple[bool, str | None, tuple[dict[str, Any], ...]]:
    """Block only implicated components, except for an explicit stage failure.

    Malformed records without trustworthy membership are returned as unscoped
    diagnostics. A correlator-stage ``status=ERROR`` remains globally fail-closed.
    """
    candidates = set(finding_ids)
    if reconciliation is None:
        return False, None, ()
    diagnostics: list[dict[str, Any]] = []

    def add_diagnostic(field: str, reason: str, raw: Any, declared: Sequence[Any] = (),
                       implicated: set[str] | None = None) -> None:
        safe_members = [_json_safe_diagnostic_value(item) for item in declared]
        diagnostics.append({
            "source_field": field,
            "reason": reason,
            "record": _json_safe_diagnostic_value(raw),
            "declared_member_values": safe_members,
            "affected_finding_ids": sorted((implicated or set()) & candidates),
        })

    if not isinstance(reconciliation, Mapping):
        add_diagnostic("finding_reconciliation", "MALFORMED_RECONCILIATION_RESULT", reconciliation)
        return False, None, _sorted_gate_diagnostics(diagnostics)
    if reconciliation.get("status") == "ERROR":
        diagnostics.append({
            "source_field": "finding_reconciliation",
            "reason": "RECONCILIATION_STAGE_ERROR",
            # Preserve the stage-level failure without copying relationship
            # collections whose input order is not relevant to this condition.
            "record": {
                "status": "ERROR",
                "correlator_id": _json_safe_diagnostic_value(reconciliation.get("correlator_id")),
                "error_type": _json_safe_diagnostic_value(reconciliation.get("error_type")),
                "message": _json_safe_diagnostic_value(reconciliation.get("message")),
            },
            "declared_member_values": [],
            "affected_finding_ids": sorted(candidates),
        })
        return True, "INCOMPLETE_DISAGREEMENT_METADATA", _sorted_gate_diagnostics(diagnostics)

    groups_by_id: dict[str, list[set[str]]] = {}
    relationship_members: dict[str, set[str]] = {}
    has_incomplete = False
    for relation_key in ("exact_duplicate_groups", "potential_relationships"):
        relations = reconciliation.get(relation_key, ())
        if not isinstance(relations, Sequence) or isinstance(relations, (str, bytes)):
            add_diagnostic(relation_key, "MALFORMED_RELATIONSHIP_COLLECTION", relations)
            continue
        for relation in relations:
            if not isinstance(relation, Mapping):
                add_diagnostic(relation_key, "MALFORMED_RELATIONSHIP_RECORD", relation)
                continue
            group_id, raw_members = relation.get("group_id"), relation.get("finding_ids")
            is_sequence = isinstance(raw_members, Sequence) and not isinstance(raw_members, (str, bytes))
            member_values = tuple(raw_members) if is_sequence else ()
            members = {item for item in member_values if isinstance(item, str) and item.strip()}
            if isinstance(group_id, str) and _CORRELATION_ID.fullmatch(group_id):
                groups_by_id.setdefault(group_id, []).append(members)
                relationship_members.setdefault(group_id, set()).update(members)
            relation_type = relation.get("relationship_type")
            relation_valid = (
                is_sequence and len(member_values) >= 2 and len(members) == len(member_values)
                and all(isinstance(item, str) and bool(item.strip()) for item in member_values)
                and isinstance(group_id, str) and bool(_CORRELATION_ID.fullmatch(group_id))
                and isinstance(relation_type, str)
                and relation_type in {"EXACT_DUPLICATE", "POTENTIALLY_RELATED"}
            )
            implicated = members & candidates
            if not relation_valid:
                add_diagnostic(relation_key, "MALFORMED_RELATIONSHIP_RECORD", relation,
                               member_values, implicated)
                has_incomplete = has_incomplete or bool(implicated)

    finding_relationships = reconciliation.get("finding_relationships")
    if "finding_relationships" in reconciliation:
        if not isinstance(finding_relationships, Mapping):
            add_diagnostic("finding_relationships", "MALFORMED_FINDING_RELATIONSHIPS", finding_relationships)
        else:
            for member, refs in finding_relationships.items():
                implicated = {member} if isinstance(member, str) and member in candidates else set()
                if not isinstance(member, str) or not isinstance(refs, Sequence) or isinstance(refs, (str, bytes)):
                    add_diagnostic("finding_relationships", "MALFORMED_FINDING_RELATIONSHIP_ENTRY",
                                   {"member": _json_safe_diagnostic_value(member), "references": _json_safe_diagnostic_value(refs)},
                                   (member,), implicated)
                    has_incomplete = has_incomplete or bool(implicated)
                    continue
                for ref in refs:
                    group_id = ref.get("group_id") if isinstance(ref, Mapping) else None
                    if isinstance(group_id, str) and _CORRELATION_ID.fullmatch(group_id):
                        relationship_members.setdefault(group_id, set()).add(member)
                    else:
                        add_diagnostic("finding_relationships", "MALFORMED_FINDING_RELATIONSHIP_REFERENCE",
                                       {"member": member, "reference": _json_safe_diagnostic_value(ref)},
                                       (member,), implicated)
                        has_incomplete = has_incomplete or bool(implicated)

    raw_records = reconciliation.get("assessment_disagreements")
    if raw_records is None:
        related = set().union(*relationship_members.values()) & candidates if relationship_members else set()
        if related:
            add_diagnostic("assessment_disagreements", "MISSING_ASSESSMENT_DISAGREEMENTS", None,
                           (), related)
            has_incomplete = True
        if has_incomplete:
            return True, "INCOMPLETE_DISAGREEMENT_METADATA", _sorted_gate_diagnostics(diagnostics)
        return False, None, _sorted_gate_diagnostics(diagnostics)
    if not isinstance(raw_records, Sequence) or isinstance(raw_records, (str, bytes)):
        related = set().union(*relationship_members.values()) & candidates if relationship_members else set()
        add_diagnostic("assessment_disagreements", "MALFORMED_ASSESSMENT_DISAGREEMENT_COLLECTION",
                       raw_records, (), related)
        has_incomplete = has_incomplete or bool(related)
        return (True, "INCOMPLETE_DISAGREEMENT_METADATA", _sorted_gate_diagnostics(diagnostics)) if has_incomplete else (False, None, _sorted_gate_diagnostics(diagnostics))

    parsed: list[tuple[str | None, str | None, set[str], set[str], bool]] = []
    for record in raw_records:
        if not isinstance(record, Mapping):
            add_diagnostic("assessment_disagreements", "MALFORMED_ASSESSMENT_DISAGREEMENT_RECORD", record)
            parsed.append((None, None, set(), set(), False))
            continue
        raw_members = record.get("finding_ids")
        is_sequence = isinstance(raw_members, Sequence) and not isinstance(raw_members, (str, bytes))
        members = {item for item in raw_members if isinstance(item, str) and item.strip()} if is_sequence else set()
        members_valid = (
            is_sequence and len(raw_members) == len(members) == 2
            and all(isinstance(item, str) and item.strip() for item in raw_members)
        )
        disagreement_id = record.get("disagreement_id") if isinstance(record.get("disagreement_id"), str) else None
        group_id = record.get("relationship_group_id") if isinstance(record.get("relationship_group_id"), str) else None
        group_entries = groups_by_id.get(group_id, []) if group_id else []
        group_members = set().union(*group_entries) if group_entries else set()
        if group_id:
            group_members.update(relationship_members.get(group_id, set()))
        implicated = (members | group_members) & candidates

        differences = record.get("differences")
        differences_valid = isinstance(differences, Mapping) and bool(differences)
        if differences_valid:
            for field_name, values in differences.items():
                if (field_name not in _ASSESSMENT_VALUES or not isinstance(values, Mapping)
                        or set(values) != members or not members_valid
                        or any(not isinstance(value, str) or value not in _ASSESSMENT_VALUES[field_name]
                               for value in values.values())
                        or len(set(values.values())) != 2):
                    differences_valid = False
                    break

        membership_valid = (
            len(group_entries) == 1 and group_entries[0] == members
            and isinstance(group_id, str) and bool(_CORRELATION_ID.fullmatch(group_id))
        )
        if "finding_relationships" in reconciliation:
            if not isinstance(finding_relationships, Mapping):
                membership_valid = False
            else:
                for member in members:
                    member_relations = finding_relationships.get(member)
                    if (not isinstance(member_relations, Sequence) or isinstance(member_relations, (str, bytes))
                            or not any(isinstance(item, Mapping) and item.get("group_id") == group_id
                                       for item in member_relations)):
                        membership_valid = False
        valid = (
            isinstance(disagreement_id, str) and bool(_DISAGREEMENT_ID.fullmatch(disagreement_id))
            and members_valid and differences_valid and membership_valid
        )
        if not valid:
            add_diagnostic("assessment_disagreements", "MALFORMED_ASSESSMENT_DISAGREEMENT_RECORD",
                           record, tuple(raw_members) if is_sequence else (), implicated)
        parsed.append((disagreement_id, group_id, members, group_members, valid))

    disagreement_counts: dict[str, int] = {}
    group_counts: dict[str, int] = {}
    for disagreement_id, group_id, _members, _group_members, _valid in parsed:
        if disagreement_id:
            disagreement_counts[disagreement_id] = disagreement_counts.get(disagreement_id, 0) + 1
        if group_id:
            group_counts[group_id] = group_counts.get(group_id, 0) + 1

    has_complete = False
    for disagreement_id, group_id, members, group_members, valid in parsed:
        implicated = (members | group_members) & candidates
        if not implicated:
            continue
        duplicated = (
            (disagreement_id is not None and disagreement_counts.get(disagreement_id, 0) > 1)
            or (group_id is not None and group_counts.get(group_id, 0) > 1)
        )
        if not valid or duplicated:
            has_incomplete = True
            if duplicated:
                add_diagnostic("assessment_disagreements", "DUPLICATE_DISAGREEMENT_REFERENCE",
                               {"disagreement_id": disagreement_id, "relationship_group_id": group_id,
                                "finding_ids": sorted(members)}, sorted(members), implicated)
        else:
            has_complete = True

    # Stable precedence: malformed/unresolved metadata blocks first, then a
    # complete disagreement blocks; input order never selects the outcome.
    if has_incomplete:
        return True, "INCOMPLETE_DISAGREEMENT_METADATA", _sorted_gate_diagnostics(diagnostics)
    if has_complete:
        return True, "ASSESSMENT_DISAGREEMENT_PRESENT", _sorted_gate_diagnostics(diagnostics)
    return False, None, _sorted_gate_diagnostics(diagnostics)


def _sorted_gate_diagnostics(diagnostics: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    unique = {
        json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False): dict(item)
        for item in diagnostics
    }
    return tuple(unique[key] for key in sorted(unique))
