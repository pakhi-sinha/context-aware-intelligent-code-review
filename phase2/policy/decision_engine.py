"""Deterministic, conservative recommendations for human security review.

Policy precedence is: ambiguous finding variants or incomplete disagreement
metadata abstain; complete assessment conflicts require review; unsupported
evidence is rejected; supported strong evidence explicitly recommended for
reporting warrants human review; otherwise abstain. Exact correlation groups
are references for deduplicated review; detector agreement never strengthens
evidence or counts as independent proof. Potential relations remain uncertain.
No result asserts exploitability or assigns probability.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json
import re
from typing import Any

from ..interfaces import DecisionPolicy
from ..models import Decision, EvidenceGrade, Finding, ValidationResult, ValidationStatus


POLICY_VERSION = "2.6.1"
_KNOWN_AST_RULES = {
    "builtin_eval", "builtin_exec", "pillow_imagemath_eval", "subprocess_shell_true",
    "os_system", "pickle_deserialization", "sensitive_value_output",
}
_KNOWN_BASELINE_RULES = {
    "Use of eval()", "Use of exec()", "Pickle deserialization",
    "Shell enabled in subprocess", "Use of os.system()", "Possible hard-coded secret",
    "Possible SQL built with an f-string", "Weak hash function", "Bare except clause",
    "Possible sensitive data in logs",
}
_KNOWN_BANDIT_RULES = {"B102", "B301", "B307", "B602"}
_KNOWN_JAVA_RULES = {
    "java_sql_string_concatenation", "java_runtime_exec",
    "java_process_builder", "java_objectinputstream_readobject",
}
_DISAGREEMENT_ID = re.compile(r"dis_[0-9a-f]{24}\Z")
_CORRELATION_ID = re.compile(r"corr_[0-9a-f]{24}\Z")
_DISAGREEMENT_FIELDS = {
    "status": {item.value for item in ValidationStatus},
    "evidence_grade": {item.value for item in EvidenceGrade},
    "recommended_decision": {item.value for item in Decision},
}


def _as_assessment(value: ValidationResult | Mapping[str, Any] | None) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, ValidationResult):
        return {
            "status": value.status.value,
            "evidence_grade": value.evidence_grade.value,
            "recommended_decision": value.recommended_decision.value,
            "supporting_observations": list(value.supporting_observations),
            "missing_evidence": list(value.missing_evidence),
            "validation_reasons": list(value.validation_reasons),
        }
    if not isinstance(value, Mapping):
        return None
    status = value.get("status")
    grade = value.get("evidence_grade")
    decision = value.get("recommended_decision")
    if not all(isinstance(item, str) for item in (status, grade, decision)):
        return None
    if status not in {item.value for item in ValidationStatus}:
        return None
    if grade not in {item.value for item in EvidenceGrade}:
        return None
    if decision not in {item.value for item in Decision}:
        return None
    details: dict[str, list[str]] = {}
    for field_name in ("supporting_observations", "missing_evidence", "validation_reasons"):
        items = value.get(field_name, ())
        if isinstance(items, (str, bytes)) or not isinstance(items, Sequence) or any(not isinstance(item, str) for item in items):
            return None
        details[field_name] = list(items)
    return {
        "status": status,
        "evidence_grade": grade,
        "recommended_decision": decision,
        **details,
    }


def _correlation_index(
    reconciliation: Mapping[str, Any] | None,
) -> tuple[
    dict[str, list[dict[str, str]]],
    set[str],
    dict[str, tuple[str, list[str]]],
    dict[str, list[dict[str, Any]]],
    set[str],
]:
    references: dict[str, list[dict[str, str]]] = {}
    conflicts: set[str] = set()
    disagreement_references: dict[str, list[dict[str, Any]]] = {}
    incomplete_disagreement_ids: set[str] = set()
    if not isinstance(reconciliation, Mapping):
        return references, conflicts, {}, disagreement_references, incomplete_disagreement_ids
    parent: dict[str, str] = {}

    def find(item: str) -> str:
        parent.setdefault(item, item)
        if parent[item] != item:
            parent[item] = find(parent[item])
        return parent[item]

    def union(left: str, right: str) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            first, second = sorted((left_root, right_root))
            parent[second] = first

    for key, relation_type in (
        ("exact_duplicate_groups", "EXACT_DUPLICATE"),
        ("potential_relationships", "POTENTIALLY_RELATED"),
    ):
        groups = reconciliation.get(key, ())
        if not isinstance(groups, Sequence) or isinstance(groups, (str, bytes)):
            continue
        for group in groups:
            if not isinstance(group, Mapping):
                continue
            group_id = group.get("group_id")
            members = group.get("finding_ids", ())
            if not isinstance(group_id, str) or not isinstance(members, Sequence) or isinstance(members, (str, bytes)):
                continue
            for finding_id in members:
                if isinstance(finding_id, str):
                    references.setdefault(finding_id, []).append({
                        "group_id": group_id,
                        "relationship_type": relation_type,
                    })
            if relation_type == "EXACT_DUPLICATE":
                valid_members = sorted({item for item in members if isinstance(item, str)})
                for member in valid_members:
                    find(member)
                for member in valid_members[1:]:
                    union(valid_members[0], member)
    disagreements = reconciliation.get("assessment_disagreements", ())
    parsed_disagreements: list[tuple[str | None, str | None, list[str], dict[str, Any] | None]] = []
    if isinstance(disagreements, Sequence) and not isinstance(disagreements, (str, bytes)):
        for disagreement in disagreements:
            if not isinstance(disagreement, Mapping):
                continue
            members = disagreement.get("finding_ids", ())
            member_sequence = isinstance(members, Sequence) and not isinstance(members, (str, bytes))
            valid_members = sorted({item for item in members if isinstance(item, str) and item.strip()}) if member_sequence else []
            members_are_valid = (
                member_sequence
                and len(members) == len(valid_members) == 2
                and all(isinstance(item, str) and item.strip() for item in members)
            )
            raw_id = disagreement.get("disagreement_id")
            disagreement_id = raw_id if isinstance(raw_id, str) else None
            raw_group_id = disagreement.get("relationship_group_id")
            relationship_group_id = raw_group_id if isinstance(raw_group_id, str) else None
            reference = _validated_disagreement_reference(disagreement, valid_members) if members_are_valid else None
            parsed_disagreements.append((disagreement_id, relationship_group_id, valid_members, reference))

    id_counts: dict[str, int] = {}
    group_counts: dict[str, int] = {}
    for disagreement_id, group_id, _members, _reference in parsed_disagreements:
        if disagreement_id:
            id_counts[disagreement_id] = id_counts.get(disagreement_id, 0) + 1
        if group_id:
            group_counts[group_id] = group_counts.get(group_id, 0) + 1
    duplicate_ids = {item for item, count in id_counts.items() if count > 1}
    duplicate_group_ids = {item for item, count in group_counts.items() if count > 1}
    for disagreement_id, group_id, members, reference in parsed_disagreements:
        if not members:
            continue
        if reference is not None:
            related_group_id = reference["relationship_group_id"]
            if any(
                not any(item["group_id"] == related_group_id for item in references.get(member, ()))
                for member in members
            ):
                reference = None
        if (
            disagreement_id is None or reference is None
            or disagreement_id in duplicate_ids or group_id in duplicate_group_ids
        ):
            incomplete_disagreement_ids.update(members)
            continue
        conflicts.update(members)
        for finding_id in members:
            disagreement_references.setdefault(finding_id, []).append(reference)
    for refs in references.values():
        refs.sort(key=lambda item: (item["relationship_type"], item["group_id"]))
    components: dict[str, list[str]] = {}
    for finding_id in parent:
        components.setdefault(find(finding_id), []).append(finding_id)
    review_units: dict[str, tuple[str, list[str]]] = {}
    for members in components.values():
        ordered_members = sorted(members)
        digest = hashlib.sha256("\0".join(ordered_members).encode("utf-8")).hexdigest()[:24]
        unit_id = f"review_{digest}"
        for finding_id in ordered_members:
            review_units[finding_id] = (unit_id, ordered_members)
    for refs in disagreement_references.values():
        refs.sort(key=lambda item: (str(item["disagreement_id"]), str(item["relationship_group_id"])))
    return references, conflicts, review_units, disagreement_references, incomplete_disagreement_ids


def _validated_disagreement_reference(
    disagreement: Mapping[str, Any], finding_ids: list[str],
) -> dict[str, Any] | None:
    disagreement_id = disagreement.get("disagreement_id")
    group_id = disagreement.get("relationship_group_id")
    differences = disagreement.get("differences")
    if (
        not isinstance(disagreement_id, str) or not _DISAGREEMENT_ID.fullmatch(disagreement_id)
        or not isinstance(group_id, str) or not _CORRELATION_ID.fullmatch(group_id)
        or len(finding_ids) != 2 or not isinstance(differences, Mapping) or not differences
    ):
        return None
    if any(not isinstance(field, str) for field in differences):
        return None
    fields = sorted(differences)
    if any(field not in _DISAGREEMENT_FIELDS for field in fields):
        return None
    if len(fields) != len(set(fields)):
        return None
    for field_name, allowed_values in _DISAGREEMENT_FIELDS.items():
        if field_name not in differences:
            continue
        values = differences[field_name]
        if not isinstance(values, Mapping) or set(values) != set(finding_ids):
            return None
        if any(not isinstance(value, str) or value not in allowed_values for value in values.values()):
            return None
        if len(set(values.values())) != 2:
            return None
    return {
        "disagreement_id": disagreement_id,
        "relationship_group_id": group_id,
        "conflicting_fields": fields,
        "differences": _plain_json(differences),
    }


def _unrecognized_rule(finding: Finding) -> bool:
    namespace, separator, detector_rule = finding.detector_id.partition(":")
    metadata_rule = finding.detector_metadata.get("rule_id")
    if namespace == "ast_context" and separator:
        evidence_rule = finding.evidence.ast_evidence_dict().get("rule_id")
        return (
            detector_rule not in _KNOWN_AST_RULES
            or metadata_rule != detector_rule
            or evidence_rule != detector_rule
        )
    if namespace == "baseline_pattern_rules" and separator:
        return detector_rule not in _KNOWN_BASELINE_RULES
    if namespace == "bandit" and separator:
        test_id = finding.detector_metadata.get("test_id", detector_rule)
        return not isinstance(test_id, str) or test_id.upper() not in _KNOWN_BANDIT_RULES
    if namespace == "java_context" and separator:
        evidence_rule = finding.evidence.ast_evidence_dict().get("rule_id")
        metadata_rule = finding.detector_metadata.get("rule_id")
        return (
            detector_rule not in _KNOWN_JAVA_RULES
            or finding.evidence.detector_id != "java_context"
            or evidence_rule != detector_rule
            or metadata_rule != detector_rule
        )
    return True


def _plain_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain_json(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return [_plain_json(item) for item in value]
    return value


def _variant_signature(finding: Finding) -> str:
    return json.dumps({
        "evidence_detector_id": finding.evidence.detector_id,
        "ast_evidence": finding.evidence.ast_evidence_dict(),
        "detector_metadata": _plain_json(finding.detector_metadata),
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class DecisionEngine(DecisionPolicy):
    """Apply the versioned deterministic Phase 2 triage policy."""

    policy_version = POLICY_VERSION

    def evaluate(
        self,
        findings: Sequence[Finding],
        *,
        validation_results: Mapping[str, ValidationResult | Mapping[str, Any]] | None = None,
        reconciliation: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if isinstance(findings, (str, bytes)) or not isinstance(findings, Sequence):
            raise TypeError("findings must be a sequence of Finding instances")
        if any(not isinstance(item, Finding) for item in findings):
            raise TypeError("findings must contain only Finding instances")
        if validation_results is not None and not isinstance(validation_results, Mapping):
            raise TypeError("validation_results must be a mapping or None")
        if reconciliation is not None and not isinstance(reconciliation, Mapping):
            raise TypeError("reconciliation must be a mapping or None")

        validation_results = validation_results or {}
        correlation_refs, conflict_ids, review_units, disagreement_refs, incomplete_disagreement_ids = _correlation_index(reconciliation)
        variants: dict[str, list[Finding]] = {}
        for item in findings:
            variants.setdefault(item.finding_id, []).append(item)
        ordered_findings = []
        ambiguous_ids: set[str] = set()
        for finding_id, items in sorted(variants.items()):
            signatures = {_variant_signature(item) for item in items}
            if len(signatures) > 1:
                ambiguous_ids.add(finding_id)
            ordered_findings.append(min(items, key=_variant_signature))

        decisions: dict[str, Any] = {}
        for finding in ordered_findings:
            assessment = _as_assessment(validation_results.get(finding.finding_id))
            status = assessment["status"] if assessment else "MISSING"
            grade = assessment["evidence_grade"] if assessment else EvidenceGrade.UNASSESSED.value
            reasons: list[str]

            if finding.finding_id in ambiguous_ids:
                outcome = "ABSTAIN"
                recommendation = Decision.ABSTAIN
                reasons = ["AMBIGUOUS_FINDING_ID_VARIANTS"]
                explanation = "Multiple candidates share this finding ID but disagree on evidence metadata; abstain pending review."
            elif finding.finding_id in incomplete_disagreement_ids:
                outcome = "ABSTAIN"
                recommendation = Decision.ABSTAIN
                reasons = ["INCOMPLETE_DISAGREEMENT_METADATA"]
                explanation = (
                    "Reconciliation indicates an assessment disagreement but lacks complete, consistent details. "
                    "Abstain rather than infer agreement or represent an incomplete conflict as confirmed."
                )
            elif finding.finding_id in conflict_ids:
                outcome = "CONFLICT_REVIEW"
                recommendation = Decision.ABSTAIN
                reasons = ["RELATED_ASSESSMENTS_DISAGREE"]
                conflict_fields = sorted({
                    field_name
                    for ref in disagreement_refs.get(finding.finding_id, [])
                    for field_name in ref["conflicting_fields"]
                })
                explanation = (
                    "Related findings have conflicting validation assessments. Keep this candidate abstained "
                    "pending human review; neither assessment is treated as authoritative."
                    + (" Conflicting fields: " + ", ".join(conflict_fields) + "." if conflict_fields else "")
                )
            elif assessment is not None and (
                status == ValidationStatus.UNSUPPORTED.value
                or grade == EvidenceGrade.NONE.value
                or assessment["recommended_decision"] == Decision.REJECT.value
            ):
                outcome = "UNSUPPORTED_EVIDENCE"
                recommendation = Decision.REJECT
                reasons = ["SUPPLIED_EVIDENCE_UNSUPPORTED"]
                explanation = (
                    "The supplied evidence is unsupported for this candidate. REJECT applies to the evidence, "
                    "not to the safety of the source or absence of other vulnerabilities."
                )
            elif _unrecognized_rule(finding):
                outcome = "ABSTAIN"
                recommendation = Decision.ABSTAIN
                reasons = ["UNRECOGNIZED_RULE"]
                explanation = "The detector rule is not recognized by this policy version; no optimistic recommendation is made."
            elif (
                assessment is not None
                and status == ValidationStatus.SUPPORTED.value
                and grade == EvidenceGrade.STRONG.value
                and assessment["recommended_decision"] == Decision.REPORT.value
            ):
                outcome = "HUMAN_REVIEW"
                recommendation = Decision.REPORT
                reasons = ["STRONG_CONSTRUCT_EVIDENCE_REQUIRES_REVIEW"]
                explanation = (
                    "Source evidence strongly supports the reported code construct and warrants human security "
                    "review; this recommendation does not confirm exploitability."
                )
            else:
                outcome = "ABSTAIN"
                recommendation = Decision.ABSTAIN
                if assessment is None:
                    reasons = ["VALIDATION_MISSING"]
                    explanation = "No usable validation result is available; retain the detector candidate as unassessed."
                elif grade in {EvidenceGrade.PARTIAL.value, EvidenceGrade.WEAK.value}:
                    reasons = ["EVIDENCE_INCOMPLETE_OR_AMBIGUOUS"]
                    details = []
                    if assessment["missing_evidence"]:
                        details.append("Missing evidence: " + "; ".join(assessment["missing_evidence"]))
                    if assessment["validation_reasons"]:
                        details.append("Validation reasons: " + "; ".join(assessment["validation_reasons"]))
                    explanation = "Available evidence is partial or weak; abstain until the uncertainty is assessed."
                    if details:
                        explanation += " " + " ".join(details) + "."
                elif status == ValidationStatus.INCONCLUSIVE.value or grade == EvidenceGrade.UNASSESSED.value:
                    reasons = ["VALIDATION_INCONCLUSIVE"]
                    explanation = "Validation did not resolve the candidate; keep the recommendation abstained."
                else:
                    reasons = ["POLICY_RULE_NOT_SATISFIED"]
                    explanation = "The conservative review threshold was not met; retain an abstained recommendation."

            if assessment is None:
                reasons.append("VALIDATION_MISSING")
            if finding.finding_id in incomplete_disagreement_ids and "INCOMPLETE_DISAGREEMENT_METADATA" not in reasons:
                reasons.append("INCOMPLETE_DISAGREEMENT_METADATA")
            refs = correlation_refs.get(finding.finding_id, [])
            if any(ref["relationship_type"] == "EXACT_DUPLICATE" for ref in refs):
                reasons.append("EXACT_DUPLICATE_GROUP_NO_EVIDENCE_MULTIPLIER")
            elif any(ref["relationship_type"] == "POTENTIALLY_RELATED" for ref in refs):
                reasons.append("POTENTIAL_RELATIONSHIP_UNCERTAIN")
            decisions[finding.finding_id] = {
                "finding_id": finding.finding_id,
                "policy_version": self.policy_version,
                "outcome": outcome,
                "recommended_decision": recommendation.value,
                "reason_codes": sorted(set(reasons)),
                "explanation": explanation,
                "validation_status": status,
                "evidence_grade": grade,
                "supporting_observations": assessment["supporting_observations"] if assessment else [],
                "missing_evidence": assessment["missing_evidence"] if assessment else [],
                "validation_reasons": assessment["validation_reasons"] if assessment else [],
                "correlation_references": refs,
                "disagreement_references": disagreement_refs.get(finding.finding_id, []),
                "review_unit_id": review_units.get(
                    finding.finding_id,
                    (f"finding_{finding.finding_id}", [finding.finding_id]),
                )[0],
                "review_unit_members": review_units.get(
                    finding.finding_id,
                    (f"finding_{finding.finding_id}", [finding.finding_id]),
                )[1],
            }
        return {
            "schema_version": "1.0",
            "policy_version": self.policy_version,
            "decisions": decisions,
        }
