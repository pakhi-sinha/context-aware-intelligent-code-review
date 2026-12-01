"""Synthetic contract tests for deterministic policy triage."""

from dataclasses import replace
import json
import unittest

from phase2.models import (
    Decision, Evidence, EvidenceGrade, Finding, SourceUnit, ValidationResult,
    ValidationStatus,
)
from phase2.detectors.ast_context import ASTContextDetector
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator
from phase2.policy import DecisionEngine

_TEST_DISAGREEMENT_ID = "dis_" + "a" * 24
_TEST_RELATIONSHIP_ID = "corr_" + "b" * 24


def _finding(unit, *, detector_id="ast_context:os_system", rule_id="os_system", line=1):
    lines = unit.source.splitlines()
    ast_data = {
        "rule_id": rule_id,
        "qualified_api": "os.system",
        "call_location": {"start_line": line, "end_line": line, "start_column": 0, "end_column": len(lines[line - 1])},
    }
    evidence = Evidence(line, line, lines[line - 1], detector_id.split(":", 1)[0], ast_data)
    return Finding(
        file=unit.file, commit_sha=unit.commit_sha, source_hash=unit.source_hash,
        start_line=line, end_line=line, category="Command execution", title="synthetic command call",
        evidence=evidence, detector_id=detector_id,
        detector_metadata={"rule_id": rule_id},
    )


def _validation(status, grade, decision=Decision.ABSTAIN, *, missing=(), reasons=()):
    return ValidationResult(
        status, grade, supporting_observations=("synthetic source evidence",),
        missing_evidence=missing, validation_reasons=reasons, recommended_decision=decision,
    )


class DecisionEngineTests(unittest.TestCase):
    def setUp(self):
        self.unit = SourceUnit("os.system(command)", "src/sample.py", "commit-a")
        self.finding = _finding(self.unit)
        self.engine = DecisionEngine()

    def _decision(self, finding=None, validation=None, reconciliation=None):
        finding = finding or self.finding
        inputs = {} if validation is None else {finding.finding_id: validation}
        return self.engine.evaluate((finding,), validation_results=inputs, reconciliation=reconciliation)["decisions"][finding.finding_id]

    def test_strong_supported_evidence_recommends_human_review(self):
        result = self._decision(validation=_validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT))
        self.assertEqual((result["outcome"], result["recommended_decision"]), ("HUMAN_REVIEW", "REPORT"))
        self.assertIn("STRONG_CONSTRUCT_EVIDENCE_REQUIRES_REVIEW", result["reason_codes"])
        self.assertIn("does not confirm exploitability", result["explanation"])

    def test_partial_and_weak_evidence_abstain(self):
        for grade in (EvidenceGrade.PARTIAL, EvidenceGrade.WEAK):
            with self.subTest(grade=grade):
                result = self._decision(validation=_validation(
                    ValidationStatus.INCONCLUSIVE, grade, missing=("input origin",),
                    reasons=("Source evidence does not establish input trust.",),
                ))
                self.assertEqual(result["outcome"], "ABSTAIN")
                self.assertEqual(result["recommended_decision"], "ABSTAIN")
                self.assertEqual(result["missing_evidence"], ["input origin"])
                self.assertEqual(result["validation_reasons"], ["Source evidence does not establish input trust."])
                self.assertIn("input origin", result["explanation"])

    def test_missing_validation_is_explicitly_unassessed(self):
        result = self._decision()
        self.assertEqual(result["validation_status"], "MISSING")
        self.assertEqual(result["evidence_grade"], "UNASSESSED")
        self.assertIn("VALIDATION_MISSING", result["reason_codes"])
        self.assertEqual(result["outcome"], "ABSTAIN")

    def test_unsupported_or_contradicted_evidence_rejects_only_the_evidence(self):
        for status, grade, decision in (
            (ValidationStatus.UNSUPPORTED, EvidenceGrade.NONE, Decision.REJECT),
            (ValidationStatus.UNSUPPORTED, EvidenceGrade.PARTIAL, Decision.ABSTAIN),
        ):
            with self.subTest(status=status, grade=grade):
                result = self._decision(validation=_validation(status, grade, decision))
                self.assertEqual(result["outcome"], "UNSUPPORTED_EVIDENCE")
                self.assertEqual(result["recommended_decision"], "REJECT")
                self.assertIn("not to the safety", result["explanation"])

    def test_conflicting_assessments_require_abstained_review(self):
        other_id = "f_peer"
        reconciliation = {
            "potential_relationships": [{
                "group_id": _TEST_RELATIONSHIP_ID,
                "finding_ids": [self.finding.finding_id, other_id],
            }],
            "assessment_disagreements": [{
                "finding_ids": [self.finding.finding_id, other_id],
                "disagreement_id": _TEST_DISAGREEMENT_ID,
                "relationship_group_id": _TEST_RELATIONSHIP_ID,
                "differences": {
                    "status": {self.finding.finding_id: "SUPPORTED", other_id: "INCONCLUSIVE"},
                    "evidence_grade": {self.finding.finding_id: "STRONG", other_id: "PARTIAL"},
                },
            }],
        }
        result = self._decision(
            validation=_validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT),
            reconciliation=reconciliation,
        )
        self.assertEqual(result["outcome"], "CONFLICT_REVIEW")
        self.assertEqual(result["recommended_decision"], "ABSTAIN")
        self.assertIn("RELATED_ASSESSMENTS_DISAGREE", result["reason_codes"])
        self.assertEqual(result["disagreement_references"][0]["disagreement_id"], _TEST_DISAGREEMENT_ID)
        self.assertEqual(result["disagreement_references"][0]["conflicting_fields"], ["evidence_grade", "status"])
        self.assertIn("evidence_grade, status", result["explanation"])

    def test_incomplete_disagreement_metadata_abstains_without_fabricated_reference(self):
        other_id = "f_peer"
        complete = {
            "finding_ids": [self.finding.finding_id, other_id],
            "disagreement_id": _TEST_DISAGREEMENT_ID,
            "relationship_group_id": _TEST_RELATIONSHIP_ID,
            "differences": {"status": {self.finding.finding_id: "SUPPORTED", other_id: "INCONCLUSIVE"}},
        }
        incomplete_cases = []
        empty_id = dict(complete, disagreement_id="")
        incomplete_cases.append(("empty identifier", empty_id))
        missing_id = dict(complete)
        missing_id.pop("disagreement_id")
        incomplete_cases.append(("missing identifier", missing_id))
        missing_differences = dict(complete)
        missing_differences.pop("differences")
        incomplete_cases.append(("missing differences", missing_differences))
        duplicate_id = dict(complete)
        duplicate_id["finding_ids"] = [self.finding.finding_id, self.finding.finding_id]
        incomplete_cases.append(("duplicate members", duplicate_id))
        reconciliation_base = {"potential_relationships": [{
            "group_id": _TEST_RELATIONSHIP_ID,
            "finding_ids": [self.finding.finding_id, other_id],
        }]}
        for label, disagreement in incomplete_cases:
            with self.subTest(case=label):
                reconciliation = dict(reconciliation_base, assessment_disagreements=[disagreement])
                result = self._decision(
                    validation=_validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT),
                    reconciliation=reconciliation,
                )
                self.assertEqual(result["outcome"], "ABSTAIN")
                self.assertEqual(result["recommended_decision"], "ABSTAIN")
                self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", result["reason_codes"])
                self.assertEqual(result["disagreement_references"], [])
                self.assertEqual(result["correlation_references"][0]["group_id"], _TEST_RELATIONSHIP_ID)

        without_relationship_group = self._decision(
            validation=_validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT),
            reconciliation={"assessment_disagreements": [complete]},
        )
        self.assertEqual(without_relationship_group["outcome"], "ABSTAIN")
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", without_relationship_group["reason_codes"])
        self.assertEqual(without_relationship_group["disagreement_references"], [])

    def test_duplicate_disagreement_ids_abstain(self):
        peers = ("f_peer_a", "f_peer_b")
        disagreements = []
        for index, peer in enumerate(peers):
            disagreements.append({
                "finding_ids": [self.finding.finding_id, peer],
                "disagreement_id": _TEST_DISAGREEMENT_ID,
                "relationship_group_id": "corr_" + ("c" if index == 0 else "d") * 24,
                "differences": {"status": {
                    self.finding.finding_id: "SUPPORTED", peer: "INCONCLUSIVE",
                }},
            })
        relationships = [{
            "group_id": disagreement["relationship_group_id"],
            "finding_ids": disagreement["finding_ids"],
        } for disagreement in disagreements]
        result = self._decision(reconciliation={
            "potential_relationships": relationships,
            "assessment_disagreements": disagreements,
        })
        self.assertEqual(result["outcome"], "ABSTAIN")
        self.assertEqual(result["recommended_decision"], "ABSTAIN")
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", result["reason_codes"])
        self.assertEqual(result["disagreement_references"], [])

    def test_distinct_disagreements_sharing_group_abstain_deterministically(self):
        peers = ("f_peer_a", "f_peer_b")
        group_id = "corr_" + "c" * 24
        disagreements = []
        for index, peer in enumerate(peers):
            disagreements.append({
                "finding_ids": [self.finding.finding_id, peer],
                "disagreement_id": "dis_" + ("d" if index == 0 else "e") * 24,
                "relationship_group_id": group_id,
                "differences": {"status": {
                    self.finding.finding_id: "SUPPORTED", peer: "INCONCLUSIVE",
                }},
            })
        relationships = [{"group_id": group_id, "finding_ids": [self.finding.finding_id, peer]} for peer in peers]
        reconciliation = {
            "potential_relationships": relationships,
            "assessment_disagreements": disagreements,
        }
        forward = self._decision(reconciliation=reconciliation)
        reverse = self._decision(reconciliation={
            "potential_relationships": list(reversed(relationships)),
            "assessment_disagreements": list(reversed(disagreements)),
        })
        self.assertEqual(forward, reverse)
        self.assertEqual(forward["outcome"], "ABSTAIN")
        self.assertEqual(forward["recommended_decision"], "ABSTAIN")
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", forward["reason_codes"])
        self.assertEqual(forward["disagreement_references"], [])

    def test_multiple_distinct_valid_disagreement_groups_remain_conflict_review(self):
        peers = ("f_peer_a", "f_peer_b")
        disagreements = []
        for index, peer in enumerate(peers):
            disagreements.append({
                "finding_ids": [self.finding.finding_id, peer],
                "disagreement_id": "dis_" + ("d" if index == 0 else "e") * 24,
                "relationship_group_id": "corr_" + ("f" if index == 0 else "1") * 24,
                "differences": {"status": {
                    self.finding.finding_id: "SUPPORTED", peer: "INCONCLUSIVE",
                }},
            })
        relationships = [{
            "group_id": item["relationship_group_id"], "finding_ids": item["finding_ids"],
        } for item in disagreements]
        reconciliation = {
            "potential_relationships": relationships,
            "assessment_disagreements": disagreements,
        }
        result = self._decision(reconciliation=reconciliation)
        self.assertEqual(result["outcome"], "CONFLICT_REVIEW")
        self.assertEqual(len(result["disagreement_references"]), 2)
        self.assertEqual(
            {item["relationship_group_id"] for item in result["disagreement_references"]},
            {item["relationship_group_id"] for item in disagreements},
        )
        self.assertEqual(result, self._decision(reconciliation={
            "potential_relationships": list(reversed(relationships)),
            "assessment_disagreements": list(reversed(disagreements)),
        }))

    def test_exact_duplicates_are_referenced_without_strength_multiplier(self):
        group = {"group_id": "corr_fixed", "finding_ids": [self.finding.finding_id]}
        result = self._decision(
            validation=_validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT),
            reconciliation={"exact_duplicate_groups": [group]},
        )
        self.assertEqual(result["outcome"], "HUMAN_REVIEW")
        self.assertEqual(result["correlation_references"][0]["group_id"], "corr_fixed")
        self.assertIn("EXACT_DUPLICATE_GROUP_NO_EVIDENCE_MULTIPLIER", result["reason_codes"])

    def test_exact_duplicate_findings_share_one_review_unit_but_keep_outcomes(self):
        other = _finding(self.unit, detector_id="baseline_pattern_rules:Use of os.system()", rule_id="os_system")
        assessment = _validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT)
        group = {"group_id": "corr_pair", "finding_ids": [self.finding.finding_id, other.finding_id]}
        results = {self.finding.finding_id: assessment, other.finding_id: assessment}
        evaluated = self.engine.evaluate(
            (other, self.finding), validation_results=results,
            reconciliation={"exact_duplicate_groups": [group]},
        )["decisions"]
        first, second = evaluated[self.finding.finding_id], evaluated[other.finding_id]
        self.assertEqual(first["outcome"], "HUMAN_REVIEW")
        self.assertEqual(second["outcome"], "HUMAN_REVIEW")
        self.assertEqual(first["review_unit_id"], second["review_unit_id"])
        self.assertEqual(set(first["review_unit_members"]), {self.finding.finding_id, other.finding_id})

    def test_potential_relationship_remains_uncertain(self):
        result = self._decision(reconciliation={"potential_relationships": [{
            "group_id": "corr_potential", "finding_ids": [self.finding.finding_id],
        }]})
        self.assertEqual(result["outcome"], "ABSTAIN")
        self.assertIn("POTENTIAL_RELATIONSHIP_UNCERTAIN", result["reason_codes"])
        self.assertEqual(result["correlation_references"][0]["relationship_type"], "POTENTIALLY_RELATED")

    def test_unknown_ast_rule_never_receives_optimistic_recommendation(self):
        unknown = _finding(self.unit, detector_id="ast_context:future_rule", rule_id="future_rule")
        strong = _validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT)
        result = self._decision(unknown, strong)
        self.assertEqual(result["outcome"], "ABSTAIN")
        self.assertEqual(result["recommended_decision"], "ABSTAIN")
        self.assertIn("UNRECOGNIZED_RULE", result["reason_codes"])

    def test_unknown_bandit_and_detector_rules_never_receive_optimistic_recommendation(self):
        strong = _validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT)
        for unknown in (
            replace(self.finding, detector_id="bandit:B999", detector_metadata={"test_id": "B999"}),
            replace(self.finding, detector_id="future_detector:rule", detector_metadata={}),
        ):
            with self.subTest(detector=unknown.detector_id):
                result = self._decision(unknown, strong)
                self.assertEqual(result["outcome"], "ABSTAIN")
                self.assertIn("UNRECOGNIZED_RULE", result["reason_codes"])

    def test_separate_related_findings_keep_separate_outcomes(self):
        other = _finding(self.unit, detector_id="baseline_pattern_rules:os.system", rule_id="os_system")
        results = {
            self.finding.finding_id: _validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT),
            other.finding_id: _validation(ValidationStatus.INCONCLUSIVE, EvidenceGrade.PARTIAL),
        }
        group = {"group_id": "corr_pair", "finding_ids": [self.finding.finding_id, other.finding_id]}
        evaluated = self.engine.evaluate((other, self.finding), validation_results=results,
                                         reconciliation={"exact_duplicate_groups": [group]})["decisions"]
        self.assertEqual(evaluated[self.finding.finding_id]["outcome"], "HUMAN_REVIEW")
        self.assertEqual(evaluated[other.finding_id]["outcome"], "ABSTAIN")
        self.assertEqual(len(evaluated), 2)

    def test_policy_is_deterministic_and_input_order_independent(self):
        other = _finding(self.unit, detector_id="baseline_pattern_rules:os.system", rule_id="os_system")
        first = self.engine.evaluate((self.finding, other))
        second = self.engine.evaluate((other, self.finding))
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        for item in first["decisions"].values():
            self.assertEqual(item["policy_version"], "2.6.1")
            self.assertNotIn("probability", json.dumps(item).casefold())
            self.assertNotIn("exploitable confirmed", item["explanation"].casefold())

    def test_explainability_records_are_deterministic(self):
        result = _validation(
            ValidationStatus.INCONCLUSIVE, EvidenceGrade.PARTIAL,
            missing=("command trust", "sanitization"),
            reasons=("Excerpt matches but trust is unknown.",),
        )
        first = self.engine.evaluate((self.finding,), validation_results={self.finding.finding_id: result})
        second = self.engine.evaluate((self.finding,), validation_results={self.finding.finding_id: result})
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_policy_does_not_mutate_findings_or_original_assessment(self):
        before = (self.finding, self.finding.decision, self.finding.evidence_grade, self.finding.evidence)
        validation = _validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT)
        self.engine.evaluate((self.finding,), validation_results={self.finding.finding_id: validation})
        self.assertEqual(before, (self.finding, self.finding.decision, self.finding.evidence_grade, self.finding.evidence))
        self.assertEqual(self.finding.decision, Decision.ABSTAIN)
        self.assertEqual(self.finding.evidence_grade, EvidenceGrade.UNASSESSED)

    def test_conflicting_variants_with_same_finding_id_abstain_order_independently(self):
        ast_data = self.finding.evidence.ast_evidence_dict()
        ast_data["qualified_api"] = "forged.system"
        altered = replace(self.finding, evidence=replace(self.finding.evidence, ast_evidence=ast_data))
        self.assertEqual(self.finding.finding_id, altered.finding_id)
        strong = _validation(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, Decision.REPORT)
        validation = {self.finding.finding_id: strong}
        forward = self.engine.evaluate((self.finding, altered), validation_results=validation)
        reverse = self.engine.evaluate((altered, self.finding), validation_results=validation)
        self.assertEqual(forward, reverse)
        result = forward["decisions"][self.finding.finding_id]
        self.assertEqual(result["outcome"], "ABSTAIN")
        self.assertIn("AMBIGUOUS_FINDING_ID_VARIANTS", result["reason_codes"])


class DecisionPolicyOrchestratorTests(unittest.TestCase):
    class Detector:
        detector_id = "synthetic"

        def __init__(self, finding):
            self.finding = finding

        def detect(self, source_unit):
            return (self.finding,)

    class BrokenPolicy:
        policy_version = "test"

        def evaluate(self, *args, **kwargs):
            raise RuntimeError("synthetic policy error")

    class InvalidPolicy:
        policy_version = "test"

        def __init__(self, value):
            self.value = value

        def evaluate(self, *args, **kwargs):
            return {"invalid": self.value}

    class StaticPolicy:
        policy_version = DecisionEngine.policy_version

        def __init__(self, output):
            self.output = output

        def evaluate(self, *args, **kwargs):
            return self.output

    class StaticCorrelator:
        correlator_id = "test_static_correlator"

        def __init__(self, output):
            self.output = output

        def correlate(self, *args, **kwargs):
            return self.output

    def setUp(self):
        self.unit = SourceUnit("os.system(command)", "src/sample.py", "commit-a")
        self.finding = _finding(self.unit)

    def _orchestrator(self, policy=None, correlator=None):
        return AnalysisOrchestrator(
            custom_detector=self.Detector(self.finding), ast_detector=self.Detector(self.finding),
            finding_correlator=correlator, decision_engine=policy,
        )

    def _complete_disagreement_inputs(self):
        peer_id = "f_peer"
        correlation = {
            "schema_version": "1.0",
            "correlator_id": "test_static_correlator",
            "exact_duplicate_groups": [],
            "potential_relationships": [{
                "group_id": _TEST_RELATIONSHIP_ID,
                "finding_ids": [self.finding.finding_id, peer_id],
            }],
            "assessment_disagreements": [{
                "disagreement_id": _TEST_DISAGREEMENT_ID,
                "relationship_group_id": _TEST_RELATIONSHIP_ID,
                "finding_ids": [self.finding.finding_id, peer_id],
                "differences": {
                    "status": {self.finding.finding_id: "SUPPORTED", peer_id: "INCONCLUSIVE"},
                    "evidence_grade": {self.finding.finding_id: "STRONG", peer_id: "PARTIAL"},
                },
            }],
            "finding_relationships": {},
        }
        policy_result = DecisionEngine().evaluate((self.finding,), reconciliation=correlation)
        return correlation, policy_result

    def test_policy_option_is_disabled_by_default(self):
        self.assertFalse(AnalysisOptions().run_decision_policy)
        report = self._orchestrator().analyze(self.unit, AnalysisOptions(run_bandit=False))
        self.assertNotIn("decision_policy", report.metadata)

    def test_enabled_policy_works_without_validation_or_reconciliation(self):
        report = self._orchestrator().analyze(
            self.unit,
            AnalysisOptions(run_custom_analyzer=True, run_bandit=False, run_decision_policy=True),
        )
        policy = report.metadata["decision_policy"]
        self.assertEqual(len(policy["decisions"]), 1)
        item = next(iter(policy["decisions"].values()))
        self.assertEqual(item["validation_status"], "MISSING")
        self.assertNotIn("validation_results", report.metadata)
        self.assertNotIn("finding_reconciliation", report.metadata)
        self.assertIsInstance(report.to_json(), str)

    def test_valid_complete_policy_output_is_accepted(self):
        output = DecisionEngine().evaluate((self.finding,))
        report = self._orchestrator(self.StaticPolicy(output)).analyze(
            self.unit, AnalysisOptions(run_bandit=False, run_decision_policy=True),
        )
        self.assertEqual(report.to_dict()["metadata"]["decision_policy"], output)
        self.assertEqual(set(output["decisions"]), {self.finding.finding_id})

    def test_valid_disagreement_reference_is_accepted(self):
        correlation, output = self._complete_disagreement_inputs()
        report = self._orchestrator(
            self.StaticPolicy(output), self.StaticCorrelator(correlation),
        ).analyze(
            self.unit,
            AnalysisOptions(run_bandit=False, run_finding_reconciliation=True, run_decision_policy=True),
        )
        decision = report.to_dict()["metadata"]["decision_policy"]["decisions"][self.finding.finding_id]
        reference = decision["disagreement_references"][0]
        self.assertEqual(reference["disagreement_id"], _TEST_DISAGREEMENT_ID)
        self.assertEqual(reference["conflicting_fields"], ["evidence_grade", "status"])
        self.assertEqual(set(reference["differences"]), set(reference["conflicting_fields"]))
        self.assertEqual(decision["outcome"], "CONFLICT_REVIEW")

    def test_duplicate_relationship_group_disagreement_abstention_is_accepted(self):
        peer_a, peer_b = "f_peer_a", "f_peer_b"
        group_id = "corr_" + "c" * 24
        disagreements = []
        relationships = []
        for index, peer in enumerate((peer_a, peer_b)):
            members = [self.finding.finding_id, peer]
            disagreements.append({
                "disagreement_id": "dis_" + ("d" if index == 0 else "e") * 24,
                "relationship_group_id": group_id,
                "finding_ids": members,
                "differences": {"status": {
                    self.finding.finding_id: "SUPPORTED", peer: "INCONCLUSIVE",
                }},
            })
            relationships.append({"group_id": group_id, "finding_ids": members})
        correlation = {
            "schema_version": "1.0", "correlator_id": "test_static_correlator",
            "exact_duplicate_groups": [], "potential_relationships": relationships,
            "assessment_disagreements": disagreements, "finding_relationships": {},
        }
        report = self._orchestrator(
            DecisionEngine(), self.StaticCorrelator(correlation),
        ).analyze(
            self.unit,
            AnalysisOptions(run_bandit=False, run_finding_reconciliation=True, run_decision_policy=True),
        )
        self.assertEqual(report.findings, (self.finding,))
        decision_policy = report.to_dict()["metadata"]["decision_policy"]
        self.assertNotEqual(decision_policy.get("status"), "ERROR")
        decision = decision_policy["decisions"][self.finding.finding_id]
        self.assertEqual(decision["outcome"], "ABSTAIN")
        self.assertEqual(decision["recommended_decision"], "ABSTAIN")
        self.assertIn("INCOMPLETE_DISAGREEMENT_METADATA", decision["reason_codes"])
        self.assertEqual(decision["disagreement_references"], [])
        self.assertEqual(report.to_dict()["metadata"]["finding_reconciliation"], correlation)
        self.assertIsInstance(report.to_json(), str)

    def test_policy_integrates_successfully_with_validation_and_reconciliation(self):
        unit = SourceUnit("eval(data)", "src/policy.py", "commit-policy")
        ast_finding = ASTContextDetector().detect(unit)[0]
        baseline_evidence = Evidence(1, 1, "eval(data)", "baseline_pattern_rules")
        baseline = Finding(
            file=unit.file, commit_sha=unit.commit_sha, source_hash=unit.source_hash,
            start_line=1, end_line=1, category="Dynamic execution", title="Use of eval()",
            evidence=baseline_evidence, detector_id="baseline_pattern_rules:Use of eval()",
        )
        orchestrator = AnalysisOrchestrator(
            custom_detector=self.Detector(baseline), ast_detector=self.Detector(ast_finding),
        )
        report = orchestrator.analyze(
            unit,
            AnalysisOptions(
                run_custom_analyzer=True, run_bandit=False, run_ast_context=True,
                run_evidence_validation=True, run_finding_reconciliation=True,
                run_decision_policy=True,
            ),
        )
        self.assertEqual(len(report.findings), 2)
        self.assertIn("validation_results", report.metadata)
        self.assertEqual(len(report.metadata["finding_reconciliation"]["exact_duplicate_groups"]), 1)
        decisions = report.metadata["decision_policy"]["decisions"]
        self.assertEqual(set(decisions), {item.finding_id for item in report.findings})
        self.assertTrue(all(item["outcome"] == "CONFLICT_REVIEW" for item in decisions.values()))
        self.assertTrue(all(item["disagreement_references"] for item in decisions.values()))

    def test_incomplete_or_malformed_json_policy_outputs_are_errors(self):
        valid = DecisionEngine().evaluate((self.finding,))
        mutations = []

        missing_version = dict(valid)
        missing_version.pop("policy_version")
        mutations.append(("missing version", missing_version))

        missing_decision = dict(valid)
        missing_decision["decisions"] = {}
        mutations.append(("missing decision", missing_decision))

        unknown_id = dict(valid)
        unknown_id["decisions"] = dict(valid["decisions"])
        unknown_id["decisions"]["f_unknown"] = dict(next(iter(valid["decisions"].values())), finding_id="f_unknown")
        mutations.append(("unknown finding", unknown_id))

        invalid_outcome = dict(valid)
        invalid_outcome["decisions"] = dict(valid["decisions"])
        record = dict(next(iter(valid["decisions"].values())), outcome="CONFIRMED")
        invalid_outcome["decisions"][self.finding.finding_id] = record
        mutations.append(("invalid outcome", invalid_outcome))

        incomplete_json = {"schema_version": "1.0", "policy_version": self.StaticPolicy.policy_version, "decisions": {}}
        mutations.append(("JSON-compatible incomplete mapping", incomplete_json))

        for label, output in mutations:
            with self.subTest(case=label):
                report = self._orchestrator(self.StaticPolicy(output)).analyze(
                    self.unit,
                    AnalysisOptions(run_bandit=False, run_evidence_validation=True,
                                    run_finding_reconciliation=True, run_decision_policy=True),
                )
                self.assertEqual(report.findings, (self.finding,))
                self.assertIn("validation_results", report.metadata)
                self.assertIn("finding_reconciliation", report.metadata)
                self.assertEqual(report.metadata["decision_policy"]["status"], "ERROR")
                self.assertIsInstance(report.to_json(), str)

    def test_malformed_disagreement_references_fail_isolated_and_preserve_prior_metadata(self):
        correlation, valid = self._complete_disagreement_inputs()
        mutations = []

        def changed(label, mutate):
            output = json.loads(json.dumps(valid))
            refs = output["decisions"][self.finding.finding_id]["disagreement_references"]
            mutate(refs[0])
            mutations.append((label, output))

        changed("empty identifier", lambda ref: ref.update(disagreement_id=""))
        changed("missing identifier", lambda ref: ref.pop("disagreement_id"))
        changed("empty fields", lambda ref: ref.update(conflicting_fields=[]))
        changed("mismatched fields", lambda ref: ref.update(conflicting_fields=["status"]))
        changed("missing differences", lambda ref: ref.pop("differences"))
        output = json.loads(json.dumps(valid))
        refs = output["decisions"][self.finding.finding_id]["disagreement_references"]
        refs.append(dict(refs[0]))
        mutations.append(("duplicate reference", output))

        prior_metadata = None
        for label, output in mutations:
            with self.subTest(case=label):
                report = self._orchestrator(
                    self.StaticPolicy(output), self.StaticCorrelator(correlation),
                ).analyze(
                    self.unit,
                    AnalysisOptions(run_bandit=False, run_evidence_validation=True,
                                    run_finding_reconciliation=True, run_decision_policy=True),
                )
                self.assertEqual(report.findings, (self.finding,))
                self.assertEqual(report.to_dict()["metadata"]["decision_policy"]["status"], "ERROR")
                metadata = report.to_dict()["metadata"]
                self.assertIn("validation_results", metadata)
                self.assertEqual(metadata["finding_reconciliation"], correlation)
                snapshot = (metadata["validation_results"], metadata["finding_reconciliation"])
                if prior_metadata is None:
                    prior_metadata = snapshot
                else:
                    self.assertEqual(snapshot, prior_metadata)
                self.assertIsInstance(report.to_json(), str)

    def test_policy_exception_preserves_findings_and_validation_results(self):
        report = self._orchestrator(self.BrokenPolicy()).analyze(
            self.unit,
            AnalysisOptions(run_bandit=False, run_evidence_validation=True, run_decision_policy=True),
        )
        self.assertEqual(report.findings, (self.finding,))
        self.assertIn("validation_results", report.metadata)
        self.assertEqual(report.metadata["decision_policy"]["status"], "ERROR")
        self.assertIsInstance(report.to_json(), str)

    def test_non_json_policy_output_is_isolated_and_report_stays_serializable(self):
        for invalid in (object(), float("nan")):
            with self.subTest(value=type(invalid).__name__):
                report = self._orchestrator(self.InvalidPolicy(invalid)).analyze(
                    self.unit,
                    AnalysisOptions(run_bandit=False, run_evidence_validation=True,
                                    run_finding_reconciliation=True, run_decision_policy=True),
                )
                self.assertEqual(report.findings, (self.finding,))
                self.assertIn("validation_results", report.metadata)
                self.assertIn("finding_reconciliation", report.metadata)
                self.assertEqual(report.metadata["decision_policy"]["status"], "ERROR")
                self.assertIsInstance(report.to_json(), str)

    def test_invalid_policy_version_cannot_break_failure_isolation(self):
        policy = self.InvalidPolicy(object())
        policy.policy_version = object()
        report = self._orchestrator(policy).analyze(
            self.unit,
            AnalysisOptions(run_bandit=False, run_decision_policy=True),
        )
        self.assertEqual(report.metadata["decision_policy"]["status"], "ERROR")
        self.assertEqual(report.metadata["decision_policy"]["policy_id"], "InvalidPolicy")
        self.assertIsInstance(report.to_json(), str)


if __name__ == "__main__":
    unittest.main()
