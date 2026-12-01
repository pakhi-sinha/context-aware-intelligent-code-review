"""Synthetic tests for deterministic finding correlation and orchestration."""

from dataclasses import replace
import json
import unittest

from phase2.detectors.ast_context import ASTContextDetector
from phase2.models import (
    Decision, Evidence, EvidenceGrade, Finding, SourceUnit, ValidationResult,
    ValidationStatus,
)
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator
from phase2.reconciliation.finding_correlator import FindingCorrelator


def _finding(unit, *, detector_id, category="Dynamic execution", title="synthetic", start=1, end=1,
             evidence_text=None, ast=None, detector_metadata=None):
    if end is None:
        end = start
    lines = unit.source.splitlines()
    excerpt = evidence_text if evidence_text is not None else "\n".join(lines[start - 1:end]).strip()
    evidence = Evidence(
        start_line=start,
        end_line=end,
        excerpt=excerpt,
        detector_id=detector_id.split(":", 1)[0],
        ast_evidence=ast or {},
    )
    return Finding(
        file=unit.file,
        commit_sha=unit.commit_sha,
        source_hash=unit.source_hash,
        start_line=start,
        end_line=end,
        category=category,
        title=title,
        evidence=evidence,
        detector_id=detector_id,
        detector_metadata=detector_metadata or {},
    )


def _ast_findings(source):
    unit = SourceUnit(source, "src/sample.py", "revision-a")
    return unit, tuple(ASTContextDetector().detect(unit))


class FindingCorrelatorTests(unittest.TestCase):
    def setUp(self):
        self.correlator = FindingCorrelator()

    def test_ast_and_baseline_same_construct_are_exact_duplicates(self):
        unit, (ast_finding,) = _ast_findings("eval(user_input)")
        baseline = _finding(
            unit, detector_id="baseline_pattern_rules:Use of eval()",
            title="Use of eval()", evidence_text="eval(user_input)",
        )
        result = self.correlator.correlate((ast_finding, baseline))
        groups = result["exact_duplicate_groups"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(set(groups[0]["finding_ids"]), {ast_finding.finding_id, baseline.finding_id})
        self.assertEqual(groups[0]["relationship_type"], "EXACT_DUPLICATE")

    def test_ast_and_bandit_same_construct_are_exact_duplicates(self):
        unit, (ast_finding,) = _ast_findings("eval(user_input)")
        bandit = _finding(
            unit, detector_id="bandit:B307", category="blacklist", title="blacklisted call",
            evidence_text="eval(user_input)", detector_metadata={"engine": "bandit", "test_id": "B307"},
        )
        result = self.correlator.correlate((bandit, ast_finding))
        self.assertEqual(len(result["exact_duplicate_groups"]), 1)

    def test_ast_and_baseline_os_system_are_exact_duplicates(self):
        unit, (ast_finding,) = _ast_findings("import os\nos.system(command)")
        baseline = _finding(
            unit, detector_id="baseline_pattern_rules:Use of os.system()",
            category="Command injection", title="Use of os.system()", start=2, end=None,
            evidence_text="os.system(command)",
        )
        result = self.correlator.correlate((ast_finding, baseline))
        self.assertEqual(len(result["exact_duplicate_groups"]), 1)
        self.assertEqual(set(result["exact_duplicate_groups"][0]["finding_ids"]),
                         {ast_finding.finding_id, baseline.finding_id})

    def test_ast_and_baseline_subprocess_shell_true_are_exact_duplicates(self):
        unit, (ast_finding,) = _ast_findings("import subprocess\nsubprocess.Popen(command, shell=True)")
        baseline = _finding(
            unit, detector_id="baseline_pattern_rules:Shell enabled in subprocess",
            category="Command injection", title="Shell enabled in subprocess", start=2, end=None,
            evidence_text="subprocess.Popen(command, shell=True)",
        )
        result = self.correlator.correlate((baseline, ast_finding))
        self.assertEqual(len(result["exact_duplicate_groups"]), 1)

    def test_bandit_exec_and_ast_exec_are_exact_duplicates(self):
        unit, (ast_finding,) = _ast_findings("exec(program)")
        bandit = _finding(
            unit, detector_id="bandit:B102", category="blacklist", title="exec used",
            evidence_text="exec(program)", detector_metadata={"engine": "bandit", "test_id": "B102"},
        )
        result = self.correlator.correlate((ast_finding, bandit))
        self.assertEqual(len(result["exact_duplicate_groups"]), 1)

    def test_baseline_and_bandit_exec_are_exact_duplicates(self):
        unit = SourceUnit("exec(program)", "src/sample.py", "revision-a")
        baseline = _finding(
            unit, detector_id="baseline_pattern_rules:Use of exec()", title="Use of exec()",
            category="Dynamic execution", evidence_text="exec(program)",
        )
        bandit = _finding(
            unit, detector_id="bandit:B102", category="blacklist", title="exec used",
            evidence_text="exec(program)", detector_metadata={"engine": "bandit", "test_id": "B102"},
        )
        self.assertEqual(len(self.correlator.correlate((baseline, bandit))["exact_duplicate_groups"]), 1)

    def test_bandit_subprocess_shell_true_and_ast_are_exact_duplicates(self):
        unit, (ast_finding,) = _ast_findings("import subprocess\nsubprocess.Popen(command, shell=True)")
        bandit = _finding(
            unit, detector_id="bandit:B602", category="blacklist", title="shell enabled",
            evidence_text="subprocess.Popen(command, shell=True)", detector_metadata={"engine": "bandit", "test_id": "B602"},
            start=2, end=None,
        )
        result = self.correlator.correlate((bandit, ast_finding))
        self.assertEqual(len(result["exact_duplicate_groups"]), 1)

    def test_bandit_pickle_load_and_loads_match_ast_operations(self):
        for method, argument in (("load", "handle"), ("loads", "payload")):
            with self.subTest(method=method):
                unit, (ast_finding,) = _ast_findings(f"import pickle\npickle.{method}({argument})")
                bandit = _finding(
                    unit, detector_id="bandit:B301", category="blacklist", title="unsafe pickle",
                    evidence_text=f"pickle.{method}({argument})",
                    detector_metadata={"engine": "bandit", "test_id": "B301"}, start=2, end=None,
                )
                result = self.correlator.correlate((ast_finding, bandit))
                self.assertEqual(len(result["exact_duplicate_groups"]), 1)

    def test_baseline_and_bandit_pickle_load_and_loads_are_exact_duplicates(self):
        for method, argument in (("load", "handle"), ("loads", "payload")):
            with self.subTest(method=method):
                line = f"pickle.{method}({argument})"
                unit = SourceUnit(line, "src/sample.py", "revision-a")
                baseline = _finding(
                    unit, detector_id="baseline_pattern_rules:Pickle deserialization",
                    category="Unsafe deserialization", title="Pickle deserialization", evidence_text=line,
                )
                bandit = _finding(
                    unit, detector_id="bandit:B301", category="blacklist", title="unsafe pickle",
                    evidence_text=line, detector_metadata={"engine": "bandit", "test_id": "B301"},
                )
                result = self.correlator.correlate((baseline, bandit))
                self.assertEqual(len(result["exact_duplicate_groups"]), 1)

    def test_same_line_different_security_operations_are_not_grouped(self):
        unit, findings = _ast_findings("eval(data); exec(code)")
        self.assertEqual(len(findings), 2)
        result = self.correlator.correlate(findings)
        self.assertEqual(result["exact_duplicate_groups"], [])
        self.assertEqual(result["potential_relationships"], [])

    def test_dynamic_execution_is_not_related_to_command_injection_on_same_line(self):
        unit, ast_findings = _ast_findings("exec(program); os.system(command)")
        os_finding = next(item for item in ast_findings if item.detector_metadata["rule_id"] == "os_system")
        exec_finding = next(item for item in ast_findings if item.detector_metadata["rule_id"] == "builtin_exec")
        baseline = _finding(
            unit, detector_id="baseline_pattern_rules:Use of os.system()",
            category="Command injection", title="Use of os.system()",
            evidence_text="exec(program); os.system(command)",
        )
        result = self.correlator.correlate((exec_finding, os_finding, baseline))
        self.assertEqual(len(result["exact_duplicate_groups"]), 1)
        self.assertEqual(set(result["exact_duplicate_groups"][0]["finding_ids"]),
                         {os_finding.finding_id, baseline.finding_id})
        self.assertEqual(result["potential_relationships"], [])

    def test_same_operation_with_overlapping_but_different_ranges_is_potential(self):
        unit, (candidate,) = _ast_findings("import os\nos.system(command)")
        wide = replace(
            candidate,
            start_line=1,
            end_line=2,
            evidence=replace(candidate.evidence, start_line=1, end_line=2, excerpt="import os\nos.system(command)"),
        )
        result = self.correlator.correlate((candidate, wide))
        self.assertEqual(result["exact_duplicate_groups"], [])
        self.assertEqual(len(result["potential_relationships"]), 1)

    def test_same_line_related_operation_with_shared_callsite_is_potential(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        altered = replace(
            candidate,
            detector_id="ast_context:reviewed_eval_alias",
            detector_metadata={"rule_id": "builtin_eval"},
        )
        # Different detector IDs keep identities separate while the shared AST
        # operation and call location provide a potential, not exact, relation.
        result = self.correlator.correlate((candidate, altered))
        self.assertEqual(result["exact_duplicate_groups"], [])
        self.assertEqual(len(result["potential_relationships"]), 1)

    def test_incomplete_operation_evidence_creates_only_potential_relationship(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        incomplete = _finding(
            unit, detector_id="custom_unknown:rule", title="unclassified dynamic construct",
            category="Dynamic execution", evidence_text="eval(data)",
        )
        result = self.correlator.correlate((candidate, incomplete))
        self.assertEqual(result["exact_duplicate_groups"], [])
        self.assertEqual(len(result["potential_relationships"]), 1)

    def test_malformed_optional_ast_metadata_is_treated_as_incomplete(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        incomplete = _finding(
            unit, detector_id="ast_context:unknown", title="unclassified dynamic construct",
            category="Dynamic execution", evidence_text="eval(data)", ast={"rule_id": []},
        )
        result = self.correlator.correlate((candidate, incomplete))
        self.assertEqual(result["exact_duplicate_groups"], [])
        self.assertEqual(len(result["potential_relationships"]), 1)

    def test_different_file_commit_or_source_hash_never_correlate(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        alternatives = (
            replace(_finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()"), file="other.py"),
            replace(_finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()"), commit_sha="revision-b"),
            replace(_finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()"), source_hash="different-hash"),
        )
        for alternative in alternatives:
            with self.subTest(identity=(alternative.file, alternative.commit_sha, alternative.source_hash)):
                result = self.correlator.correlate((candidate, alternative))
                self.assertEqual(result["exact_duplicate_groups"], [])
                self.assertEqual(result["potential_relationships"], [])

    def test_different_rule_identity_does_not_become_exact_duplicate(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        other_rule = _finding(
            unit, detector_id="bandit:B102", title="different rule", evidence_text="eval(data)",
            detector_metadata={"test_id": "B102"},
        )
        result = self.correlator.correlate((candidate, other_rule))
        self.assertEqual(result["exact_duplicate_groups"], [])
        self.assertEqual(result["potential_relationships"], [])

    def test_normalized_equivalent_file_paths_can_correlate(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        baseline = _finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()")
        baseline = replace(baseline, file="src/./sample.py")
        result = self.correlator.correlate((candidate, baseline))
        self.assertEqual(len(result["exact_duplicate_groups"]), 1)

    def test_missing_validation_is_explicit_and_not_a_disagreement(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        baseline = _finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()")
        group = self.correlator.correlate((candidate, baseline))["exact_duplicate_groups"][0]
        self.assertTrue(all(item["availability"] == "MISSING" for item in group["assessments"].values()))
        self.assertEqual(self.correlator.correlate((candidate, baseline))["assessment_disagreements"], [])

    def test_assessment_disagreement_is_separate_and_preserves_assessments(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        baseline = _finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()")
        inputs = {
            candidate.finding_id: ValidationResult(ValidationStatus.SUPPORTED, EvidenceGrade.STRONG, recommended_decision=Decision.REPORT),
            baseline.finding_id: ValidationResult(ValidationStatus.INCONCLUSIVE, EvidenceGrade.PARTIAL, recommended_decision=Decision.ABSTAIN),
        }
        result = self.correlator.correlate((candidate, baseline), inputs)
        self.assertEqual(len(result["assessment_disagreements"]), 1)
        disagreement = result["assessment_disagreements"][0]
        self.assertIn("evidence_grade", disagreement["differences"])
        self.assertIn("status", disagreement["differences"])
        self.assertIn("recommended_decision", disagreement["differences"])
        self.assertEqual(candidate.decision, Decision.ABSTAIN)
        self.assertEqual(candidate.evidence_grade, EvidenceGrade.UNASSESSED)
        self.assertEqual(baseline.decision, Decision.ABSTAIN)

    def test_matching_assessments_do_not_create_disagreement(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        baseline = _finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()")
        result_value = ValidationResult(ValidationStatus.INCONCLUSIVE, EvidenceGrade.PARTIAL)
        results = {candidate.finding_id: result_value, baseline.finding_id: result_value}
        result = self.correlator.correlate((candidate, baseline), results)
        self.assertEqual(result["assessment_disagreements"], [])

    def test_identifiers_and_output_are_deterministic_and_order_independent(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        baseline = _finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()")
        first = self.correlator.correlate((candidate, baseline))
        second = self.correlator.correlate((baseline, candidate))
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        repeated = self.correlator.correlate((candidate, baseline))
        self.assertEqual(first["exact_duplicate_groups"][0]["group_id"], repeated["exact_duplicate_groups"][0]["group_id"])

    def test_conflicting_variants_with_same_finding_id_are_order_independent(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        ast_data = candidate.evidence.ast_evidence_dict()
        ast_data["qualified_api"] = "forged.eval"
        conflicting_variant = replace(
            candidate,
            evidence=replace(candidate.evidence, ast_evidence=ast_data),
        )
        self.assertEqual(candidate.finding_id, conflicting_variant.finding_id)
        baseline = _finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()")
        forward = self.correlator.correlate((candidate, conflicting_variant, baseline))
        reverse = self.correlator.correlate((baseline, conflicting_variant, candidate))
        self.assertEqual(forward, reverse)
        self.assertEqual(forward["exact_duplicate_groups"], [])
        self.assertEqual(len(forward["potential_relationships"]), 1)

    def test_correlator_preserves_every_original_finding_and_metadata(self):
        unit, (candidate,) = _ast_findings("eval(data)")
        baseline = _finding(unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()")
        before = tuple((item.finding_id, item.evidence, item.detector_metadata, item.decision, item.evidence_grade) for item in (candidate, baseline))
        result = self.correlator.correlate((candidate, baseline))
        after = tuple((item.finding_id, item.evidence, item.detector_metadata, item.decision, item.evidence_grade) for item in (candidate, baseline))
        self.assertEqual(before, after)
        self.assertEqual({candidate.finding_id, baseline.finding_id}, set(result["finding_relationships"]))


class ReconciliationOrchestratorTests(unittest.TestCase):
    def setUp(self):
        self.unit, findings = _ast_findings("eval(data)")
        self.ast_finding = findings[0]
        self.baseline_finding = _finding(
            self.unit, detector_id="baseline_pattern_rules:Use of eval()", title="Use of eval()",
        )

    class Detector:
        detector_id = "synthetic"

        def __init__(self, finding):
            self.finding = finding

        def detect(self, source_unit):
            return (self.finding,)

    def test_reconciliation_is_disabled_by_default(self):
        self.assertFalse(AnalysisOptions().run_finding_reconciliation)
        orchestrator = AnalysisOrchestrator(
            custom_detector=self.Detector(self.baseline_finding),
            ast_detector=self.Detector(self.ast_finding),
        )
        report = orchestrator.analyze(
            self.unit,
            AnalysisOptions(run_custom_analyzer=True, run_bandit=False, run_ast_context=True),
        )
        self.assertNotIn("finding_reconciliation", report.metadata)
        self.assertEqual(len(report.findings), 2)

    def test_enabled_reconciliation_preserves_validation_metadata_and_missing_states(self):
        orchestrator = AnalysisOrchestrator(
            custom_detector=self.Detector(self.baseline_finding),
            ast_detector=self.Detector(self.ast_finding),
        )
        report = orchestrator.analyze(
            self.unit,
            AnalysisOptions(
                run_custom_analyzer=True, run_bandit=False, run_ast_context=True,
                run_evidence_validation=True, run_finding_reconciliation=True,
            ),
        )
        self.assertIn("validation_results", report.metadata)
        reconciliation = report.metadata["finding_reconciliation"]
        self.assertEqual(len(reconciliation["exact_duplicate_groups"]), 1)
        assessments = reconciliation["exact_duplicate_groups"][0]["assessments"]
        self.assertTrue(all(value["availability"] == "AVAILABLE" for value in assessments.values()))
        self.assertEqual(len(report.findings), 2)

    def test_enabled_reconciliation_without_validation_marks_assessments_missing(self):
        orchestrator = AnalysisOrchestrator(
            custom_detector=self.Detector(self.baseline_finding),
            ast_detector=self.Detector(self.ast_finding),
        )
        report = orchestrator.analyze(
            self.unit,
            AnalysisOptions(
                run_custom_analyzer=True, run_bandit=False, run_ast_context=True,
                run_finding_reconciliation=True,
            ),
        )
        assessments = report.metadata["finding_reconciliation"]["exact_duplicate_groups"][0]["assessments"]
        self.assertTrue(all(value["availability"] == "MISSING" for value in assessments.values()))

    def test_correlator_failure_does_not_remove_findings_or_validation_metadata(self):
        class BrokenCorrelator:
            correlator_id = "broken"

            def correlate(self, findings, validation_results=None):
                raise RuntimeError("synthetic reconciliation failure")

        orchestrator = AnalysisOrchestrator(
            custom_detector=self.Detector(self.baseline_finding),
            ast_detector=self.Detector(self.ast_finding),
            finding_correlator=BrokenCorrelator(),
        )
        report = orchestrator.analyze(
            self.unit,
            AnalysisOptions(
                run_custom_analyzer=True, run_bandit=False, run_ast_context=True,
                run_evidence_validation=True, run_finding_reconciliation=True,
            ),
        )
        self.assertEqual(len(report.findings), 2)
        self.assertIn("validation_results", report.metadata)
        self.assertEqual(report.metadata["finding_reconciliation"]["status"], "ERROR")
        self.assertEqual(report.metadata["finding_reconciliation"]["error_type"], "RuntimeError")

    def test_non_json_correlator_output_is_isolated_and_report_remains_serializable(self):
        class InvalidOutputCorrelator:
            correlator_id = "invalid_output"

            def __init__(self, value):
                self.value = value

            def correlate(self, findings, validation_results=None):
                return {"invalid_value": self.value}

        for invalid_value in (object(), float("nan")):
            with self.subTest(value_type=type(invalid_value).__name__):
                orchestrator = AnalysisOrchestrator(
                    custom_detector=self.Detector(self.baseline_finding),
                    ast_detector=self.Detector(self.ast_finding),
                    finding_correlator=InvalidOutputCorrelator(invalid_value),
                )
                report = orchestrator.analyze(
                    self.unit,
                    AnalysisOptions(
                        run_custom_analyzer=True, run_bandit=False, run_ast_context=True,
                        run_evidence_validation=True, run_finding_reconciliation=True,
                    ),
                )
                self.assertEqual(len(report.findings), 2)
                self.assertEqual(
                    {item.finding_id: item for item in report.findings},
                    {item.finding_id: item for item in (self.baseline_finding, self.ast_finding)},
                )
                self.assertIn("validation_results", report.metadata)
                self.assertEqual(report.metadata["finding_reconciliation"]["status"], "ERROR")
                self.assertIn(report.metadata["finding_reconciliation"]["error_type"], {"TypeError", "ValueError"})
                self.assertIsInstance(report.to_json(), str)


if __name__ == "__main__":
    unittest.main()
