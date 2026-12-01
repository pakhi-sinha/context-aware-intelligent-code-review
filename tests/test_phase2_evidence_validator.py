"""Synthetic tests for deterministic Phase 2 evidence validation."""

from dataclasses import replace
import unittest

from phase2.detectors.ast_context import ASTContextDetector
from phase2.models import (
    Decision, Evidence, EvidenceGrade, Finding, SourceUnit, ValidationStatus,
)
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator
from phase2.validators.evidence_validator import EvidenceValidator


class EvidenceValidatorTests(unittest.TestCase):
    def setUp(self):
        self.validator = EvidenceValidator()

    def ast_candidate(self, source, index=0):
        unit = SourceUnit(source, "src/example.py", "commit-1")
        finding = ASTContextDetector().detect(unit)[index]
        return unit, finding

    def baseline_candidate(self, source="value = 1"):
        unit = SourceUnit(source, "src/example.py", "commit-1")
        line = source.splitlines()[0]
        evidence = Evidence(1, 1, line, "baseline_pattern_rules")
        finding = Finding(
            file=unit.file, commit_sha=unit.commit_sha, source_hash=unit.source_hash,
            start_line=1, end_line=1, category="test", title="baseline candidate",
            evidence=evidence, detector_id="baseline_pattern_rules:test",
            detector_metadata={"rule_id": "test"},
        )
        return unit, finding

    def test_supported_ast_rule_families(self):
        samples = (
            "eval(expression)",
            "exec(program)",
            "from PIL import ImageMath as IM\nIM.eval(expression)",
            "import subprocess as sp\nsp.run(command, shell=True)",
            "import os\nos.system(command)",
            "import pickle as p\np.load(handle)",
            "import pickle as p\np.loads(payload)",
        )
        for source in samples:
            with self.subTest(source=source):
                unit, finding = self.ast_candidate(source)
                result = self.validator.validate(unit, finding)
                self.assertEqual(result.status, ValidationStatus.SUPPORTED)
                self.assertEqual(result.evidence_grade, EvidenceGrade.STRONG)
                self.assertEqual(result.recommended_decision, Decision.REPORT)
                self.assertEqual(finding.decision, Decision.ABSTAIN)
                self.assertEqual(finding.evidence_grade, EvidenceGrade.UNASSESSED)

    def test_sensitive_output_is_partial_and_abstains(self):
        unit, finding = self.ast_candidate("print(user_password)")
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.SUPPORTED)
        self.assertEqual(result.evidence_grade, EvidenceGrade.PARTIAL)
        self.assertEqual(result.recommended_decision, Decision.ABSTAIN)
        self.assertTrue(any("Identifier naming" in item for item in result.missing_evidence))

    def test_baseline_and_bandit_evidence_is_not_inferred(self):
        for detector in ("baseline_pattern_rules:test", "bandit:B603"):
            unit, finding = self.baseline_candidate()
            finding = replace(finding, detector_id=detector)
            result = self.validator.validate(unit, finding)
            self.assertEqual(result.status, ValidationStatus.INCONCLUSIVE)
            self.assertEqual(result.evidence_grade, EvidenceGrade.PARTIAL)
            self.assertEqual(result.recommended_decision, Decision.ABSTAIN)

    def test_missing_excerpt_is_weak_and_inconclusive(self):
        unit, finding = self.ast_candidate("eval(expression)")
        finding = replace(finding, evidence=replace(finding.evidence, excerpt=""))
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.evidence_grade, EvidenceGrade.WEAK)
        self.assertEqual(result.recommended_decision, Decision.ABSTAIN)

    def test_partial_excerpt_is_partial_and_inconclusive(self):
        unit, finding = self.ast_candidate("eval(expression)")
        finding = replace(finding, evidence=replace(finding.evidence, excerpt="eval"))
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.INCONCLUSIVE)
        self.assertEqual(result.evidence_grade, EvidenceGrade.PARTIAL)
        self.assertEqual(result.recommended_decision, Decision.ABSTAIN)

    def test_excerpt_mismatch_is_rejected(self):
        unit, finding = self.ast_candidate("eval(expression)")
        finding = replace(finding, evidence=replace(finding.evidence, excerpt="exec(other)"))
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertEqual(result.evidence_grade, EvidenceGrade.NONE)
        self.assertEqual(result.recommended_decision, Decision.REJECT)

    def test_invalid_line_range_is_rejected(self):
        unit, finding = self.ast_candidate("eval(expression)")
        evidence = replace(finding.evidence, start_line=2, end_line=2)
        finding = replace(finding, start_line=2, end_line=2, evidence=evidence)
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertIn("line range", result.validation_reasons[0])

    def test_mismatched_source_identity_is_rejected(self):
        unit, finding = self.ast_candidate("eval(expression)")
        finding = replace(finding, commit_sha="different-commit")
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertEqual(result.recommended_decision, Decision.REJECT)

    def test_mismatched_api_evidence_is_rejected(self):
        unit, finding = self.ast_candidate("eval(expression)")
        evidence_data = finding.evidence.ast_evidence_dict()
        evidence_data["qualified_api"] = "unrelated.eval"
        finding = replace(finding, evidence=replace(finding.evidence, ast_evidence=evidence_data))
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertIn("qualified_api", result.validation_reasons[0])

    def test_altered_keyword_argument_evidence_is_rejected(self):
        unit, finding = self.ast_candidate("import subprocess\nsubprocess.run(command, shell=True)")
        evidence_data = finding.evidence.ast_evidence_dict()
        evidence_data["keyword_arguments"]["shell"] = False
        finding = replace(finding, evidence=replace(finding.evidence, ast_evidence=evidence_data))
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertEqual(result.recommended_decision, Decision.REJECT)

    def test_forged_extra_ast_context_is_rejected(self):
        unit, finding = self.ast_candidate("def actual():\n    eval(expression)")
        evidence_data = finding.evidence.ast_evidence_dict()
        evidence_data["enclosing_function"] = "forged"
        finding = replace(finding, evidence=replace(finding.evidence, ast_evidence=evidence_data))
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertIn("enclosing_function", result.validation_reasons[0])
        self.assertNotEqual(result.evidence_grade, EvidenceGrade.STRONG)

    def test_mismatched_evidence_detector_provenance_is_rejected(self):
        unit, finding = self.ast_candidate("eval(expression)")
        finding = replace(finding, evidence=replace(finding.evidence, detector_id="bandit"))
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertEqual(result.evidence_grade, EvidenceGrade.NONE)
        self.assertEqual(result.recommended_decision, Decision.REJECT)

    def test_missing_context_with_mismatched_detector_provenance_is_rejected(self):
        unit, finding = self.ast_candidate("def actual():\n    eval(expression)")
        evidence_data = finding.evidence.ast_evidence_dict()
        evidence_data.pop("enclosing_function")
        evidence = replace(finding.evidence, detector_id="bandit", ast_evidence=evidence_data)
        finding = replace(finding, evidence=evidence)
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertEqual(result.evidence_grade, EvidenceGrade.NONE)
        self.assertEqual(result.recommended_decision, Decision.REJECT)

    def test_missing_context_with_mismatched_rule_provenance_is_rejected(self):
        unit, finding = self.ast_candidate("def actual():\n    eval(expression)")
        evidence_data = finding.evidence.ast_evidence_dict()
        evidence_data.pop("enclosing_function")
        finding = replace(
            finding,
            evidence=replace(finding.evidence, ast_evidence=evidence_data),
            detector_metadata={"engine": "python_ast", "rule_id": "builtin_exec"},
        )
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
        self.assertEqual(result.evidence_grade, EvidenceGrade.NONE)
        self.assertEqual(result.recommended_decision, Decision.REJECT)

    def test_missing_rule_provenance_is_inconclusive_not_rejected(self):
        unit, finding = self.ast_candidate("eval(expression)")
        evidence_data = finding.evidence.ast_evidence_dict()
        evidence_data.pop("rule_id")
        finding = replace(
            finding,
            evidence=replace(finding.evidence, ast_evidence=evidence_data),
            detector_metadata={"engine": "python_ast"},
        )
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.INCONCLUSIVE)
        self.assertEqual(result.evidence_grade, EvidenceGrade.PARTIAL)
        self.assertEqual(result.recommended_decision, Decision.ABSTAIN)
        self.assertIn("Rule provenance is absent", result.missing_evidence[0])

    def test_complete_ast_evidence_with_matching_provenance_is_supported(self):
        unit, finding = self.ast_candidate("eval(expression)")
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.SUPPORTED)
        self.assertEqual(result.evidence_grade, EvidenceGrade.STRONG)
        self.assertEqual(result.recommended_decision, Decision.REPORT)

    def test_missing_optional_ast_context_is_inconclusive(self):
        unit, finding = self.ast_candidate("def actual():\n    eval(expression)")
        evidence_data = finding.evidence.ast_evidence_dict()
        evidence_data.pop("enclosing_function")
        finding = replace(finding, evidence=replace(finding.evidence, ast_evidence=evidence_data))
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.status, ValidationStatus.INCONCLUSIVE)
        self.assertEqual(result.evidence_grade, EvidenceGrade.PARTIAL)
        self.assertEqual(result.recommended_decision, Decision.ABSTAIN)

    def test_missing_required_arguments_rejected(self):
        samples = ("eval()", "exec()", "import os\nos.system()", "import pickle\npickle.loads()")
        for source in samples:
            with self.subTest(source=source):
                unit, finding = self.ast_candidate(source)
                result = self.validator.validate(unit, finding)
                self.assertEqual(result.status, ValidationStatus.UNSUPPORTED)
                self.assertEqual(result.recommended_decision, Decision.REJECT)

    def test_ambiguous_sensitive_name_remains_abstention(self):
        unit, finding = self.ast_candidate("print(password if condition else value)")
        result = self.validator.validate(unit, finding)
        self.assertEqual(result.evidence_grade, EvidenceGrade.PARTIAL)
        self.assertEqual(result.recommended_decision, Decision.ABSTAIN)

    def test_repeated_validation_is_deterministic(self):
        unit, finding = self.ast_candidate("import subprocess\nsubprocess.run(command, shell=True)")
        self.assertEqual(self.validator.validate(unit, finding), self.validator.validate(unit, finding))

    def test_validator_exception_isolated_by_orchestrator(self):
        unit, finding = self.ast_candidate("eval(expression)")

        class OneFindingDetector:
            detector_id = "synthetic"

            def detect(self, source_unit):
                return (finding,)

        class BrokenValidator:
            validator_id = "broken"

            def validate(self, source_unit, candidate):
                raise RuntimeError("synthetic validator failure")

        report = AnalysisOrchestrator(
            custom_detector=OneFindingDetector(), bandit_detector=OneFindingDetector(),
            ast_detector=OneFindingDetector(), validator=BrokenValidator(),
        ).analyze(unit, AnalysisOptions(
            run_custom_analyzer=True, run_bandit=False, run_ast_context=False,
            run_evidence_validation=True,
        ))
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].finding_id, finding.finding_id)
        self.assertEqual(dict(report.metadata["validation_results"]), {})
        self.assertEqual(report.metadata["validation_failures"][0]["error_type"], "RuntimeError")
        self.assertEqual(report.findings[0].decision, Decision.ABSTAIN)

    def test_validation_disabled_preserves_candidate_defaults(self):
        unit, finding = self.ast_candidate("eval(expression)")

        class OneFindingDetector:
            detector_id = "synthetic"

            def detect(self, source_unit):
                return (finding,)

        report = AnalysisOrchestrator(
            custom_detector=OneFindingDetector(),
            bandit_detector=OneFindingDetector(),
        ).analyze(unit, AnalysisOptions(run_custom_analyzer=True, run_bandit=False))
        self.assertEqual(report.findings[0].decision, Decision.ABSTAIN)
        self.assertEqual(report.findings[0].evidence_grade, EvidenceGrade.UNASSESSED)
        self.assertNotIn("validation_results", report.metadata)


if __name__ == "__main__":
    unittest.main()
