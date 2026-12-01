"""Synthetic end-to-end coverage for the optional Phase 2 analysis pipeline."""

from __future__ import annotations

import copy
from dataclasses import replace
import json
import logging
import unittest

from phase2.detectors.ast_context import ASTContextDetector
from phase2.models import (
    Decision,
    Evidence,
    EvidenceGrade,
    Finding,
    SourceUnit,
    ValidationResult,
    ValidationStatus,
)
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator
from phase2.policy import DecisionEngine
from phase2.remediation import RemediationEngine
from phase2.remediation.models import PatchExecutionValidationResult
from phase2.reconciliation.finding_correlator import FindingCorrelator
from phase2.validators.evidence_validator import EvidenceValidator


class _Detector:
    def __init__(self, detector_id: str, findings=(), error: Exception | None = None):
        self.detector_id = detector_id
        self.findings = findings
        self.error = error

    def detect(self, _source):
        if self.error:
            raise self.error
        return self.findings


class _FixedValidator:
    validator_id = "fixed_validator"

    def __init__(self, result=None, error: Exception | None = None):
        self.result = result
        self.error = error

    def validate(self, _source, _finding):
        if self.error:
            raise self.error
        return self.result


class _BadIdentifierValidator:
    validator_id = object()

    def validate(self, _source, _finding):
        raise ValueError("synthetic validator failure")


class _FailingCorrelator:
    correlator_id = object()

    def correlate(self, *_args, **_kwargs):
        raise RuntimeError("synthetic correlator failure")


class _NonJsonCorrelator:
    correlator_id = object()

    def correlate(self, *_args, **_kwargs):
        return {"potential_relationships": [object()]}


class _InvalidPolicy:
    policy_version = "test-policy-1"

    def evaluate(self, *_args, **_kwargs):
        return {"policy_version": self.policy_version, "invalid": object()}


class _FailingRemediation:
    engine_id = object()

    def propose(self, *_args, **_kwargs):
        raise RuntimeError("synthetic remediation failure")


class _NonJsonRemediation:
    engine_id = "non-json-remediation"

    def propose(self, *_args, **_kwargs):
        return {"proposals": [object()]}


class _BadMessageError(Exception):
    def __str__(self):
        raise RuntimeError("broken __str__")


def _logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return logger


def _baseline_eval(source: SourceUnit) -> Finding:
    excerpt = source.source.splitlines()[0]
    return Finding(
        file=source.file,
        commit_sha=source.commit_sha,
        source_hash=source.source_hash,
        start_line=1,
        end_line=1,
        category="Dynamic execution",
        title="Use of eval()",
        evidence=Evidence(1, 1, excerpt, "baseline_pattern_rules", {}),
        detector_id="baseline_pattern_rules:Use of eval()",
    )


class Phase2EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.source = SourceUnit('value = eval("42")\n', "src/end_to_end.py", "commit-e2e")
        self.ast_finding = ASTContextDetector().detect(self.source)[0]
        self.empty_custom = _Detector("baseline_pattern_rules")
        self.empty_bandit = _Detector("bandit")
        self.all_enabled = AnalysisOptions(
            run_custom_analyzer=True,
            run_bandit=True,
            run_ast_context=True,
            run_evidence_validation=True,
            run_finding_reconciliation=True,
            run_decision_policy=True,
            run_remediation=True,
            run_id="stable-e2e",
        )

    def _orchestrator(self, **kwargs):
        return AnalysisOrchestrator(logger=_logger(f"test-e2e-{id(kwargs)}"), **kwargs)

    def test_complete_pipeline_runs_all_stages_and_validates_safe_in_memory_patch(self):
        orchestrator = self._orchestrator(custom_detector=self.empty_custom, bandit_detector=self.empty_bandit)
        source_snapshot = self.source.source
        finding_snapshot = copy.deepcopy(self.ast_finding)
        first = orchestrator.analyze(self.source, self.all_enabled)
        second = orchestrator.analyze(self.source, self.all_enabled)

        self.assertEqual(first.to_json(), second.to_json())
        self.assertEqual(first.findings, (self.ast_finding,))
        self.assertEqual(first.findings[0], finding_snapshot)
        self.assertEqual(self.source.source, source_snapshot)
        self.assertEqual(tuple(first.metadata["detectors_succeeded"]),
                         ("baseline_pattern_rules", "bandit", "ast_context"))
        validation = first.metadata["validation_results"][self.ast_finding.finding_id]
        self.assertEqual(validation["status"], "SUPPORTED")
        self.assertEqual(validation["evidence_grade"], "STRONG")
        self.assertEqual(first.metadata["finding_reconciliation"]["correlator_id"],
                         FindingCorrelator.correlator_id)
        decision = first.metadata["decision_policy"]["decisions"][self.ast_finding.finding_id]
        self.assertEqual(decision["outcome"], "HUMAN_REVIEW")
        proposal = first.metadata["remediation"]["proposals"][0]
        self.assertEqual(proposal["finding_id"], self.ast_finding.finding_id)
        self.assertEqual(proposal["status"], "PATCH_SYNTAX_VALIDATED")
        self.assertEqual(proposal["patch_validation"]["status"], "SYNTAX_VALIDATED")
        self.assertNotEqual(proposal["patch"]["proposed_source_hash"], self.source.source_hash)
        self.assertEqual(self.source.source, source_snapshot)

    def test_default_options_leave_all_optional_stages_disabled(self):
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
        ).analyze(self.source)
        self.assertFalse(AnalysisOptions().run_ast_context)
        self.assertFalse(AnalysisOptions().run_evidence_validation)
        self.assertFalse(AnalysisOptions().run_finding_reconciliation)
        self.assertFalse(AnalysisOptions().run_decision_policy)
        self.assertFalse(AnalysisOptions().run_remediation)
        self.assertFalse(AnalysisOptions().run_isolated_patch_validation)
        self.assertEqual(report.findings, ())
        for key in ("validation_results", "finding_reconciliation", "decision_policy", "remediation"):
            self.assertNotIn(key, report.metadata)

    def test_isolated_validation_runs_only_for_authorized_patch_and_is_separate(self):
        class FakeExecutionValidator:
            validator_id = "fake_isolated_validator"

            def __init__(self):
                self.calls = []

            def validate(self, source, proposal):
                self.calls.append((source, proposal["proposal_id"]))
                return PatchExecutionValidationResult(
                    "PASSED", proposal["proposal_id"], proposal["patch"]["patch_id"], True,
                    {"syntax": "PASSED", "bandit": {"status": "PASSED", "findings": []}},
                    {"syntax": "PASSED", "bandit": {"status": "PASSED", "findings": []}},
                    {"status": "PASSED", "original": {"status": "PASSED", "tests_run": 1},
                     "patched": {"status": "PASSED", "tests_run": 1}},
                    {"status": "PASSED", "available": True},
                )

        validator = FakeExecutionValidator()
        options = replace(self.all_enabled, run_isolated_patch_validation=True)
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
            patch_execution_validator=validator,
        ).analyze(self.source, options)
        proposal = report.metadata["remediation"]["proposals"][0]
        isolated = report.metadata["patch_execution_validation"]
        self.assertEqual(len(validator.calls), 1)
        self.assertEqual(isolated["status"], "PASSED")
        self.assertEqual(isolated["results"][proposal["proposal_id"]]["patch_id"], proposal["patch"]["patch_id"])
        self.assertEqual(report.findings, (self.ast_finding,))
        self.assertEqual(proposal["status"], "PATCH_SYNTAX_VALIDATED")

    def test_isolated_validation_failure_is_recorded_without_erasing_remediation(self):
        class BrokenExecutionValidator:
            validator_id = "broken_isolated_validator"

            def validate(self, *_args):
                raise RuntimeError("synthetic isolated validation failure")

        options = replace(self.all_enabled, run_isolated_patch_validation=True)
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
            patch_execution_validator=BrokenExecutionValidator(),
        ).analyze(self.source, options)
        proposal = report.metadata["remediation"]["proposals"][0]
        record = report.metadata["patch_execution_validation"]["results"][proposal["proposal_id"]]
        self.assertEqual(record["status"], "ERROR")
        self.assertEqual(report.findings, (self.ast_finding,))
        self.assertEqual(report.metadata["validation_results"][self.ast_finding.finding_id]["status"], "SUPPORTED")
        self.assertEqual(proposal["status"], "PATCH_SYNTAX_VALIDATED")
        self.assertTrue(report.to_json())

    def test_partial_configuration_keeps_missing_prerequisites_conservative(self):
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
        ).analyze(self.source, AnalysisOptions(
            run_custom_analyzer=False,
            run_bandit=False,
            run_ast_context=True,
            run_decision_policy=True,
            run_remediation=True,
        ))
        finding = report.findings[0]
        decision = report.metadata["decision_policy"]["decisions"][finding.finding_id]
        self.assertEqual(decision["validation_status"], "MISSING")
        self.assertEqual(decision["outcome"], "ABSTAIN")
        self.assertIsNone(report.metadata["remediation"]["proposals"][0]["patch"])
        self.assertNotIn("validation_results", report.metadata)
        self.assertNotIn("finding_reconciliation", report.metadata)

    def test_finding_id_associates_detection_validation_reconciliation_policy_and_remediation(self):
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
        ).analyze(self.source, self.all_enabled)
        finding_id = report.findings[0].finding_id
        self.assertIn(finding_id, report.metadata["validation_results"])
        self.assertIn(finding_id, report.metadata["decision_policy"]["decisions"])
        self.assertEqual(report.metadata["decision_policy"]["decisions"][finding_id]["finding_id"], finding_id)
        self.assertEqual(report.metadata["remediation"]["proposals"][0]["finding_id"], finding_id)

    def test_conflicting_duplicate_assessments_prevent_patch(self):
        baseline = _baseline_eval(self.source)
        report = self._orchestrator(
            custom_detector=_Detector("baseline_pattern_rules", (baseline,)),
            bandit_detector=self.empty_bandit,
        ).analyze(self.source, AnalysisOptions(
            run_bandit=False,
            run_ast_context=True,
            run_evidence_validation=True,
            run_finding_reconciliation=True,
            run_decision_policy=True,
            run_remediation=True,
        ))
        decisions = report.metadata["decision_policy"]["decisions"]
        self.assertEqual(len(report.findings), 2)
        self.assertTrue(all(item["outcome"] == "CONFLICT_REVIEW" for item in decisions.values()))
        proposal = report.metadata["remediation"]["proposals"][0]
        self.assertIsNone(proposal["patch"])
        self.assertIn("ASSESSMENT_DISAGREEMENT_PRESENT", proposal["reason_codes"])
        self.assertEqual(set(proposal["finding_ids"]), {item.finding_id for item in report.findings})

    def test_unsupported_evidence_prevents_patch(self):
        unsupported = ValidationResult(
            ValidationStatus.UNSUPPORTED,
            EvidenceGrade.NONE,
            validation_reasons=("Synthetic source contradiction.",),
            recommended_decision=Decision.REJECT,
        )
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
            validator=_FixedValidator(unsupported),
        ).analyze(self.source, AnalysisOptions(
            run_custom_analyzer=False,
            run_bandit=False,
            run_ast_context=True,
            run_evidence_validation=True,
            run_decision_policy=True,
            run_remediation=True,
        ))
        finding_id = report.findings[0].finding_id
        self.assertEqual(report.metadata["decision_policy"]["decisions"][finding_id]["outcome"],
                         "UNSUPPORTED_EVIDENCE")
        self.assertIsNone(report.metadata["remediation"]["proposals"][0]["patch"])

    def test_duplicate_detector_outputs_remain_visible_and_unchanged(self):
        baseline = _baseline_eval(self.source)
        orchestrator = self._orchestrator(
            custom_detector=_Detector("baseline_pattern_rules", (baseline,)),
            bandit_detector=_Detector("bandit", (baseline,)),
            validator=EvidenceValidator(),
        )
        snapshot = copy.deepcopy(baseline)
        report = orchestrator.analyze(self.source, AnalysisOptions(
            run_ast_context=False,
            run_evidence_validation=True,
            run_finding_reconciliation=True,
            run_decision_policy=True,
            run_remediation=True,
        ))
        self.assertEqual(len(report.findings), 2)
        self.assertEqual(report.findings[0].finding_id, report.findings[1].finding_id)
        self.assertEqual(report.findings[0], snapshot)
        self.assertEqual(report.findings[1], snapshot)
        self.assertEqual(len(report.metadata["remediation"]["proposals"]), 1)
        self.assertIsNone(report.metadata["remediation"]["proposals"][0]["patch"])
        json.loads(report.to_json())

    def test_optional_ast_detector_failure_is_isolated(self):
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
            ast_detector=_Detector("ast_context", error=SyntaxError("synthetic parse error")),
        ).analyze(self.source, AnalysisOptions(run_ast_context=True))
        self.assertEqual(report.findings, ())
        self.assertEqual(report.metadata["detector_failures"][0]["detector_id"], "ast_context")
        json.loads(report.to_json())

    def test_validator_failure_is_recorded_and_does_not_promote_missing_result(self):
        validators = (_BadIdentifierValidator(), _FixedValidator(object()))
        for validator in validators:
            with self.subTest(validator=type(validator).__name__):
                report = self._orchestrator(
                    custom_detector=self.empty_custom,
                    bandit_detector=self.empty_bandit,
                    validator=validator,
                ).analyze(self.source, AnalysisOptions(
                    run_custom_analyzer=False, run_bandit=False, run_ast_context=True,
                    run_evidence_validation=True, run_decision_policy=True, run_remediation=True,
                ))
                finding_id = report.findings[0].finding_id
                self.assertEqual(report.metadata["validation_failures"][0]["validator_id"],
                                 getattr(validator, "validator_id", type(validator).__name__)
                                 if isinstance(getattr(validator, "validator_id", None), str)
                                 else type(validator).__name__)
                self.assertNotIn(finding_id, report.metadata["validation_results"])
                self.assertEqual(report.metadata["decision_policy"]["decisions"][finding_id]["validation_status"],
                                 "MISSING")
                self.assertIsNone(report.metadata["remediation"]["proposals"][0]["patch"])
                json.loads(report.to_json())

    def test_reconciliation_exception_and_invalid_serialization_are_isolated(self):
        for correlator in (_FailingCorrelator(), _NonJsonCorrelator()):
            with self.subTest(correlator=type(correlator).__name__):
                report = self._orchestrator(
                    custom_detector=self.empty_custom,
                    bandit_detector=self.empty_bandit,
                    finding_correlator=correlator,
                ).analyze(self.source, AnalysisOptions(
                    run_custom_analyzer=False, run_bandit=False, run_ast_context=True,
                    run_evidence_validation=True, run_finding_reconciliation=True,
                    run_decision_policy=True, run_remediation=True,
                ))
                self.assertEqual(report.metadata["finding_reconciliation"]["status"], "ERROR")
                self.assertEqual(report.metadata["finding_reconciliation"]["correlator_id"], type(correlator).__name__)
                self.assertEqual(report.metadata["decision_policy"]["decisions"][report.findings[0].finding_id]["outcome"],
                                 "HUMAN_REVIEW")
                self.assertIsNone(report.metadata["remediation"]["proposals"][0]["patch"])
                json.loads(report.to_json())

    def test_invalid_policy_output_is_isolated_and_remediation_fails_closed(self):
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
            decision_engine=_InvalidPolicy(),
        ).analyze(self.source, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False, run_ast_context=True,
            run_evidence_validation=True, run_decision_policy=True, run_remediation=True,
        ))
        self.assertEqual(report.metadata["decision_policy"]["status"], "ERROR")
        self.assertIsNone(report.metadata["remediation"]["proposals"][0]["patch"])
        json.loads(report.to_json())

    def test_remediation_exception_and_invalid_output_preserve_prior_stages(self):
        for remediation in (_FailingRemediation(), _NonJsonRemediation()):
            with self.subTest(remediation=type(remediation).__name__):
                report = self._orchestrator(
                    custom_detector=self.empty_custom,
                    bandit_detector=self.empty_bandit,
                    remediation_engine=remediation,
                ).analyze(self.source, self.all_enabled)
                self.assertEqual(report.metadata["remediation"]["status"], "ERROR")
                self.assertEqual(report.metadata["remediation"]["engine_id"], type(remediation).__name__
                                 if isinstance(remediation, _FailingRemediation) else "non-json-remediation")
                self.assertIn("validation_results", report.metadata)
                self.assertIn("finding_reconciliation", report.metadata)
                self.assertIn("decision_policy", report.metadata)
                self.assertEqual(report.findings, (self.ast_finding,))
                json.loads(report.to_json())

    def test_unprintable_exception_messages_do_not_break_report_serialization(self):
        report = self._orchestrator(
            custom_detector=self.empty_custom,
            bandit_detector=self.empty_bandit,
            finding_correlator=_FailingCorrelatorWithBadMessage(),
        ).analyze(self.source, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False, run_ast_context=True,
            run_finding_reconciliation=True,
        ))
        self.assertEqual(report.metadata["finding_reconciliation"]["message"],
                         "<unprintable _BadMessageError>")
        json.loads(report.to_json())

    def test_mutated_finding_contract_failures_are_isolated_per_candidate(self):
        source = SourceUnit('first = eval("1")\nsecond = exec("pass")\n', "src/mutated.py", "commit-mutated")
        first, second = ASTContextDetector().detect(source)
        invalid_cases = ("decision", "metadata")
        for invalid_case in invalid_cases:
            with self.subTest(invalid_case=invalid_case):
                bad = copy.deepcopy(second)
                if invalid_case == "decision":
                    object.__setattr__(bad, "decision", "INVALID")
                else:
                    object.__setattr__(bad, "detector_metadata", {"nested": [object()]})
                report = self._orchestrator(
                    custom_detector=_Detector("baseline_pattern_rules", (first, bad)),
                    bandit_detector=_Detector("bandit", (first,)),
                ).analyze(source, AnalysisOptions(run_ast_context=False))
                self.assertEqual(len(report.findings), 2)
                self.assertEqual({item.finding_id for item in report.findings}, {first.finding_id})
                self.assertEqual(len(report.metadata["detector_failures"]), 1)
                self.assertEqual(report.metadata["detector_failures"][0]["detector_id"],
                                 "baseline_pattern_rules")
                json.loads(report.to_json())

    def test_mutated_validation_result_contract_failures_preserve_findings(self):
        invalid_cases = ("observations", "status", "reasons")
        for invalid_case in invalid_cases:
            with self.subTest(invalid_case=invalid_case):
                result = ValidationResult(
                    ValidationStatus.SUPPORTED,
                    EvidenceGrade.STRONG,
                    supporting_observations=("source construct verified",),
                )
                if invalid_case == "observations":
                    object.__setattr__(result, "supporting_observations", (object(),))
                elif invalid_case == "status":
                    object.__setattr__(result, "status", "SUPPORTED")
                else:
                    object.__setattr__(result, "validation_reasons", ["not immutable"])
                report = self._orchestrator(
                    custom_detector=self.empty_custom,
                    bandit_detector=self.empty_bandit,
                    validator=_FixedValidator(result),
                ).analyze(self.source, AnalysisOptions(
                    run_custom_analyzer=False,
                    run_bandit=False,
                    run_ast_context=True,
                    run_evidence_validation=True,
                ))
                self.assertEqual(report.findings, (self.ast_finding,))
                self.assertEqual(len(report.metadata["validation_results"]), 0)
                self.assertEqual(len(report.metadata["validation_failures"]), 1)
                self.assertEqual(report.metadata["validation_failures"][0]["finding_id"],
                                 self.ast_finding.finding_id)
                json.loads(report.to_json())


class _FailingCorrelatorWithBadMessage:
    correlator_id = object()

    def correlate(self, *_args, **_kwargs):
        raise _BadMessageError()


if __name__ == "__main__":
    unittest.main()
