import logging
import subprocess
import unittest
from unittest.mock import Mock, patch

from analyzer import Finding as LegacyFinding
from bandit_runner import BanditScannerError
from phase2.detectors.bandit_adapter import BanditAdapter
from phase2.detectors.baseline_adapter import BaselineRuleAdapter, DetectorAdapterError
from phase2.models import Decision, Evidence, EvidenceGrade, Finding, SourceUnit
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator


def legacy_finding(*, line=1, source="Local pattern rules", category="Command injection", title="Use of os.system()"):
    return LegacyFinding(
        severity="High",
        category=category,
        title=title,
        line=line,
        evidence='os.system("echo input")',
        explanation="Potential issue",
        recommendation="Review the call",
        illustrative_fix="No automatic fix",
        confidence="Medium",
        source=source,
    )


def source_unit():
    return SourceUnit('os.system("echo input")\n', "src/example.py", "commit-123")


class StubDetector:
    def __init__(self, detector_id, result=None, error=None):
        self.detector_id = detector_id
        self.result = result or ()
        self.error = error

    def detect(self, source):
        if self.error:
            raise self.error
        return self.result


class AdapterTests(unittest.TestCase):
    def test_custom_adapter_normalizes_baseline_candidate(self):
        source = source_unit()
        with patch("phase2.detectors.baseline_adapter.analyze", return_value=([legacy_finding()], [])):
            findings = BaselineRuleAdapter().detect(source)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "High")
        self.assertEqual(finding.category, "Command injection")
        self.assertEqual(finding.title, "Use of os.system()")
        self.assertEqual((finding.start_line, finding.end_line), (1, 1))
        self.assertEqual(finding.evidence.excerpt, 'os.system("echo input")')
        self.assertEqual(finding.detector_id, "baseline_pattern_rules:Use of os.system()")
        self.assertEqual(finding.evidence.detector_id, "baseline_pattern_rules")
        self.assertEqual(finding.decision, Decision.ABSTAIN)
        self.assertEqual(finding.evidence_grade, EvidenceGrade.UNASSESSED)
        self.assertEqual(finding.detector_metadata["engine"], "custom_regex_rules")

    def test_bandit_adapter_normalizes_test_id_confidence_and_optional_cwe(self):
        source = source_unit()
        raw = legacy_finding(source="Bandit static analyzer", category="Bandit static analysis (B605)", title="Bandit: start_process_with_shell")
        raw.cwe = {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}
        with patch("phase2.detectors.bandit_adapter.scan_with_bandit", return_value=[raw]) as scan:
            findings = BanditAdapter(timeout_seconds=7).detect(source)
        scan.assert_called_once_with(source.source, timeout_seconds=7)
        finding = findings[0]
        self.assertEqual(finding.detector_id, "bandit:B605")
        self.assertEqual(finding.category, "Bandit static analysis (B605)")
        self.assertEqual(finding.severity, "High")
        self.assertEqual(finding.evidence.excerpt, 'os.system("echo input")')
        self.assertEqual(finding.detector_metadata["reported_confidence_label"], "Medium")
        self.assertEqual(dict(finding.detector_metadata["cwe_metadata"]), raw.cwe)
        self.assertEqual(finding.decision, Decision.ABSTAIN)

    def test_invalid_line_locations_are_rejected_by_both_adapters(self):
        source = source_unit()
        with patch("phase2.detectors.baseline_adapter.analyze", return_value=([legacy_finding(line=0)], [])):
            with self.assertRaisesRegex(DetectorAdapterError, "invalid line"):
                BaselineRuleAdapter().detect(source)
        with patch("phase2.detectors.bandit_adapter.scan_with_bandit", return_value=[legacy_finding(line=3)]):
            with self.assertRaisesRegex(DetectorAdapterError, "invalid line"):
                BanditAdapter().detect(source)

    def test_missing_bandit_executable_is_normalized_as_scan_error(self):
        with patch("bandit_runner.subprocess.run", side_effect=FileNotFoundError("bandit executable missing")):
            with self.assertRaisesRegex(BanditScannerError, "Could not start Bandit"):
                BanditAdapter().detect(source_unit())

    def test_bandit_timeout_is_normalized_as_scan_error(self):
        timeout = subprocess.TimeoutExpired(cmd="bandit", timeout=15)
        with patch("bandit_runner.subprocess.run", side_effect=timeout):
            with self.assertRaisesRegex(BanditScannerError, "time limit"):
                BanditAdapter().detect(source_unit())

    def test_malformed_bandit_output_is_normalized_as_scan_error(self):
        completed = Mock(returncode=0, stdout="not-json", stderr="")
        with patch("bandit_runner.subprocess.run", return_value=completed):
            with self.assertRaisesRegex(BanditScannerError, "Could not parse"):
                BanditAdapter().detect(source_unit())


class OrchestratorTests(unittest.TestCase):
    def make_orchestrator(self, custom, bandit):
        logger = logging.getLogger(f"test-phase2-{id(custom)}-{id(bandit)}")
        logger.handlers.clear()
        logger.addHandler(logging.NullHandler())
        logger.propagate = False
        return AnalysisOrchestrator(custom_detector=custom, bandit_detector=bandit, logger=logger)

    def test_both_detectors_succeed_and_provenance_is_preserved(self):
        source = source_unit()
        local = BaselineRuleAdapter()
        bandit = BanditAdapter()
        with patch("phase2.detectors.baseline_adapter.analyze", return_value=([legacy_finding()], [])), \
             patch("phase2.detectors.bandit_adapter.scan_with_bandit", return_value=[legacy_finding(source="Bandit static analyzer", category="Bandit static analysis (B605)")]):
            report = self.make_orchestrator(local, bandit).analyze(source)
        self.assertEqual(len(report.findings), 2)
        self.assertEqual(list(report.metadata["detectors_succeeded"]), ["baseline_pattern_rules", "bandit"])
        self.assertEqual({finding.evidence.detector_id for finding in report.findings}, {"baseline_pattern_rules", "bandit"})
        self.assertTrue(all(finding.source_hash == source.source_hash for finding in report.findings))

    def test_custom_failure_does_not_prevent_bandit_success(self):
        source = source_unit()
        report = self.make_orchestrator(
            StubDetector("baseline_pattern_rules", error=RuntimeError("custom failed")),
            StubDetector("bandit", result=()),
        ).analyze(source)
        self.assertEqual(list(report.metadata["detectors_succeeded"]), ["bandit"])
        self.assertEqual(report.metadata["detector_failures"][0]["detector_id"], "baseline_pattern_rules")

    def test_bandit_failure_does_not_prevent_custom_success(self):
        source = source_unit()
        with patch("phase2.detectors.baseline_adapter.analyze", return_value=([legacy_finding()], [])):
            report = self.make_orchestrator(
                BaselineRuleAdapter(),
                StubDetector("bandit", error=BanditScannerError("malformed report")),
            ).analyze(source)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(list(report.metadata["detectors_succeeded"]), ["baseline_pattern_rules"])
        self.assertEqual(report.metadata["detector_failures"][0]["error_type"], "BanditScannerError")

    def test_both_detectors_failing_returns_report_with_both_diagnostics(self):
        report = self.make_orchestrator(
            StubDetector("baseline_pattern_rules", error=ValueError("custom error")),
            StubDetector("bandit", error=OSError("bandit error")),
        ).analyze(source_unit())
        self.assertEqual(report.findings, ())
        self.assertEqual(len(report.metadata["detector_failures"]), 2)
        self.assertEqual(list(report.metadata["detectors_succeeded"]), [])

    def test_repeated_runs_with_same_options_produce_deterministic_reports(self):
        source = source_unit()
        candidate = BaselineRuleAdapter()
        options = AnalysisOptions(run_bandit=False, run_id="stable-run")
        with patch("phase2.detectors.baseline_adapter.analyze", return_value=([legacy_finding()], [])):
            orchestrator = self.make_orchestrator(candidate, StubDetector("bandit"))
            first = orchestrator.analyze(source, options).to_json()
            second = orchestrator.analyze(source, options).to_json()
        self.assertEqual(first, second)

    def test_orchestrator_records_invalid_location_as_detector_failure(self):
        with patch("phase2.detectors.baseline_adapter.analyze", return_value=([legacy_finding(line=0)], [])):
            report = self.make_orchestrator(BaselineRuleAdapter(), StubDetector("bandit")).analyze(
                source_unit(), AnalysisOptions(run_bandit=False)
            )
        failure = report.metadata["detector_failures"][0]
        self.assertEqual(failure["error_type"], "DetectorAdapterError")
        self.assertIn("invalid line", failure["message"])

    def _finding_with_location(self, source, start_line=1, end_line=1, **changes):
        evidence = Evidence(1, 1, "line", "stub-detector")
        finding = Finding(
            file=source.file,
            commit_sha=source.commit_sha,
            source_hash=source.source_hash,
            start_line=1,
            end_line=1,
            category="test",
            title="test candidate",
            evidence=evidence,
            detector_id="stub-detector",
        )
        # Deliberately bypass frozen construction to exercise orchestrator input
        # validation against malformed detector output.
        object.__setattr__(finding, "start_line", start_line)
        object.__setattr__(finding, "end_line", end_line)
        for name, value in changes.items():
            object.__setattr__(finding, name, value)
        return finding

    def test_orchestrator_rejects_start_line_below_one(self):
        source = source_unit()
        candidate = self._finding_with_location(source, 0, 1)
        report = self.make_orchestrator(StubDetector("baseline_pattern_rules", [candidate]), StubDetector("bandit")).analyze(
            source, AnalysisOptions(run_bandit=False)
        )
        self.assertIn("invalid line range 0-1", report.metadata["detector_failures"][0]["message"])

    def test_orchestrator_rejects_end_line_beyond_source_length(self):
        source = source_unit()
        candidate = self._finding_with_location(source, 1, 2)
        report = self.make_orchestrator(StubDetector("baseline_pattern_rules", [candidate]), StubDetector("bandit")).analyze(
            source, AnalysisOptions(run_bandit=False)
        )
        self.assertIn("invalid line range 1-2", report.metadata["detector_failures"][0]["message"])

    def test_orchestrator_rejects_end_line_smaller_than_start_line(self):
        source = source_unit()
        candidate = self._finding_with_location(source, 2, 1)
        report = self.make_orchestrator(StubDetector("baseline_pattern_rules", [candidate]), StubDetector("bandit")).analyze(
            source, AnalysisOptions(run_bandit=False)
        )
        self.assertIn("invalid line range 2-1", report.metadata["detector_failures"][0]["message"])

    def test_orchestrator_accepts_normalized_equivalent_file_paths(self):
        source = SourceUnit("pass\n", "src/./example.py", "commit-123")
        candidate = self._finding_with_location(source, file="src/example.py")
        report = self.make_orchestrator(StubDetector("baseline_pattern_rules", [candidate]), StubDetector("bandit")).analyze(
            source, AnalysisOptions(run_bandit=False)
        )
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(len(report.metadata["detector_failures"]), 0)

    def test_orchestrator_rejects_mismatched_finding_source_identity(self):
        source = source_unit()
        candidate = self._finding_with_location(source, commit_sha="other-commit")
        report = self.make_orchestrator(StubDetector("baseline_pattern_rules", [candidate]), StubDetector("bandit")).analyze(
            source, AnalysisOptions(run_bandit=False)
        )
        self.assertIn("source identity does not match", report.metadata["detector_failures"][0]["message"])

    def test_injected_bandit_adapter_instance_keeps_its_constructor_timeout(self):
        source = source_unit()
        injected = BanditAdapter(timeout_seconds=3)
        orchestrator = self.make_orchestrator(StubDetector("baseline_pattern_rules"), injected)
        self.assertIs(orchestrator._bandit_for_timeout(12), injected)
        with patch("phase2.detectors.bandit_adapter.scan_with_bandit", return_value=[]) as scan:
            orchestrator.analyze(source, AnalysisOptions(run_custom_analyzer=False, bandit_timeout_seconds=12))
        scan.assert_called_once_with(source.source, timeout_seconds=3)


if __name__ == "__main__":
    unittest.main()
