import dataclasses
import json
import unittest

from phase2.models import (
    AnalysisReport, Decision, Evidence, EvidenceGrade, Finding, SourceUnit,
    ValidationResult, ValidationStatus,
)


def make_finding(source_unit: SourceUnit, *, excerpt: str = "eval(value)") -> Finding:
    evidence = Evidence(
        start_line=2,
        end_line=2,
        excerpt=excerpt,
        detector_id="test-detector",
        ast_evidence={"node_type": "Call", "lineno": 2},
        validation_reasons=("line range is valid",),
    )
    return Finding(
        file=source_unit.file,
        commit_sha=source_unit.commit_sha,
        source_hash=source_unit.source_hash,
        start_line=2,
        end_line=2,
        category="dynamic-execution",
        title="Dynamic evaluation candidate",
        evidence=evidence,
        detector_id="test-detector",
        decision=Decision.ABSTAIN,
        decision_reason="Insufficient context",
        evidence_grade=EvidenceGrade.PARTIAL,
    )


class ContractTests(unittest.TestCase):
    def test_source_hash_is_sha256_of_exact_source(self):
        source = SourceUnit("x = 1\n", "src/example.py", "abc123")
        self.assertEqual(len(source.source_hash), 64)
        self.assertEqual(source.source_hash, SourceUnit("x = 1\n", "src/example.py", "abc123").source_hash)

    def test_models_are_immutable(self):
        source = SourceUnit("pass", "a.py", "deadbeef")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            source.file = "changed.py"
        evidence = Evidence(1, 1, "pass", "detector", {"kind": "Expr"})
        with self.assertRaises(dataclasses.FrozenInstanceError):
            evidence.excerpt = "changed"

    def test_nested_ast_evidence_is_immutable_copy(self):
        ast_data = {"node": {"type": "Call"}}
        evidence = Evidence(1, 1, "f()", "detector", ast_data)
        ast_data["node"]["type"] = "Changed"
        self.assertEqual(evidence.ast_evidence_dict(), {"node": {"type": "Call"}})

    def test_invalid_ranges_and_probability_are_rejected(self):
        with self.assertRaises(ValueError):
            Evidence(0, 1, "x", "detector")
        source = SourceUnit("x", "a.py", "sha")
        with self.assertRaises(ValueError):
            Finding("a.py", "sha", source.source_hash, 1, 1, "c", "t",
                    Evidence(1, 1, "x", "d"), calibrated_probability=1.1)

    def test_finding_id_is_stable_and_content_sensitive(self):
        source = SourceUnit("\neval(value)", "src/a.py", "commit")
        first = make_finding(source)
        second = make_finding(source)
        changed = make_finding(source, excerpt="eval(other)")
        self.assertEqual(first.finding_id, second.finding_id)
        self.assertNotEqual(first.finding_id, changed.finding_id)

    def test_all_decisions_are_explicit_and_keep_candidate(self):
        source = SourceUnit("pass", "a.py", "commit")
        for decision in Decision:
            candidate = dataclasses.replace(make_finding(source), decision=decision,
                                             decision_reason=f"reason: {decision.value}")
            self.assertEqual(candidate.decision, decision)
            self.assertTrue(candidate.decision_reason)

    def test_serialization_is_versioned_deterministic_and_preserves_provenance(self):
        source = SourceUnit("\neval(value)", "src/a.py", "commit", split="development")
        finding = make_finding(source)
        report = AnalysisReport(source, findings=(finding,), run_id="run-1")
        serialized = report.to_json()
        self.assertEqual(serialized, report.to_json())
        document = json.loads(serialized)
        self.assertEqual(document["schema_version"], "1.0")
        output = document["findings"][0]
        self.assertEqual(output["finding_id"], finding.finding_id)
        self.assertEqual(output["detector_provenance"]["detector_id"], "test-detector")
        self.assertEqual(output["source_hash"], source.source_hash)
        self.assertEqual(output["file"], "src/a.py")
        self.assertEqual(output["commit_sha"], "commit")
        self.assertEqual(output["line_range"], {"start": 2, "end": 2})
        self.assertEqual(output["evidence"]["ast"], {"lineno": 2, "node_type": "Call"})
        self.assertEqual(output["evidence"]["validation_reasons"], ["line range is valid"])
        self.assertIsNone(output["calibrated_probability"])
        self.assertEqual(output["evidence_grade"], EvidenceGrade.PARTIAL.value)

    def test_serialization_sorts_findings_by_stable_identifier(self):
        source = SourceUnit("\neval(value)", "a.py", "commit")
        findings = (make_finding(source, excerpt="second"), make_finding(source, excerpt="first"))
        report = AnalysisReport(source, findings=findings)
        ids = [item["finding_id"] for item in report.to_dict()["findings"]]
        self.assertEqual(ids, sorted(ids))

    def test_json_freezing_preserves_empty_containers_and_pair_lists(self):
        source = SourceUnit("pass", "a.py", "commit")
        pairs = [["a", 1], ["b", 2]]
        metadata = {"empty_list": [], "empty_dict": {}, "pairs": pairs}
        report = AnalysisReport(source, metadata=metadata)
        pairs[0][1] = 99
        decoded = json.loads(report.to_json())["metadata"]
        self.assertEqual(decoded, {"empty_list": [], "empty_dict": {}, "pairs": [["a", 1], ["b", 2]]})

    def test_nested_json_round_trips_and_metadata_order_is_deterministic(self):
        source = SourceUnit("pass", "a.py", "commit")
        metadata = {"z": [{"k": [1, {"nested": True}]}], "a": {"empty": []}}
        first = AnalysisReport(source, metadata=metadata)
        second = AnalysisReport(source, metadata={"a": {"empty": []}, "z": [{"k": [1, {"nested": True}]}]})
        self.assertEqual(first.to_json(), second.to_json())
        self.assertEqual(json.loads(first.to_json())["metadata"], metadata)

    def test_metadata_rejects_unsupported_values_non_string_keys_and_non_finite_floats(self):
        source = SourceUnit("pass", "a.py", "commit")
        with self.assertRaisesRegex(TypeError, "JSON values"):
            AnalysisReport(source, metadata={"value": object()})
        with self.assertRaisesRegex(TypeError, "keys must be strings"):
            AnalysisReport(source, metadata={1: "value"})
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "non-finite"):
                AnalysisReport(source, metadata={"value": value})

    def test_model_construction_validates_decision_probability_detector_and_reasons(self):
        source = SourceUnit("pass", "a.py", "commit")
        with self.assertRaisesRegex(TypeError, "decision must"):
            dataclasses.replace(make_finding(source), decision="REPORT")
        for value, error in ((True, TypeError), (float("nan"), ValueError), (float("inf"), ValueError)):
            with self.subTest(probability=value), self.assertRaises(error):
                dataclasses.replace(make_finding(source), calibrated_probability=value)
        with self.assertRaisesRegex(TypeError, "detector_id must be a string"):
            Evidence(1, 1, "pass", 12)
        with self.assertRaisesRegex(ValueError, "detector_id must be non-empty"):
            Evidence(1, 1, "pass", " ")
        with self.assertRaisesRegex(TypeError, "validation_reasons must contain only strings"):
            Evidence(1, 1, "pass", "detector", validation_reasons=("ok", 3))

    def test_analysis_report_validates_findings_and_metadata_at_construction(self):
        source = SourceUnit("pass", "a.py", "commit")
        with self.assertRaisesRegex(TypeError, "Finding instances"):
            AnalysisReport(source, findings=(object(),))
        with self.assertRaisesRegex(TypeError, "metadata must"):
            AnalysisReport(source, metadata=[("x", 1)])

    def test_analysis_report_rejects_finding_file_mismatch(self):
        source = SourceUnit("pass", "src/a.py", "commit")
        finding = dataclasses.replace(make_finding(source), file="src/other.py")
        with self.assertRaisesRegex(ValueError, "file does not match"):
            AnalysisReport(source, findings=(finding,))

    def test_analysis_report_rejects_finding_commit_mismatch(self):
        source = SourceUnit("pass", "src/a.py", "commit")
        finding = dataclasses.replace(make_finding(source), commit_sha="other-commit")
        with self.assertRaisesRegex(ValueError, "commit_sha does not match"):
            AnalysisReport(source, findings=(finding,))

    def test_analysis_report_rejects_finding_source_hash_mismatch(self):
        source = SourceUnit("pass", "src/a.py", "commit")
        finding = dataclasses.replace(make_finding(source), source_hash="0" * 64)
        with self.assertRaisesRegex(ValueError, "source_hash does not match"):
            AnalysisReport(source, findings=(finding,))

    def test_analysis_report_accepts_equivalent_normalized_file_paths(self):
        source = SourceUnit("pass", "src/./a.py", "commit")
        finding = dataclasses.replace(make_finding(source), file="src\\a.py")
        self.assertEqual(len(AnalysisReport(source, findings=(finding,)).findings), 1)

    def test_finding_evidence_grade_requires_enum_and_defaults_to_unassessed(self):
        source = SourceUnit("pass", "a.py", "commit")
        finding = dataclasses.replace(make_finding(source), evidence_grade=EvidenceGrade.UNASSESSED)
        self.assertIs(finding.evidence_grade, EvidenceGrade.UNASSESSED)
        with self.assertRaisesRegex(TypeError, "evidence_grade must be an EvidenceGrade"):
            dataclasses.replace(finding, evidence_grade="STRONG")

    def test_ast_evidence_requires_mapping_input(self):
        with self.assertRaisesRegex(TypeError, "ast_evidence must be a mapping"):
            Evidence(1, 1, "pass", "detector", (("node", "Call"),))

    def test_validation_result_is_immutable_and_has_explicit_evidence_fields(self):
        observations = ["source line matches"]
        result = ValidationResult(
            ValidationStatus.SUPPORTED,
            EvidenceGrade.STRONG,
            observations,
            ("framework reachability unknown",),
            ("candidate confirmed at source location",),
            Decision.REPORT,
        )
        observations.append("later mutation")
        self.assertEqual(result.supporting_observations, ("source line matches",))
        self.assertEqual(result.missing_evidence, ("framework reachability unknown",))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.status = ValidationStatus.INCONCLUSIVE
        with self.assertRaisesRegex(TypeError, "ValidationStatus"):
            ValidationResult("SUPPORTED", EvidenceGrade.STRONG)


if __name__ == "__main__":
    unittest.main()
