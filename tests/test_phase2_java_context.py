"""Synthetic Java parser, separation, validation and pipeline regressions."""

from __future__ import annotations

import unittest

from phase2.detectors.java_context import JavaContextDetector, JavaDetectorError
from phase2.models import Decision, Evidence, Finding, SourceUnit, ValidationStatus
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator
from phase2.policy import DecisionEngine
from phase2.remediation import RemediationEngine
from phase2.validators.evidence_validator import EvidenceValidator


JAVA_SOURCE = '''import java.sql.Statement;
import java.io.ObjectInputStream;
class Demo {
    void run(String user, Statement statement, ObjectInputStream input) throws Exception {
        statement.executeQuery(
            "SELECT * FROM users WHERE name='" + user + "'");
        Runtime.getRuntime().exec(user);
        new ProcessBuilder("sh", "-c", user).start();
        input.readObject();
    }
}
'''


def java_unit(source: str = JAVA_SOURCE, name: str = "Demo.java") -> SourceUnit:
    return SourceUnit(source, name, "java-test-commit", language="Java")


class JavaContextTests(unittest.TestCase):
    def test_multiline_local_sql_concatenation_is_linked_to_statement_sink(self):
        source = java_unit('''import java.sql.Statement;

class Demo {
    void search(Statement stmt, String input)
            throws Exception {
        String sql = "SELECT * FROM users WHERE name='"
                     + input + "'";
        stmt.executeQuery(sql);
    }
}
''', "Demo.java")
        finding, = JavaContextDetector().detect(source)
        self.assertEqual(finding.category, "SQL injection")
        self.assertEqual(finding.detector_metadata["rule_id"], "java_sql_string_concatenation")
        self.assertEqual((finding.start_line, finding.end_line), (8, 8))
        evidence = finding.evidence.ast_evidence_dict()
        self.assertEqual(evidence["qualified_api"], "java.sql.Statement.executeQuery")
        self.assertEqual(evidence["enclosing_function"], "search")
        self.assertEqual(evidence["enclosing_class"], "Demo")
        self.assertEqual(evidence["relevant_arguments"], {
            "sql_argument": "local-string-initializer-concatenation",
            "source_variable": "sql",
            "source_variable_location": {"start_line": 6, "end_line": 7},
        })

    def test_multiline_local_sql_candidate_survives_validation_reconciliation_and_policy(self):
        source = java_unit('''import java.sql.Statement;

class Demo {
    void search(Statement stmt, String input)
            throws Exception {
        String sql = "SELECT * FROM users WHERE name='"
                     + input + "'";
        stmt.executeQuery(sql);
    }
}
''', "Demo.java")
        report = AnalysisOrchestrator().analyze(source, AnalysisOptions(
            run_custom_analyzer=True,
            run_bandit=True,
            run_ast_context=True,
            run_java_context=True,
            run_evidence_validation=True,
            run_finding_reconciliation=True,
            run_decision_policy=True,
            run_llm_review=False,
        ))
        self.assertEqual(len(report.findings), 1)
        finding = report.findings[0]
        self.assertEqual(finding.detector_id, "java_context:java_sql_string_concatenation")
        self.assertEqual(report.metadata["validation_results"][finding.finding_id]["status"], "SUPPORTED")
        self.assertEqual(report.metadata["decision_policy"]["decisions"][finding.finding_id]["outcome"], "HUMAN_REVIEW")
        stages = report.metadata["language_stage_support"]["stages"]
        self.assertEqual(stages["java_context"], "COMPLETED")
        self.assertEqual(stages["baseline_pattern_rules"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["bandit"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["python_ast_context"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["llm_review"], "DISABLED")
        self.assertNotIn("llm_review", report.metadata["detectors_requested"])
        self.assertTrue(report.to_json())

    def test_reassigned_local_sql_string_is_not_mistaken_for_original_concatenation(self):
        source = java_unit('''import java.sql.Statement;
class Demo {
    void search(Statement stmt, String input) throws Exception {
        String sql = "SELECT * FROM users WHERE name='" + input;
        sql = "SELECT * FROM users WHERE name='fixed'";
        stmt.executeQuery(sql);
    }
}
''', "Demo.java")
        self.assertEqual(JavaContextDetector().detect(source), ())

    def test_bounded_rules_report_exact_provenance_context_and_abstention(self):
        source = java_unit()
        findings = JavaContextDetector().detect(source)
        rules = {item.detector_metadata["rule_id"] for item in findings}
        self.assertEqual(rules, {
            "java_sql_string_concatenation", "java_runtime_exec",
            "java_process_builder", "java_objectinputstream_readobject",
        })
        self.assertTrue(all(item.decision is Decision.ABSTAIN for item in findings))
        self.assertTrue(all(item.evidence_grade.value == "UNASSESSED" for item in findings))
        self.assertTrue(all(item.detector_id.endswith(item.detector_metadata["rule_id"]) for item in findings))
        self.assertTrue(all(item.evidence.detector_id == "java_context" for item in findings))
        self.assertTrue(all(item.severity == "Medium" and item.detector_metadata["explanation"] for item in findings))
        self.assertTrue(all(item.evidence.ast_evidence_dict()["enclosing_class"] == "Demo" for item in findings))
        sql = next(item for item in findings if item.category == "SQL injection")
        self.assertEqual((sql.start_line, sql.end_line), (5, 6))
        evidence = sql.evidence.ast_evidence_dict()
        self.assertEqual(evidence["qualified_api"], "java.sql.Statement.executeQuery")
        self.assertEqual(evidence["enclosing_function"], "run")
        self.assertEqual(evidence["enclosing_class"], "Demo")
        self.assertEqual(evidence["language"], "Java")
        self.assertIn("SELECT", sql.evidence.excerpt)
        process = next(item for item in findings if item.detector_metadata["rule_id"] == "java_process_builder")
        self.assertEqual((process.start_line, process.end_line), (8, 8))

    def test_parameterized_sql_and_unrelated_apis_are_not_reported(self):
        source = java_unit('''import java.sql.Statement;
class Safe {
  void run(Statement statement, String value) throws Exception {
    statement.executeQuery("SELECT * FROM users WHERE name = ?");
    Logger logger = new Logger();
    logger.executeQuery("SELECT *" + value);
    helper.exec(value);
    logger.readObject();
  }
}
''', "Safe.java")
        self.assertEqual(JavaContextDetector().detect(source), ())

    def test_custom_types_named_like_security_apis_are_not_assumed_to_be_jdk_types(self):
        source = java_unit('''class Statement {
  void executeQuery(String query) {}
}
class Runtime {
  static Runtime getRuntime() { return new Runtime(); }
  void exec(String command) {}
}
class CustomTypes {
  void run(String user, Statement statement) {
    statement.executeQuery("SELECT *" + user);
    Runtime.getRuntime().exec(user);
  }
}
''', "CustomTypes.java")
        self.assertEqual(JavaContextDetector().detect(source), ())

    def test_comments_do_not_create_findings(self):
        source = java_unit('''class Comments {
  // Runtime.getRuntime().exec(user);
  /* new ProcessBuilder("sh", user); */
  String note = "ObjectInputStream.readObject";
}
''', "Comments.java")
        self.assertEqual(JavaContextDetector().detect(source), ())

    def test_unstarted_process_builder_is_not_reported_as_execution(self):
        source = java_unit('''class BuilderOnly {
  void run(String value) {
    new ProcessBuilder("tool", value);
  }
}
''', "BuilderOnly.java")
        self.assertEqual(JavaContextDetector().detect(source), ())

    def test_only_declared_statement_and_object_stream_receivers_are_resolved(self):
        source = java_unit('''class Types {
  void run(String x, FakeStatement statement, FakeInput input) throws Exception {
    statement.executeQuery("SELECT *" + x);
    input.readObject();
    Runtime.getRuntime().exec(x);
  }
}
''', "Types.java")
        results = JavaContextDetector().detect(source)
        self.assertEqual({f.detector_metadata["rule_id"] for f in results}, {"java_runtime_exec"})

    def test_declared_runtime_receiver_and_multiline_process_builder(self):
        source = java_unit('''class Commands {
  void run(Runtime runtime, String value) throws Exception {
    runtime.exec(value);
    new ProcessBuilder(
        "sh",
        value
    ).start();
  }
}
''', "Commands.java")
        findings = JavaContextDetector().detect(source)
        self.assertEqual({item.detector_metadata["rule_id"] for item in findings},
                         {"java_runtime_exec", "java_process_builder"})
        builder = next(item for item in findings if item.detector_metadata["rule_id"] == "java_process_builder")
        self.assertEqual((builder.start_line, builder.end_line), (4, 7))
        self.assertEqual(builder.evidence.ast_evidence_dict()["enclosing_function"], "run")

    def test_java_syntax_errors_and_java_8_grammar_limit_are_explicit(self):
        for text in ("class Broken { void f( { }", "record NewSyntax(int value) {}"):
            with self.subTest(text=text), self.assertRaises(JavaDetectorError):
                JavaContextDetector().detect(java_unit(text, "Broken.java"))

    def test_python_input_is_never_sent_to_java_parser(self):
        source = SourceUnit("value = eval(data)\n", "example.py", "py-commit")
        self.assertEqual(JavaContextDetector().detect(source), ())

    def test_evidence_validation_reconstructs_java_candidate(self):
        source = java_unit()
        finding = next(f for f in JavaContextDetector().detect(source) if f.detector_metadata["rule_id"] == "java_runtime_exec")
        result = EvidenceValidator().validate(source, finding)
        self.assertEqual(result.status, ValidationStatus.SUPPORTED)
        self.assertEqual(result.evidence_grade.value, "STRONG")
        self.assertEqual(result.recommended_decision, Decision.REPORT)
        self.assertTrue(any("exploitability is not established" in reason for reason in result.validation_reasons))

    def test_forged_java_api_metadata_is_rejected(self):
        source = java_unit()
        finding = next(f for f in JavaContextDetector().detect(source) if f.detector_metadata["rule_id"] == "java_runtime_exec")
        ast = finding.evidence.ast_evidence_dict()
        ast["qualified_api"] = "com.example.Anything.exec"
        forged = Finding(
            file=finding.file, commit_sha=finding.commit_sha, source_hash=finding.source_hash,
            start_line=finding.start_line, end_line=finding.end_line, category=finding.category,
            title=finding.title,
            evidence=Evidence(finding.start_line, finding.end_line, finding.evidence.excerpt,
                              finding.evidence.detector_id, ast),
            severity=finding.severity, detector_id=finding.detector_id,
            detector_metadata=finding.detector_metadata,
        )
        self.assertEqual(EvidenceValidator().validate(source, forged).status, ValidationStatus.UNSUPPORTED)

    def test_complete_pipeline_integrates_java_validation_policy_and_guidance_only(self):
        source = java_unit()
        report = AnalysisOrchestrator().analyze(source, AnalysisOptions(
            run_custom_analyzer=True,
            run_bandit=True,
            run_java_context=True,
            run_evidence_validation=True,
            run_finding_reconciliation=True,
            run_decision_policy=True,
            run_remediation=True,
            run_isolated_patch_validation=True,
        ))
        self.assertEqual(len(report.findings), 4)
        self.assertEqual(report.metadata["language_stage_support"]["stages"]["baseline_pattern_rules"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(report.metadata["language_stage_support"]["stages"]["bandit"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(report.metadata["language_stage_support"]["stages"]["python_ast_context"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(tuple(report.metadata["detectors_requested"]), ("java_context",))
        self.assertTrue(all(value["status"] == "SUPPORTED" for value in report.metadata["validation_results"].values()))
        self.assertTrue(all(value["outcome"] == "HUMAN_REVIEW" for value in report.metadata["decision_policy"]["decisions"].values()))
        proposals = report.metadata["remediation"]["proposals"]
        self.assertEqual({item["rule_id"] for item in proposals}, {
            "java_sql_string_concatenation", "java_runtime_exec",
            "java_process_builder", "java_objectinputstream_readobject",
        })
        self.assertTrue(all(item["patch"] is None for item in proposals))
        self.assertTrue(all(item["status"] == "MANUAL_REVIEW_REQUIRED" for item in proposals))
        self.assertEqual(report.metadata["patch_execution_validation"]["status"], "SKIPPED")
        self.assertEqual(report.metadata["patch_execution_validation"]["reason"], "JAVA_REMEDIATION_IS_GUIDANCE_ONLY")
        self.assertTrue(report.to_json())

    def test_default_java_pipeline_marks_language_stages_and_runs_no_detectors(self):
        report = AnalysisOrchestrator().analyze(java_unit(), AnalysisOptions())
        self.assertEqual(report.findings, ())
        stages = report.metadata["language_stage_support"]["stages"]
        self.assertEqual(stages["baseline_pattern_rules"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["bandit"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["java_context"], "DISABLED")
        self.assertEqual(tuple(report.metadata["detectors_requested"]), ())


if __name__ == "__main__":
    unittest.main()
