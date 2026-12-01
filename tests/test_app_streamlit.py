"""Streamlit-level regression checks for baseline and Phase 2 workflows."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

try:
    from streamlit.testing.v1 import AppTest
except ImportError:  # Streamlit is an application dependency; keep discovery clear if absent.
    AppTest = None


@unittest.skipIf(AppTest is None, "Streamlit testing API is unavailable")
class StreamlitIntegrationTests(unittest.TestCase):
    def _app(self):
        return AppTest.from_file("app.py", default_timeout=30).run()

    def test_original_baseline_workflow_remains_available(self):
        app = self._app()
        app.text_area(key="submitted_code").set_value('result = eval("1")')
        app.checkbox[0].uncheck()  # Avoid requiring an installed Bandit executable.
        app.button[0].click().run()

        self.assertEqual(len(app.exception), 0)
        self.assertTrue(any("Analysis completed" in item.value for item in app.success))
        self.assertTrue(any("Findings with evidence" in item.value for item in app.subheader))
        self.assertFalse(any("Phase 2 contextual analysis" in item.value for item in app.subheader))

    def test_complete_phase2_workflow_renders_report_and_proposed_patch_safely(self):
        with patch("bandit_runner.scan_with_bandit", return_value=[]):
            app = self._app()
            app.text_area(key="submitted_code").set_value('result = eval("1")')
            next(item for item in app.checkbox if item.label == "Enable Phase 2 pipeline").check().run()
            next(item for item in app.checkbox
                 if item.label == "Include custom pattern detector in Phase 2").uncheck().run()
            # Optional stages default on in the UI when Phase 2 is enabled.
            app.button[0].click().run()

        self.assertEqual(len(app.exception), 0)
        self.assertTrue(any("Phase 2 contextual analysis" in item.value for item in app.subheader))
        self.assertTrue(any(item.label == "Download Phase 2 JSON report" for item in app.get("download_button")))
        payload = app.session_state["phase2_result"]
        parsed = json.loads(payload)
        self.assertGreaterEqual(len(parsed["findings"]), 1)
        self.assertTrue(any(item["detector_provenance"]["detector_id"].startswith("ast_context")
                            for item in parsed["findings"]))
        self.assertIn("validation_results", parsed["metadata"])
        self.assertIn("decision_policy", parsed["metadata"])
        self.assertIn("remediation", parsed["metadata"])
        proposals = parsed["metadata"]["remediation"]["proposals"]
        self.assertTrue(proposals)
        for proposed in (item for item in proposals if item.get("patch")):
            self.assertTrue(proposed["patch"]["unified_diff"])
            self.assertTrue(any(proposed["patch"]["unified_diff"] in item.value for item in app.code))

    def test_llm_review_control_is_explicit_and_disabled_by_default(self):
        app = self._app()
        enable = next(item for item in app.checkbox if item.label == "Enable Phase 2 pipeline")
        enable.check().run()
        llm_control = next(item for item in app.checkbox
                           if item.label == "LLM-assisted security review (external provider)")
        self.assertFalse(llm_control.value)
        isolated = next(item for item in app.checkbox
                        if item.label == "Run isolated candidate-patch checks")
        self.assertFalse(isolated.value)

    def test_isolated_patch_validation_has_an_explicit_ui_toggle(self):
        with patch("bandit_runner.scan_with_bandit", return_value=[]), \
             patch("phase2.remediation.execution_validator.scan_with_bandit", return_value=[]):
            app = self._app()
            app.text_area(key="submitted_code").set_value('value = eval("1")')
            next(item for item in app.checkbox if item.label == "Enable Phase 2 pipeline").check().run()
            next(item for item in app.checkbox if item.label == "Include custom pattern detector in Phase 2").uncheck().run()
            next(item for item in app.checkbox if item.label == "Run isolated candidate-patch checks").check().run()
            app.button[0].click().run()
        self.assertEqual(len(app.exception), 0)
        payload = json.loads(app.session_state["phase2_result"])
        self.assertIn("patch_execution_validation", payload["metadata"])
        validation = payload["metadata"]["patch_execution_validation"]
        self.assertIn(validation["status"], {"PASSED", "FAILED", "SKIPPED", "ERROR"})

    def test_java_ui_routes_source_only_to_java_phase2_stages(self):
        app = self._app()
        language = next(item for item in app.selectbox if item.label == "Language")
        language.set_value("Java").run()
        app.text_area(key="submitted_code").set_value(
            "class Demo { void run(String cmd) { Runtime.getRuntime().exec(cmd); } }"
        )
        next(item for item in app.checkbox if item.label == "Enable Phase 2 pipeline").check().run()
        java_rule = next(item for item in app.checkbox if item.label == "Java parser-based security rules")
        self.assertTrue(java_rule.value)
        app.button[0].click().run()

        self.assertEqual(len(app.exception), 0)
        payload = json.loads(app.session_state["phase2_result"])
        self.assertEqual(payload["source"]["language"], "Java")
        self.assertEqual(len(payload["findings"]), 1)
        stages = payload["metadata"]["language_stage_support"]["stages"]
        self.assertEqual(stages["baseline_pattern_rules"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["bandit"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["python_ast_context"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(payload["metadata"]["remediation"]["proposals"][0]["patch"], None)

    def test_java_ui_handles_multiline_local_sql_candidate_without_llm_credentials(self):
        app = self._app()
        language = next(item for item in app.selectbox if item.label == "Language")
        language.set_value("Java").run()
        app.text_area(key="submitted_code").set_value('''import java.sql.Statement;

class Demo {
    void search(Statement stmt, String input)
            throws Exception {
        String sql = "SELECT * FROM users WHERE name='"
                     + input + "'";
        stmt.executeQuery(sql);
    }
}
''')
        next(item for item in app.checkbox if item.label == "Enable Phase 2 pipeline").check().run()
        # The LLM remains opt-in; no provider credential or request is needed.
        llm = next(item for item in app.checkbox
                   if item.label == "LLM-assisted security review (external provider)")
        self.assertFalse(llm.value)
        app.button[0].click().run()

        self.assertEqual(len(app.exception), 0)
        payload = json.loads(app.session_state["phase2_result"])
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["detector_metadata"]["rule_id"],
                         "java_sql_string_concatenation")
        self.assertEqual(payload["findings"][0]["evidence"]["ast"]["rule_id"],
                         "java_sql_string_concatenation")
        self.assertEqual(payload["findings"][0]["line_range"], {"start": 8, "end": 8})
        self.assertEqual(
            payload["findings"][0]["evidence"]["ast"]["relevant_arguments"]["source_variable_location"],
            {"start_line": 6, "end_line": 7},
        )
        self.assertEqual(payload["metadata"]["language_stage_support"]["stages"]["java_context"], "COMPLETED")
        self.assertEqual(payload["metadata"]["language_stage_support"]["stages"]["llm_review"], "DISABLED")

    def test_java_detector_failure_shows_safe_diagnostic_without_echoing_source(self):
        from phase2.detectors.java_context import JavaDetectorError

        sensitive_source = "class Demo { String privateToken = 'do-not-display'; }"
        with patch("phase2.detectors.java_context.JavaContextDetector.detect",
                   side_effect=JavaDetectorError("Could not parse supported Java 8 syntax near line 1: JavaSyntaxError")):
            app = self._app()
            next(item for item in app.selectbox if item.label == "Language").set_value("Java").run()
            app.text_area(key="submitted_code").set_value(sensitive_source)
            next(item for item in app.checkbox if item.label == "Enable Phase 2 pipeline").check().run()
            app.button[0].click().run()

        self.assertEqual(len(app.exception), 0)
        self.assertTrue(any("Could not parse supported Java 8 syntax near line 1: JavaSyntaxError" in item.value
                            for item in app.error))
        self.assertFalse(any("do-not-display" in item.value for item in app.error))

    def test_github_pr_input_mode_renders_read_only_report(self):
        report = {
            "schema_version": "phase2-github-pr-1.0", "status": "PARTIAL", "read_only": True,
            "repository": "acme/widgets", "pull_request": {
                "number": 42, "title": "Safe update", "url": "https://github.com/acme/widgets/pull/42",
                "base_sha": "a" * 40, "head_sha": "b" * 40,
            },
            "changed_file_count": 0, "file_list_limited": False, "files": [], "limits": {},
        }
        with patch("phase2.github.GitHubPRAnalyzer.analyze", return_value=report):
            app = self._app()
            next(item for item in app.radio if item.label == "Input mode").set_value("GitHub pull request").run()
            next(item for item in app.text_input if item.label == "GitHub pull request URL").set_value(
                "https://github.com/acme/widgets/pull/42"
            ).run()
            app.button[0].click().run()

        self.assertEqual(len(app.exception), 0)
        self.assertIn("pr_review_result", app.session_state)
        self.assertTrue(any("GitHub pull request review" in item.value for item in app.subheader))
        self.assertTrue(any(item.label == "Download PR analysis JSON" for item in app.get("download_button")))

    def test_pr_ci_import_error_excerpt_and_partial_job_status_are_rendered(self):
        report = {
            "schema_version": "phase2-github-pr-1.0", "status": "PARTIAL", "read_only": True,
            "repository": "pallets/flask", "pull_request": {
                "number": 6168, "title": "Dependency update", "url": "https://github.com/pallets/flask/pull/6168",
                "base_sha": "a" * 40, "head_sha": "b" * 40,
            },
            "changed_file_count": 0, "file_list_limited": False, "files": [], "limits": {},
            "ci_investigation": {
                "status": "PARTIAL_OR_UNAVAILABLE",
                "checks": [{"name": "Development Versions", "status": "completed", "conclusion": "failure"}],
                "log_sources": [
                    {"source": "actions-job:112826354929", "status": "AVAILABLE", "reason": None},
                    {"source": "actions-job:112826354930", "status": "UNAVAILABLE", "reason": "LOG_UNAVAILABLE"},
                ],
                "observations": [{
                    "source": "actions-job:112826354929", "log_status": "AVAILABLE",
                    "line_number": 4, "excerpt": "ImportError: cannot import name 'ImmutableDict' from 'werkzeug.datastructures'",
                    "error_type": "IMPORT_ERROR", "affected_file": None, "affected_line": None,
                    "correlation": "UNCONFIRMED", "assessment": "OBSERVED",
                    "explanation": "The CI failure was observed, but no exact changed-file location was established; it remains unlinked to PR code.",
                }],
                "false_positive_assessments": "None made automatically.",
            },
        }
        with patch("phase2.github.GitHubPRAnalyzer.analyze", return_value=report):
            app = self._app()
            next(item for item in app.radio if item.label == "Input mode").set_value("GitHub pull request").run()
            next(item for item in app.text_input if item.label == "GitHub pull request URL").set_value(
                "https://github.com/pallets/flask/pull/6168"
            ).run()
            app.button[0].click().run()

        self.assertEqual(len(app.exception), 0)
        self.assertTrue(any("PARTIAL_OR_UNAVAILABLE" in item.value for item in app.markdown))
        self.assertTrue(any("actions-job:112826354929: AVAILABLE" in item.value for item in app.caption))
        self.assertTrue(any("actions-job:112826354930: UNAVAILABLE" in item.value for item in app.caption))
        self.assertTrue(any("ImportError: cannot import name 'ImmutableDict'" in item.value for item in app.code))


if __name__ == "__main__":
    unittest.main()
