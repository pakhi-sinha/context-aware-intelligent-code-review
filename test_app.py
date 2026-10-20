import unittest
import json
from unittest.mock import patch, Mock
from analyzer import analyze
from bandit_runner import scan_with_bandit, BanditScannerError

class AnalyzeTests(unittest.TestCase):
    def find_titles(self, code, language="Python", context=""):
        findings, notes = analyze(code, language, context)
        return findings, {f.title for f in findings}, notes

    def test_sql_assignment_line_number(self):
        code = "def f(user_input):\n    query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n    return conn.execute(query)"
        findings, titles, _ = self.find_titles(code, context="database")
        self.assertIn("Possible SQL built with an f-string", titles)
        self.assertEqual(next(f.line for f in findings if f.title == "Possible SQL built with an f-string"), 2)

    def test_sql_direct_execute(self):
        findings, titles, _ = self.find_titles('cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")')
        self.assertIn("Possible SQL built with an f-string", titles)

    def test_parameterized_sql_not_flagged_by_sql_rule(self):
        findings, titles, _ = self.find_titles("conn.execute('SELECT * FROM users WHERE name = ?', (user_input,))")
        self.assertNotIn("Possible SQL built with an f-string", titles)

    def test_os_system(self):
        _, titles, _ = self.find_titles('os.system("echo " + user_input)')
        self.assertIn("Use of os.system()", titles)

    def test_secret_assignment(self):
        _, titles, _ = self.find_titles("api_key = 'sk_test_1234567890'")
        self.assertIn("Possible hard-coded secret", titles)

    def test_eval(self):
        _, titles, _ = self.find_titles("result = eval(user_input)")
        self.assertIn("Use of eval()", titles)

    def test_bare_except(self):
        _, titles, _ = self.find_titles("try:\n    work()\nexcept:\n    pass")
        self.assertIn("Bare except clause", titles)

    def test_clean_code_has_no_findings(self):
        findings, _, _ = self.find_titles("def add(a, b):\n    return a + b")
        self.assertEqual(findings, [])

    def test_non_python_language(self):
        findings, _, notes = self.find_titles("eval(x)", language="Java (not implemented)")
        self.assertEqual(findings, [])
        self.assertTrue(any("Python only" in n for n in notes))

    @patch("bandit_runner.subprocess.run")
    def test_bandit_json_result_is_normalized(self, run_mock):
        run_mock.return_value = Mock(returncode=1, stdout=json.dumps({"results": [{
            "issue_severity": "HIGH", "issue_confidence": "HIGH", "test_name": "test_eval",
            "test_id": "B307", "issue_text": "Use of eval detected.", "line_number": 1
        }]}), stderr="")
        findings = scan_with_bandit("result = eval(user_input)")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].source, "Bandit static analyzer")
        self.assertEqual(findings[0].line, 1)
        self.assertEqual(findings[0].severity, "High")

    @patch("bandit_runner.subprocess.run")
    def test_bandit_empty_results(self, run_mock):
        run_mock.return_value = Mock(returncode=0, stdout=json.dumps({"results": []}), stderr="")
        self.assertEqual(scan_with_bandit("def add(a, b): return a + b"), [])

    @patch("bandit_runner.subprocess.run")
    def test_bandit_error_is_reported(self, run_mock):
        run_mock.return_value = Mock(returncode=2, stdout="", stderr="scanner setup failed")
        with self.assertRaises(BanditScannerError):
            scan_with_bandit("pass")

if __name__ == "__main__":
    unittest.main()
