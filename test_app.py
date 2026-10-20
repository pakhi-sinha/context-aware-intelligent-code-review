import unittest
from app import analyze

class AnalyzeTests(unittest.TestCase):
    def run_analysis(self, code, language="Python", context=""):
        return analyze(code, language, context)

    def test_sql_fstring_assigned_to_query(self):
        code = "query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\nconn.execute(query)"
        findings, _ = self.run_analysis(code, context="database query")
        match = next((f for f in findings if f.title == "Possible SQL built with an f-string"), None)
        self.assertIsNotNone(match)
        self.assertEqual(match.line, 1)

    def test_sql_fstring_in_execute(self):
        code = 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")'
        findings, _ = self.run_analysis(code)
        self.assertTrue(any(f.title == "Possible SQL built with an f-string" for f in findings))

    def test_os_system_detected(self):
        findings, _ = self.run_analysis('os.system("echo " + user_input)')
        self.assertTrue(any(f.title == "Use of os.system()" for f in findings))

    def test_non_python_language_is_gated(self):
        findings, notes = self.run_analysis("eval(x)", language="Java (not implemented)")
        self.assertEqual(findings, [])
        self.assertTrue(any("not implemented" in note for note in notes))

    def test_empty_code_has_no_findings(self):
        findings, _ = self.run_analysis("")
        self.assertEqual(findings, [])

    def test_context_limit_is_disclosed(self):
        _, notes = self.run_analysis("pass", context="authentication database")
        self.assertTrue(any("keyword-based" in note for note in notes))

if __name__ == "__main__":
    unittest.main()
