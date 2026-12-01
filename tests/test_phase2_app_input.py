import unittest

from phase2.app_input import SourceInputError, detect_language, prepare_source


class MultiLanguageInputTests(unittest.TestCase):
    def test_pasted_and_uploaded_java_source(self):
        self.assertEqual(prepare_source("class A {}", language="Java"), ("class A {}", "pasted_code.java"))
        self.assertEqual(prepare_source("", uploaded_name="A.java", uploaded_bytes=b"class A {}", language="Java"),
                         ("class A {}", "A.java"))
        self.assertEqual(prepare_source("", uploaded_name="A.java", uploaded_bytes=b"class A {}"),
                         ("class A {}", "A.java"))
        self.assertEqual(detect_language("A.java"), "Java")
        self.assertEqual(detect_language("a.PY"), "Python")

    def test_python_upload_contract_is_preserved(self):
        self.assertEqual(prepare_source("x = 1\n"), ("x = 1\n", "pasted_code.py"))
        self.assertEqual(prepare_source("", uploaded_name="a.py", uploaded_bytes=b"x = 1", language="Python"),
                         ("x = 1", "a.py"))

    def test_upload_extensions_must_match_selected_language(self):
        with self.assertRaisesRegex(SourceInputError, "selected language"):
            prepare_source("", uploaded_name="A.py", uploaded_bytes=b"class A {}", language="Java")
        with self.assertRaisesRegex(SourceInputError, "selected language"):
            prepare_source("", uploaded_name="A.java", uploaded_bytes=b"x = 1", language="Python")

    def test_unknown_language_is_rejected(self):
        with self.assertRaisesRegex(SourceInputError, "supported language"):
            prepare_source("class A {}", language="Kotlin")


if __name__ == "__main__":
    unittest.main()
