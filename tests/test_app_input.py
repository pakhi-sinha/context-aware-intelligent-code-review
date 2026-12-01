"""Source upload and paste boundary validation tests."""

from __future__ import annotations

import unittest

from phase2.app_input import MAX_SOURCE_BYTES, SourceInputError, prepare_source


class AppInputTests(unittest.TestCase):
    def test_pasted_source_is_named_and_preserved(self):
        self.assertEqual(prepare_source("print('ok')"), ("print('ok')", "pasted_code.py"))

    def test_utf8_python_upload_is_decoded(self):
        code, name = prepare_source("", uploaded_name="sample.PY", uploaded_bytes="# λ\n".encode())
        self.assertEqual(code, "# λ\n")
        self.assertEqual(name, "sample.PY")

    def test_empty_paste_and_upload_are_rejected(self):
        for arguments in ({}, {"uploaded_name": "empty.py", "uploaded_bytes": b""}):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(SourceInputError, "non-empty"):
                prepare_source("  \n", **arguments)

    def test_invalid_utf8_upload_is_rejected(self):
        with self.assertRaisesRegex(SourceInputError, "UTF-8"):
            prepare_source("", uploaded_name="bad.py", uploaded_bytes=b"\xff")

    def test_unsupported_upload_type_is_rejected(self):
        with self.assertRaisesRegex(SourceInputError, r"\.py"):
            prepare_source("", uploaded_name="notes.txt", uploaded_bytes=b"text")

    def test_oversized_upload_and_paste_are_rejected(self):
        too_large = b"x" * (MAX_SOURCE_BYTES + 1)
        with self.assertRaisesRegex(SourceInputError, "5 MiB"):
            prepare_source("", uploaded_name="large.py", uploaded_bytes=too_large)
        with self.assertRaisesRegex(SourceInputError, "5 MiB"):
            prepare_source("x" * (MAX_SOURCE_BYTES + 1))

    def test_upload_read_failures_are_safe(self):
        with self.assertRaisesRegex(SourceInputError, "could not be read"):
            prepare_source("", uploaded_name="file.py", uploaded_bytes=None)


if __name__ == "__main__":
    unittest.main()
