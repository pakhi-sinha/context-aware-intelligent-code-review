"""Synthetic tests for in-memory patch validation."""

from dataclasses import replace
import difflib
import hashlib
import unittest

from phase2.models import SourceUnit
from phase2.remediation.models import PatchProposal
from phase2.remediation.patch_validator import PatchValidator


def _patch(unit, expected="1", replacement="2", *, start=4, end=5, proposed=None, diff=None,
           start_line=None, end_line=None):
    proposed_source = unit.source[:start] + replacement + unit.source[end:]
    digest = hashlib.sha256(proposed_source.encode()).hexdigest() if proposed is None else proposed
    actual_start_line = len(__import__("re").findall(r"\r\n|\r|\n", unit.source[:start])) + 1
    actual_end_line = actual_start_line if start == end else len(__import__("re").findall(r"\r\n|\r|\n", unit.source[:end - 1])) + 1
    canonical_diff = "".join(difflib.unified_diff(
        unit.source.splitlines(keepends=True), proposed_source.splitlines(keepends=True),
        fromfile=unit.file, tofile=unit.file + ".proposed",
    ))
    return PatchProposal(
        unit.source_hash, digest, canonical_diff if diff is None else diff,
        actual_start_line if start_line is None else start_line,
        actual_end_line if end_line is None else end_line,
        "synthetic_constant_change", "synthetic_test",
        "patch_" + "a" * 24, start, end, expected, replacement, unit.file, unit.commit_sha,
    )


class PatchValidatorTests(unittest.TestCase):
    def setUp(self):
        self.validator = PatchValidator()
        self.unit = SourceUnit("x = 1\ny = 3\n", "src/patch.py", "commit-x")

    def test_valid_patch_is_syntax_checked_and_preserves_unaffected_lines(self):
        result, proposed = self.validator.validate(self.unit, _patch(self.unit))
        self.assertEqual(result.status, "SYNTAX_VALIDATED")
        self.assertTrue(result.source_identity_verified)
        self.assertTrue(result.patch_applicability)
        self.assertTrue(result.syntax_check)
        self.assertIn("OUTSIDE_TARGET_UNCHANGED", result.invariant_checks)
        self.assertEqual(proposed, "x = 2\ny = 3\n")
        self.assertEqual(self.unit.source, "x = 1\ny = 3\n")

    def test_stale_source_identity_is_rejected(self):
        patch = _patch(self.unit)
        changed = SourceUnit("x = 9\ny = 3\n", self.unit.file, self.unit.commit_sha)
        result, proposed = self.validator.validate(changed, patch)
        self.assertEqual(result.status, "REJECTED")
        self.assertIn("SOURCE_IDENTITY_MISMATCH", result.reasons)
        self.assertIsNone(proposed)

    def test_modified_target_anchor_is_rejected(self):
        patch = replace(_patch(self.unit), expected_text="9")
        result, proposed = self.validator.validate(self.unit, patch)
        self.assertEqual(result.status, "REJECTED")
        self.assertIn("PATCH_TARGET_MISMATCH", result.reasons)
        self.assertIsNone(proposed)

    def test_wrong_start_and_end_lines_are_rejected(self):
        source = "first = 1\nsecond = 2\nthird = 3\n"
        unit = SourceUnit(source, "src/multiline.py", "commit-multi")
        start, end = source.index("1"), source.index("third")
        expected, replacement = source[start:end], "9\nsecond = 4\n"
        for patch in (_patch(unit, expected, replacement, start=start, end=end, start_line=2, end_line=2),
                      _patch(unit, expected, replacement, start=start, end=end, start_line=1, end_line=1),
                      _patch(unit, expected, replacement, start=start, end=end, start_line=99, end_line=100)):
            with self.subTest(start=patch.start_line, end=patch.end_line):
                result, proposed = self.validator.validate(unit, patch)
                self.assertEqual(result.status, "REJECTED")
                self.assertIn("PATCH_LINE_RANGE_MISMATCH", result.reasons)
                self.assertIsNone(proposed)

    def test_multiline_replacement_and_newline_boundary_are_validated(self):
        source = "first = 1\nsecond = 2\nthird = 3\n"
        unit = SourceUnit(source, "src/multiline.py", "commit-multi")
        start = source.index("1")
        end = source.index("third")
        expected = source[start:end]
        replacement = "9\nsecond = 4\n"
        patch = _patch(unit, expected, replacement, start=start, end=end)
        result, proposed = self.validator.validate(unit, patch)
        self.assertEqual((patch.start_line, patch.end_line), (1, 2))
        self.assertEqual(result.status, "SYNTAX_VALIDATED")
        self.assertEqual(proposed, "first = 9\nsecond = 4\nthird = 3\n")

    def test_unrelated_missing_or_different_unified_diffs_are_rejected(self):
        for label, diff in (("unrelated", "--- x\n+++ y\n@@ -1 +1 @@\n-a\n+b\n"),
                            ("missing", ""),
                            ("different replacement", "--- src/patch.py\n+++ src/patch.py.proposed\n@@ -1 +1 @@\n-x = 1\n+x = 99\n")):
            with self.subTest(case=label):
                result, proposed = self.validator.validate(self.unit, _patch(self.unit, diff=diff))
                self.assertEqual(result.status, "REJECTED")
                self.assertIn("PATCH_DIFF_MISMATCH", result.reasons)
                self.assertIsNone(proposed)

    def test_inconsistent_diff_headers_hunks_and_extra_lines_are_rejected(self):
        canonical = _patch(self.unit).unified_diff
        bad_diffs = (
            ("incorrect hunk range", canonical.replace("@@ -1,2 +1,2 @@", "@@ -2,2 +2,2 @@", 1)),
            ("extra line", canonical + "+unexpected\n"),
            ("trailing section", canonical + "--- extra.py\n+++ extra.py.proposed\n@@ -1 +1 @@\n-a\n+b\n"),
            ("wrong headers", canonical.replace("--- src/patch.py", "--- other.py", 1)),
        )
        for label, diff in bad_diffs:
            with self.subTest(case=label):
                patch = replace(_patch(self.unit), unified_diff=diff)
                result, proposed = self.validator.validate(self.unit, patch)
                self.assertEqual(result.status, "REJECTED")
                self.assertIn("PATCH_DIFF_MISMATCH", result.reasons)
                self.assertIsNone(proposed)

    def test_diff_omitting_one_line_of_multiline_replacement_is_rejected(self):
        source = "first = 1\nsecond = 2\nthird = 3\n"
        unit = SourceUnit(source, "src/omitted-line.py", "commit-omitted-line")
        start, end = source.index("1"), source.index("third")
        patch = _patch(unit, expected=source[start:end], replacement="9\nsecond = 4\n", start=start, end=end)
        inconsistent = patch.unified_diff.replace("+second = 4\n", "", 1)
        result, proposed = self.validator.validate(unit, replace(patch, unified_diff=inconsistent))
        self.assertEqual(result.status, "REJECTED")
        self.assertIn("PATCH_DIFF_MISMATCH", result.reasons)
        self.assertIsNone(proposed)

    def test_proposed_hash_mismatch_is_rejected(self):
        patch = _patch(self.unit, proposed="0" * 64)
        result, proposed = self.validator.validate(self.unit, patch)
        self.assertEqual(result.status, "REJECTED")
        self.assertIn("PROPOSED_SOURCE_HASH_MISMATCH", result.reasons)
        self.assertIsNone(proposed)

    def test_proposed_source_mismatch_is_rejected(self):
        patch = _patch(self.unit, replacement="8", proposed="0" * 64)
        result, proposed = self.validator.validate(self.unit, patch)
        self.assertEqual(result.status, "REJECTED")
        self.assertIn("PROPOSED_SOURCE_HASH_MISMATCH", result.reasons)
        self.assertIsNone(proposed)

    def test_invalid_syntax_is_rejected_without_execution(self):
        patch = _patch(self.unit, replacement="(")
        result, proposed = self.validator.validate(self.unit, patch)
        self.assertEqual(result.status, "REJECTED")
        self.assertFalse(result.syntax_check)
        self.assertTrue(result.patch_applicability)
        self.assertTrue(any(reason.startswith("PROPOSED_SYNTAX_INVALID") for reason in result.reasons))
        self.assertIsNotNone(proposed)

    def test_patch_validation_is_deterministic(self):
        patch = _patch(self.unit)
        self.assertEqual(self.validator.validate(self.unit, patch), self.validator.validate(self.unit, patch))

    def test_empty_source_insertion_and_final_newline_are_handled(self):
        empty = SourceUnit("", "src/empty.py", "commit-empty")
        result, proposed = self.validator.validate(
            empty, _patch(empty, expected="", replacement="value = 1\n", start=0, end=0),
        )
        self.assertEqual(result.status, "SYNTAX_VALIDATED")
        self.assertEqual(proposed, "value = 1\n")

        no_final_newline = SourceUnit("value = 1", "src/no-final-newline.py", "commit-no-final")
        result, proposed = self.validator.validate(
            no_final_newline,
            _patch(no_final_newline, expected="1", replacement="2", start=8, end=9),
        )
        self.assertEqual(result.status, "SYNTAX_VALIDATED")
        self.assertEqual(proposed, "value = 2")

    def test_crlf_source_keeps_line_ranges_and_unaffected_newlines(self):
        source = "first = 1\r\nsecond = 2\r\n"
        unit = SourceUnit(source, "src/crlf.py", "commit-crlf")
        start = source.index("1")
        patch = _patch(unit, expected="1", replacement="9", start=start, end=start + 1)
        self.assertEqual((patch.start_line, patch.end_line), (1, 1))
        result, proposed = self.validator.validate(unit, patch)
        self.assertEqual(result.status, "SYNTAX_VALIDATED")
        self.assertEqual(proposed, "first = 9\r\nsecond = 2\r\n")

    def test_multiline_patch_line_range_is_inclusive_at_final_line(self):
        source = "first = 1\r\nsecond = 2"
        unit = SourceUnit(source, "src/crlf-multiline.py", "commit-crlf-multi")
        start, end = source.index("1"), len(source)
        patch = _patch(unit, expected=source[start:end], replacement="9\r\nsecond = 4", start=start, end=end)
        self.assertEqual((patch.start_line, patch.end_line), (1, 2))
        result, proposed = self.validator.validate(unit, patch)
        self.assertEqual(result.status, "SYNTAX_VALIDATED")
        self.assertEqual(proposed, "first = 9\r\nsecond = 4")


if __name__ == "__main__":
    unittest.main()
