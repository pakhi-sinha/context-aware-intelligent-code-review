"""In-memory validation of proposed source patches; never writes or executes source."""

from __future__ import annotations

import ast
import difflib
import hashlib
import re

from ..models import SourceUnit, normalize_file_path
from .models import PatchProposal, PatchValidationResult


class PatchValidator:
    validator_id = "deterministic_patch_validator"

    def validate(self, source_unit: SourceUnit, patch: PatchProposal) -> tuple[PatchValidationResult, str | None]:
        if not isinstance(source_unit, SourceUnit) or not isinstance(patch, PatchProposal):
            raise TypeError("validate requires a SourceUnit and PatchProposal")
        source = source_unit.source
        actual_source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
        identity_ok = (
            source_unit.source_hash == actual_source_hash == patch.original_source_hash
            and source_unit.commit_sha == patch.commit_sha
            and normalize_file_path(source_unit.file) == normalize_file_path(patch.file)
        )
        if not identity_ok:
            return PatchValidationResult("REJECTED", None, False, False, (),
                                         ("SOURCE_IDENTITY_MISMATCH",)), None
        if not (0 <= patch.start_offset <= patch.end_offset <= len(source)):
            return PatchValidationResult("REJECTED", None, False, True, (),
                                         ("PATCH_RANGE_OUT_OF_BOUNDS",)), None
        if source[patch.start_offset:patch.end_offset] != patch.expected_text:
            return PatchValidationResult("REJECTED", None, False, True, (),
                                         ("PATCH_TARGET_MISMATCH",)), None
        # Offsets use Python character indexes and the affected line range is
        # inclusive: insertions affect their containing line; replacements use
        # the lines containing the first and last replaced characters.
        start_line = _line_at(source, patch.start_offset)
        end_line = start_line if patch.start_offset == patch.end_offset else _line_at(source, patch.end_offset - 1)
        if (patch.start_line, patch.end_line) != (start_line, end_line):
            return PatchValidationResult("REJECTED", None, True, True, (),
                                         ("PATCH_LINE_RANGE_MISMATCH",)), None
        proposed = source[:patch.start_offset] + patch.replacement_text + source[patch.end_offset:]
        digest = hashlib.sha256(proposed.encode("utf-8")).hexdigest()
        if digest != patch.proposed_source_hash:
            return PatchValidationResult("REJECTED", None, False, True, (),
                                         ("PROPOSED_SOURCE_HASH_MISMATCH",)), None
        if source[:patch.start_offset] != proposed[:patch.start_offset] or source[patch.end_offset:] != proposed[patch.start_offset + len(patch.replacement_text):]:
            return PatchValidationResult("REJECTED", None, True, True, (),
                                         ("UNRELATED_SOURCE_CHANGED",)), None
        expected_diff = "".join(difflib.unified_diff(
            source.splitlines(keepends=True), proposed.splitlines(keepends=True),
            fromfile=patch.file, tofile=patch.file + ".proposed",
        ))
        if not patch.unified_diff or patch.unified_diff != expected_diff:
            return PatchValidationResult("REJECTED", None, True, True,
                                         ("OUTSIDE_TARGET_UNCHANGED",),
                                         ("PATCH_DIFF_MISMATCH",)), None
        try:
            ast.parse(proposed, filename=source_unit.file, mode="exec")
        except (SyntaxError, ValueError, TypeError) as exc:
            return PatchValidationResult("REJECTED", False, True, True, ("OUTSIDE_TARGET_UNCHANGED",),
                                         (f"PROPOSED_SYNTAX_INVALID: {type(exc).__name__}",)), proposed
        return PatchValidationResult("SYNTAX_VALIDATED", True, True, True,
                                     ("OUTSIDE_TARGET_UNCHANGED", "PROPOSED_HASH_MATCHES", "PATCH_DIFF_MATCHES"), ()), proposed


def _line_at(source: str, offset: int) -> int:
    """Return the 1-based source line at a character offset (CR/LF aware)."""
    return len(re.findall(r"\r\n|\r|\n", source[:offset])) + 1
