"""Strict bounded parser for added line ranges in GitHub unified diff patches."""

from __future__ import annotations

import re
from dataclasses import dataclass


MAX_PATCH_BYTES = 1_000_000
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")


@dataclass(frozen=True)
class DiffParseResult:
    status: str
    added_line_ranges: tuple[tuple[int, int], ...] = ()
    reason: str = ""
    hunk_count: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "added_line_ranges": [[start, end] for start, end in self.added_line_ranges],
            "reason": self.reason,
            "hunk_count": self.hunk_count,
        }


def _compress(lines: set[int]) -> tuple[tuple[int, int], ...]:
    ordered = sorted(lines)
    if not ordered:
        return ()
    result: list[tuple[int, int]] = []
    start = previous = ordered[0]
    for line in ordered[1:]:
        if line == previous + 1:
            previous = line
            continue
        result.append((start, previous))
        start = previous = line
    result.append((start, previous))
    return tuple(result)


def parse_unified_diff(patch: str | None, *, maximum_bytes: int = MAX_PATCH_BYTES) -> DiffParseResult:
    if patch is None:
        return DiffParseResult("UNAVAILABLE", reason="GitHub did not provide a text patch (possibly binary or too large).")
    if not isinstance(patch, str):
        return DiffParseResult("MALFORMED", reason="Patch data is not text.")
    if len(patch.encode("utf-8", errors="replace")) > maximum_bytes:
        return DiffParseResult("TRUNCATED", reason="Patch exceeds the configured size limit.")
    lines = patch.splitlines()
    if not lines:
        return DiffParseResult("MALFORMED", reason="Patch is empty.")
    added: set[int] = set()
    hunk_count = 0
    index = 0
    while index < len(lines):
        match = _HUNK.match(lines[index])
        if match is None:
            if lines[index].startswith("@@"):
                return DiffParseResult("MALFORMED", reason="A diff hunk header is malformed.", hunk_count=hunk_count)
            index += 1
            continue
        hunk_count += 1
        old_expected = int(match.group(2) or 1)
        new_expected = int(match.group(4) or 1)
        new_line = int(match.group(3))
        old_seen = new_seen = 0
        index += 1
        while index < len(lines) and not lines[index].startswith("@@"):
            line = lines[index]
            if line.startswith("\\"):
                index += 1
                continue
            if line.startswith("+"):
                added.add(new_line)
                new_line += 1
                new_seen += 1
            elif line.startswith("-"):
                old_seen += 1
            elif line.startswith(" "):
                old_seen += 1
                new_line += 1
                new_seen += 1
            else:
                return DiffParseResult("MALFORMED", reason="A diff hunk contains an invalid line prefix.", hunk_count=hunk_count)
            index += 1
        if old_seen != old_expected or new_seen != new_expected:
            return DiffParseResult("TRUNCATED", reason="A diff hunk is incomplete or its line counts do not match its header.", hunk_count=hunk_count)
    if not hunk_count:
        return DiffParseResult("UNAVAILABLE", reason="Patch contains no parseable unified-diff hunks.")
    return DiffParseResult("COMPLETE", _compress(added), hunk_count=hunk_count)
