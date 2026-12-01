#!/usr/bin/env python3
"""Validate Phase 1 source retrieval and recorded line ranges.

Reads the three JSONL metadata splits and source_index.csv, then checks that
all referenced files exist and their inclusive start_line/end_line ranges fit
inside the retrieved source files. It prints aggregate counts only; it does
not print vulnerability descriptions, labels, PoCs, or source snippets.

Run from phase1_starter:
    python validate_phase1_sources.py
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

SPLITS = ("development", "validation", "test")


def as_positive_int(value: object) -> int | None:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number >= 1 else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("phase1_data"))
    parser.add_argument("--source-dir", type=Path, default=Path("phase1_data/source_code"))
    args = parser.parse_args()

    data_dir = args.data_dir.resolve()
    source_dir = args.source_dir.resolve()
    index_file = source_dir / "source_index.csv"
    if not index_file.is_file():
        raise FileNotFoundError(f"Source index not found: {index_file}")

    index: dict[tuple[str, str, str, str], dict[str, str]] = {}
    with index_file.open("r", newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            key = (row.get("split", ""), row.get("repo_id", ""),
                   row.get("commit_sha", ""), row.get("file", ""))
            index[key] = row

    counts = Counter()
    per_split: dict[str, Counter] = defaultdict(Counter)
    line_count_cache: dict[Path, int | None] = {}

    for split in SPLITS:
        jsonl_path = data_dir / f"{split}.jsonl"
        if not jsonl_path.is_file():
            raise FileNotFoundError(f"Required split file not found: {jsonl_path}")
        with jsonl_path.open("r", encoding="utf-8") as handle:
            for line_no, raw in enumerate(handle, 1):
                if not raw.strip():
                    continue
                record = json.loads(raw)
                counts["finding_records"] += 1
                per_split[split]["finding_records"] += 1

                key = (split, str(record.get("repo_id", "")),
                       str(record.get("commit_sha", "")).lower(),
                       str(record.get("file", "")))
                item = index.get(key)
                if item is None:
                    counts["missing_index_entries"] += 1
                    per_split[split]["missing_index_entries"] += 1
                    continue

                status = item.get("status", "")
                if status not in {"downloaded", "cached"}:
                    counts["index_not_ready"] += 1
                    per_split[split]["index_not_ready"] += 1
                    continue

                relative = item.get("source_path", "")
                if not relative:
                    counts["empty_source_paths"] += 1
                    per_split[split]["empty_source_paths"] += 1
                    continue
                path = (source_dir / Path(relative)).resolve()
                if source_dir not in path.parents:
                    counts["unsafe_source_paths"] += 1
                    per_split[split]["unsafe_source_paths"] += 1
                    continue
                if not path.is_file():
                    counts["missing_source_files"] += 1
                    per_split[split]["missing_source_files"] += 1
                    continue

                if path not in line_count_cache:
                    try:
                        content = path.read_text(encoding="utf-8", errors="replace")
                        line_count_cache[path] = len(content.splitlines())
                    except OSError:
                        line_count_cache[path] = None
                number_of_lines = line_count_cache[path]
                if number_of_lines is None:
                    counts["unreadable_source_files"] += 1
                    per_split[split]["unreadable_source_files"] += 1
                    continue

                start = as_positive_int(record.get("start_line"))
                end = as_positive_int(record.get("end_line"))
                if start is None or end is None or end < start:
                    counts["invalid_line_metadata"] += 1
                    per_split[split]["invalid_line_metadata"] += 1
                elif end > number_of_lines:
                    counts["out_of_range_line_ranges"] += 1
                    per_split[split]["out_of_range_line_ranges"] += 1
                else:
                    counts["valid_line_ranges"] += 1
                    per_split[split]["valid_line_ranges"] += 1

    print("=== Phase 1 source validation ===")
    print(f"Finding records checked:      {counts['finding_records']}")
    print(f"Unique source-index entries:   {len(index)}")
    print(f"Unique source files readable: {len(line_count_cache) - sum(1 for v in line_count_cache.values() if v is None)}")
    print(f"Valid line ranges:             {counts['valid_line_ranges']}")
    print(f"Out-of-range line ranges:      {counts['out_of_range_line_ranges']}")
    print(f"Invalid line metadata:         {counts['invalid_line_metadata']}")
    print(f"Missing index entries:         {counts['missing_index_entries']}")
    print(f"Missing source files:          {counts['missing_source_files']}")
    print(f"Other source/index errors:     {counts['index_not_ready'] + counts['empty_source_paths'] + counts['unsafe_source_paths'] + counts['unreadable_source_files']}")

    print("\nBy split:")
    for split in SPLITS:
        c = per_split[split]
        print(f"  {split}: records={c['finding_records']}, valid_ranges={c['valid_line_ranges']}, "
              f"out_of_range={c['out_of_range_line_ranges']}, invalid_metadata={c['invalid_line_metadata']}")

    problems = sum(counts[k] for k in (
        "out_of_range_line_ranges", "invalid_line_metadata", "missing_index_entries",
        "index_not_ready", "empty_source_paths", "unsafe_source_paths",
        "missing_source_files", "unreadable_source_files",
    ))
    if problems:
        print("\nValidation found issues. Do not start benchmark evaluation yet; inspect the dataset/source mapping.")
        return 2
    print("\nAll finding records map to readable source files and valid recorded line ranges.")
    print("This validates retrieval and line bounds only; it does not validate vulnerability truth or scanner performance.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, json.JSONDecodeError, csv.Error, ValueError) as exc:
        print(f"ERROR: {exc}")
        raise SystemExit(1)
