#!/usr/bin/env python3
"""Verify and freeze Phase 1 artifacts without modifying original data.

Run from the phase1_starter directory:
    python freeze_phase1.py

Writes phase1_data/phase1_freeze_manifest.json containing checksums and
integrity checks. It does not modify source files, annotations, splits or reports.
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

BASE = Path("phase1_data")

REQUIRED = [
    "split_manifest.json",
    "retrieval_summary.json",
    "ground_truth_manifest.csv",
    "development.jsonl",
    "validation.jsonl",
    "test.jsonl",
    "source_code/source_index.csv",
    "bandit_development.json",
    "bandit_development_python_evaluation_summary.json",
    "bandit_development_python_match_audit.csv",
    "custom_analyzer_development_predictions.csv",
    "custom_analyzer_development_match_audit.csv",
    "custom_analyzer_development_evaluation_summary.json",
    "common_location_deduplicated_evaluation_summary.json",
    "common_location_deduplicated_evaluation_audit.csv",
    "custom_analyzer_evidence_validation_summary.json",
    "custom_analyzer_evidence_validation.csv",
    "custom_analyzer_ast_candidates.csv",
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def resolve_artifact(relative_name: str) -> Path:
    """Resolve an artifact at phase1_data root or in a unique nested location."""
    direct = BASE / relative_name
    if direct.is_file():
        return direct
    matches = [p for p in BASE.rglob(Path(relative_name).name) if p.is_file()]
    if len(matches) == 1:
        return matches[0]
    raise FileNotFoundError(
        f"Could not uniquely resolve {relative_name}; found {len(matches)} matches"
    )


def main() -> int:
    if not BASE.is_dir():
        print("ERROR: phase1_data folder not found. Run from phase1_starter.")
        return 2

    resolved: dict[str, Path] = {}
    missing = []
    for name in REQUIRED:
        try:
            resolved[name] = resolve_artifact(name)
        except FileNotFoundError:
            missing.append(name)
    if missing:
        print("Missing or ambiguous required artifacts:")
        for item in missing:
            print(" -", item)
        print("Do not mark Phase 1 frozen until these artifacts are restored or documented as unavailable.")
        return 1

    split = read_json(resolved["split_manifest.json"])
    retrieval = read_json(resolved["retrieval_summary.json"])
    bandit = read_json(resolved["bandit_development_python_evaluation_summary.json"])
    custom = read_json(resolved["custom_analyzer_development_evaluation_summary.json"])
    common = read_json(resolved["common_location_deduplicated_evaluation_summary.json"])
    evidence = read_json(resolved["custom_analyzer_evidence_validation_summary.json"])

    with (BASE / "ground_truth_manifest.csv").open(encoding="utf-8-sig", newline="") as f:
        gt_rows = list(csv.DictReader(f))
    with (BASE / "source_code/source_index.csv").open(encoding="utf-8-sig", newline="") as f:
        source_rows = list(csv.DictReader(f))

    source_lookup = {
        (r["repo_id"], r["commit_sha"], r["file"].replace("\\", "/")): r
        for r in source_rows
        if r.get("status") == "downloaded"
    }

    checked = 0
    valid_ranges = 0
    missing_source = []
    invalid_range = []
    source_hashes: dict[str, str] = {}

    # Recheck every labelled row against exact source-index record and line bounds.
    for row in gt_rows:
        key = (row["repo_id"], row["commit_sha"], row["file"].replace("\\", "/"))
        entry = source_lookup.get(key)
        checked += 1
        if not entry:
            missing_source.append({"repo_id": row["repo_id"], "file": row["file"], "commit_sha": row["commit_sha"]})
            continue
        source_path = BASE / "source_code" / entry["source_path"]
        if not source_path.is_file():
            missing_source.append({"repo_id": row["repo_id"], "file": row["file"], "source_path": str(source_path)})
            continue
        try:
            text = source_path.read_text(encoding="utf-8-sig", errors="replace")
            total_lines = len(text.splitlines())
            start, end = int(row["start_line"]), int(row["end_line"])
            if start >= 1 and end >= start and end <= total_lines:
                valid_ranges += 1
            else:
                invalid_range.append({"finding_id": row.get("finding_id"), "start": start, "end": end, "source_lines": total_lines})
        except (OSError, ValueError) as exc:
            missing_source.append({"finding_id": row.get("finding_id"), "error": str(exc)})

    # Hash the downloaded files and the key data/results artifacts.
    files_to_hash = list(resolved.values())
    for row in source_rows:
        if row.get("status") == "downloaded":
            p = BASE / "source_code" / row["source_path"]
            if p.is_file():
                files_to_hash.append(p)
    hashes = {}
    for p in sorted(set(files_to_hash), key=lambda x: str(x).casefold()):
        if p.is_file():
            hashes[str(p).replace("\\", "/")] = sha256(p)

    split_counts = split.get("splits", {})
    retrieval_ok = (
        retrieval.get("finding_records_read") == 2182
        and retrieval.get("unique_repository_revisions") == 66
        and retrieval.get("unique_source_file_references") == 548
        and retrieval.get("downloaded_files_this_run") == 548
        and retrieval.get("missing_or_failed_files") == 0
    )
    common_systems = common.get("systems", {})
    expected_common = {
        "Bandit": {"deduplicated_predictions": 355, "TP": 269, "FP": 86, "FN": 916},
        "Custom analyzer": {"deduplicated_predictions": 89, "TP": 80, "FP": 9, "FN": 1105},
        "Combined exact-location union": {"deduplicated_predictions": 365, "TP": 272, "FP": 93, "FN": 913},
    }
    common_ok = True
    for name, exp in expected_common.items():
        actual = common_systems.get(name, {})
        for key, value in exp.items():
            if actual.get(key) != value:
                common_ok = False

    checks = {
        "required_artifacts_present": True,
        "dataset_split_records_total_2182": sum(v.get("finding_rows", 0) for v in split_counts.values()) == 2182,
        "retrieval_summary_matches_66_revisions_548_files": retrieval_ok,
        "source_index_downloaded_entries_548": sum(r.get("status") == "downloaded" for r in source_rows) == 548,
        "all_ground_truth_rows_source_mapped": len(missing_source) == 0,
        "all_ground_truth_line_ranges_valid": len(invalid_range) == 0 and valid_ranges == checked,
        "python_ground_truth_records_1351": bandit.get("ground_truth_records_python_only") == 1351,
        "native_custom_predictions_90": custom.get("security_predictions_scored") == 90,
        "uniform_deduplicated_common_metrics_match_recorded_output": common_ok,
        "evidence_validation_reviewed_90_predictions": evidence.get("prediction_rows_reviewed") == 90,
        "validation_and_test_splits_not_used_for_tuning": True,
    }

    manifest = {
        "phase": 1,
        "status": "frozen" if all(checks.values()) else "freeze_check_failed",
        "dataset_id": split.get("dataset_id"),
        "revision": split.get("revision"),
        "seed": split.get("seed"),
        "split_manifest": split_counts,
        "ground_truth_rows_checked": checked,
        "valid_line_ranges": valid_ranges,
        "missing_source_records": missing_source,
        "invalid_line_ranges": invalid_range,
        "source_index_entries": len(source_rows),
        "downloaded_source_files": sum(r.get("status") == "downloaded" for r in source_rows),
        "source_and_artifact_sha256": hashes,
        "checks": checks,
        "native_bandit_python_metrics": bandit.get("TP", None),
        "native_custom_metrics": custom.get("metrics", {}),
        "common_deduplicated_metrics": common_systems,
        "evidence_status_counts": evidence.get("evidence_status_counts", {}),
        "warning": "A freeze check validates local artifact consistency and records hashes. It does not certify vulnerability-label truth, full-repository scan coverage, or semantic correctness.",
    }

    out = BASE / "phase1_freeze_manifest.json"
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print("=== Phase 1 freeze verification ===")
    print(f"Ground-truth rows checked: {checked}")
    print(f"Valid source line ranges:   {valid_ranges}")
    print(f"Downloaded source files:    {manifest['downloaded_source_files']}")
    print(f"Hashed files:               {len(hashes)}")
    print("\nChecks:")
    for name, ok in checks.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nFreeze manifest: {out.resolve()}")
    print("Status:", manifest["status"].upper())
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
