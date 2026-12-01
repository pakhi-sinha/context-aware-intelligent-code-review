#!/usr/bin/env python3
"""Download and prepare a pinned RealVuln v2.1.0 Phase 1 manifest.

This script downloads labels/metadata only. It does not clone or execute target
repositories and deliberately does not load the benchmark's scanner_results.

Install: python -m pip install "datasets>=3.0,<5"
Run:     python prepare_realvuln_phase1.py --output phase1_data
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

DATASET_ID = "Kolega-Dev/RealVuln-v2"
REVISION = "v2.1.0"
SEED = 20261126


def first_present(row: dict[str, Any], names: tuple[str, ...], default: Any = None) -> Any:
    for name in names:
        if name in row and row[name] is not None:
            return row[name]
    return default


def json_safe(value: Any) -> Any:
    """Convert dataset scalar values into JSON-serialisable Python values."""
    if hasattr(value, "item"):
        try:
            return value.item()
        except (ValueError, TypeError):
            pass
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return value


def split_repositories(repo_rows: list[dict[str, Any]], seed: int) -> dict[str, str]:
    """Assign entire repositories to 60/20/20 splits, stratified by authorship."""
    buckets: dict[str, list[str]] = defaultdict(list)
    for row in repo_rows:
        repo_id = first_present(row, ("repo_id", "id"))
        if not repo_id:
            raise ValueError("A repository metadata row has no repo_id/id field.")
        authorship = str(first_present(row, ("authorship", "code_authorship"), "unknown"))
        buckets[authorship].append(str(repo_id))

    assignment: dict[str, str] = {}
    for index, (authorship, repo_ids) in enumerate(sorted(buckets.items())):
        unique_ids = sorted(set(repo_ids))
        rng = random.Random(seed + index)
        rng.shuffle(unique_ids)
        n = len(unique_ids)
        if n < 3:
            raise ValueError(
                f"Authorship group {authorship!r} has only {n} repositories; "
                "cannot create development/validation/test splits safely."
            )
        n_val = max(1, round(n * 0.20))
        n_test = max(1, round(n * 0.20))
        n_dev = n - n_val - n_test
        if n_dev < 1:
            raise ValueError(f"Not enough repositories in authorship group {authorship!r}.")
        for repo in unique_ids[:n_dev]:
            assignment[repo] = "development"
        for repo in unique_ids[n_dev:n_dev + n_val]:
            assignment[repo] = "validation"
        for repo in unique_ids[n_dev + n_val:]:
            assignment[repo] = "test"
    return assignment


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("phase1_data"))
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()

    try:
        from datasets import load_dataset
    except ImportError:
        print('Missing dependency. Run: python -m pip install "datasets>=3.0,<5"', file=sys.stderr)
        return 2

    args.output.mkdir(parents=True, exist_ok=True)
    print(f"Loading {DATASET_ID} revision {REVISION} (labels and repository metadata only)...")
    try:
        findings_ds = load_dataset(DATASET_ID, "findings", split="train", revision=REVISION)
        repos_ds = load_dataset(DATASET_ID, "repos", split="train", revision=REVISION)
    except Exception as exc:  # include hub/network/schema issues in the error
        print(f"Dataset download failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    findings = [json_safe(x) for x in findings_ds]
    repos = [json_safe(x) for x in repos_ds]
    if not findings or not repos:
        print("The selected dataset subsets were empty; refusing to create splits.", file=sys.stderr)
        return 1

    split_map = split_repositories(repos, args.seed)
    repo_lookup: dict[str, dict[str, Any]] = {}
    for repo in repos:
        repo_id = str(first_present(repo, ("repo_id", "id")))
        repo_lookup[repo_id] = repo

    enriched: list[dict[str, Any]] = []
    for row in findings:
        repo_id_value = first_present(row, ("repo_id", "repository_id"))
        if not repo_id_value:
            raise ValueError("A finding row has no repo_id/repository_id field; inspect schema before proceeding.")
        repo_id = str(repo_id_value)
        if repo_id not in split_map:
            raise ValueError(f"Finding references repository {repo_id!r} missing from the repos subset.")
        meta = repo_lookup.get(repo_id, {})
        record = dict(row)
        record["repo_id"] = repo_id
        record["split"] = split_map[repo_id]
        record["repo_url"] = first_present(meta, ("repo_url", "url"))
        record["commit_sha"] = first_present(meta, ("commit_sha", "sha", "pinned_commit"))
        record["authorship"] = first_present(meta, ("authorship", "code_authorship"), "unknown")
        enriched.append(record)

    # Keep all label-bearing rows. Do not load or include scanner output rows.
    split_counts: dict[str, dict[str, int]] = {
        name: {"repositories": 0, "finding_rows": 0, "vulnerable_rows": 0, "false_positive_traps": 0}
        for name in ("development", "validation", "test")
    }
    for name in split_counts:
        split_counts[name]["repositories"] = sum(1 for v in split_map.values() if v == name)

    output_fields = sorted({key for row in enriched for key in row.keys()})
    with (args.output / "ground_truth_manifest.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=output_fields, extrasaction="ignore")
        writer.writeheader()
        for row in enriched:
            writer.writerow({k: json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v for k, v in row.items()})
            split = row["split"]
            split_counts[split]["finding_rows"] += 1
            if bool(row.get("is_vulnerable")):
                split_counts[split]["vulnerable_rows"] += 1
            else:
                split_counts[split]["false_positive_traps"] += 1

    for name in ("development", "validation", "test"):
        subset = [row for row in enriched if row["split"] == name]
        with (args.output / f"{name}.jsonl").open("w", encoding="utf-8") as f:
            for row in subset:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

    manifest = {
        "dataset_id": DATASET_ID,
        "revision": REVISION,
        "seed": args.seed,
        "split_method": "repository-level, stratified by authorship, 60/20/20",
        "scanner_outputs_loaded": False,
        "splits": split_counts,
        "repository_splits": split_map,
        "warning": "Do not share ground-truth labels/descriptions with systems under evaluation. Test split is held out until final evaluation."
    }
    (args.output / "split_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print("\nPrepared Phase 1 data:")
    print(json.dumps(split_counts, indent=2))
    print(f"\nOutput directory: {args.output.resolve()}")
    print("Next: inspect ground_truth_manifest.csv, verify repository URLs/commit SHAs, and freeze the split before experiments.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
