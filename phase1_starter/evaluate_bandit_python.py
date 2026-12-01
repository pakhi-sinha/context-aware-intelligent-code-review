#!/usr/bin/env python3
"""Evaluate Bandit on the Python-only portion of a RealVuln split.

Uses the same strict matching protocol as evaluate_bandit.py: normalized file
path + reported CWE in acceptable_cwes + line within +/- tolerance, with
one-to-one matching. Ground truth is restricted to .py records so this can be
compared by language scope with the custom Python analyzer.

Important: this remains a labelled-source-file subset evaluation, not a
full-repository benchmark run. The custom analyzer uses an expected-category
crosswalk, so taxonomy-aware scores from the two tools are not directly
comparable until a shared scoring protocol is applied.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


def norm_path(value: Any) -> str:
    s = str(value or "").replace("\\", "/")
    # Collapse ./ and repeated slashes; preserve case except for matching on Windows.
    while s.startswith("./"):
        s = s[2:]
    s = re.sub(r"/+", "/", s).strip("/")
    return s.casefold()


def report_to_source_path(filename: str) -> str | None:
    s = str(filename or "").replace("\\", "/")
    marker = "/source_code/"
    # Bandit may write a relative path beginning .\phase1_data\source_code\...
    pos = s.casefold().find(marker)
    if pos >= 0:
        return norm_path(s[pos + len(marker):])
    marker2 = "source_code/"
    pos = s.casefold().find(marker2)
    if pos >= 0:
        return norm_path(s[pos + len(marker2):])
    return None


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        raise ValueError("is_vulnerable is missing")
    text = str(value).strip().casefold()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    raise ValueError(f"unrecognized boolean: {value!r}")


def parse_cwe(value: Any) -> str | None:
    if isinstance(value, dict):
        value = value.get("id")
    if value in (None, "", "None"):
        return None
    s = str(value).strip().upper()
    if s.startswith("CWE-"):
        return s
    if s.isdigit():
        return f"CWE-{int(s)}"
    return None


def parse_acceptable(value: Any) -> set[str]:
    if isinstance(value, str):
        value = value.strip()
        if not value or value == "None":
            return set()
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            value = [value]
    if not isinstance(value, list):
        return set()
    return {c for item in value if (c := parse_cwe(item))}


def line_hits(scanner_line: int | None, gt_start: int, gt_end: int, tolerance: int) -> bool:
    if scanner_line is None:
        # The documented matcher skips line comparison when either side lacks it.
        return True
    return (gt_start - tolerance) <= scanner_line <= (gt_end + tolerance)


def distance_to_range(line: int | None, start: int, end: int) -> int:
    if line is None or start <= line <= end:
        return 0
    return start - line if line < start else line - end


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw in enumerate(handle, 1):
            if raw.strip():
                try:
                    rows.append(json.loads(raw))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSON at {path}:{line_no}: {exc}") from exc
    return rows


def f_beta(precision: float, recall: float, beta: float) -> float:
    denom = beta * beta * precision + recall
    return 0.0 if denom == 0 else (1 + beta * beta) * precision * recall / denom


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", default="development", choices=["development", "validation", "test"])
    parser.add_argument("--data-dir", type=Path, default=Path(__file__).resolve().parent / "phase1_data")
    parser.add_argument("--bandit-report", type=Path, default=None)
    parser.add_argument("--line-tolerance", type=int, default=10)
    args = parser.parse_args()

    data_dir = args.data_dir.resolve()
    report_path = args.bandit_report or (data_dir / f"bandit_{args.split}.json")
    if not report_path.is_absolute():
        report_path = (Path.cwd() / report_path).resolve()
    gt_path = data_dir / f"{args.split}.jsonl"
    index_path = data_dir / "source_code" / "source_index.csv"

    for required in (report_path, gt_path, index_path):
        if not required.is_file():
            print(f"ERROR: required file not found: {required}", file=sys.stderr)
            return 2

    gt_rows_all = load_jsonl(gt_path)
    gt_rows = [row for row in gt_rows_all if str(row.get("file", "")).lower().endswith(".py")]
    with index_path.open("r", encoding="utf-8-sig", newline="") as handle:
        index_rows = list(csv.DictReader(handle))

    # Map each source-index path (split/repo/SHA/relative-file) to its metadata.
    source_index: dict[str, dict[str, str]] = {}
    for row in index_rows:
        if row.get("status") != "downloaded":
            continue
        rel = norm_path(row.get("source_path", ""))
        if rel:
            source_index[rel] = row

    # Group labelled entries by exact source file identity.
    gt_by_source: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    invalid_gt = 0
    for row in gt_rows:
        try:
            vulnerable = parse_bool(row.get("is_vulnerable"))
            start = int(row.get("start_line"))
            end = int(row.get("end_line"))
            if start < 1 or end < start:
                raise ValueError("invalid line span")
            row["_vulnerable"] = vulnerable
            row["_start"] = start
            row["_end"] = end
            row["_acceptable"] = parse_acceptable(row.get("acceptable_cwes"))
            key = (
                str(row.get("split", args.split)),
                str(row.get("repo_id", "")),
                str(row.get("commit_sha", "")),
                norm_path(row.get("file", "")),
            )
            gt_by_source[key].append(row)
        except (ValueError, TypeError):
            invalid_gt += 1

    with report_path.open("r", encoding="utf-8") as handle:
        bandit_data = json.load(handle)
    findings_all = bandit_data.get("results", [])
    # Bandit normally reports Python files only. Keep the scope explicit and
    # verify against source_index so a stray non-Python path cannot enter scoring.
    findings = []
    non_python_findings_excluded = 0
    for finding in findings_all:
        rel = report_to_source_path(str(finding.get("filename", "")))
        idx = source_index.get(rel or "")
        if idx and str(idx.get("file", "")).lower().endswith(".py"):
            findings.append(finding)
        elif idx:
            non_python_findings_excluded += 1
        else:
            # Keep unmapped results in the report; they remain FP predictions.
            findings.append(finding)

    # Preserve Bandit's result order for deterministic one-to-one consumption.
    consumed: set[str] = set()
    audit_rows: list[dict[str, Any]] = []
    matched_positive_ids: set[str] = set()
    matched_trap_ids: set[str] = set()
    unmapped_paths = 0
    cwe_mismatch_count = 0
    location_only_positive_count = 0
    location_only_trap_count = 0

    for ordinal, finding in enumerate(findings, 1):
        filename = str(finding.get("filename", ""))
        source_rel = report_to_source_path(filename)
        idx = source_index.get(source_rel or "")
        scanner_cwe = parse_cwe(finding.get("issue_cwe"))
        try:
            scanner_line = int(finding.get("line_number")) if finding.get("line_number") is not None else None
        except (TypeError, ValueError):
            scanner_line = None

        base = {
            "finding_number": ordinal,
            "filename": filename,
            "repo_id": "",
            "commit_sha": "",
            "source_file": "",
            "line_number": scanner_line if scanner_line is not None else "",
            "bandit_test_id": finding.get("test_id", ""),
            "bandit_test_name": finding.get("test_name", ""),
            "bandit_cwe": scanner_cwe or "",
            "severity": finding.get("issue_severity", ""),
            "confidence": finding.get("issue_confidence", ""),
            "match_status": "",
            "matched_finding_id": "",
            "matched_gt_cwe": "",
            "notes": "",
        }
        if not idx:
            unmapped_paths += 1
            base["match_status"] = "UNMAPPED_PATH_FP"
            base["notes"] = "Bandit path did not resolve through source_index.csv"
            audit_rows.append(base)
            continue

        repo_id = str(idx.get("repo_id", ""))
        sha = str(idx.get("commit_sha", ""))
        source_file = str(idx.get("file", ""))
        split = str(idx.get("split", ""))
        base.update({"repo_id": repo_id, "commit_sha": sha, "source_file": source_file})
        if split != args.split:
            base["match_status"] = "WRONG_SPLIT_FP"
            base["notes"] = f"Index split is {split}, expected {args.split}"
            audit_rows.append(base)
            continue

        key = (split, repo_id, sha, norm_path(source_file))
        candidates = gt_by_source.get(key, [])
        line_candidates = [r for r in candidates if line_hits(scanner_line, r["_start"], r["_end"], args.line_tolerance)]
        if any(r["_vulnerable"] for r in line_candidates):
            location_only_positive_count += 1
        elif any(not r["_vulnerable"] for r in line_candidates):
            location_only_trap_count += 1

        strict_candidates = [
            r for r in line_candidates
            if scanner_cwe is not None and scanner_cwe in r["_acceptable"]
        ]
        available = [r for r in strict_candidates if str(r.get("finding_id", "")) not in consumed]

        # Prefer vulnerable records over traps; then prefer the closest line span.
        available.sort(key=lambda r: (0 if r["_vulnerable"] else 1,
                                      distance_to_range(scanner_line, r["_start"], r["_end"]),
                                      str(r.get("finding_id", ""))))
        if available:
            chosen = available[0]
            fid = str(chosen.get("finding_id", ""))
            consumed.add(fid)
            base["matched_finding_id"] = fid
            base["matched_gt_cwe"] = str(chosen.get("primary_cwe", ""))
            if chosen["_vulnerable"]:
                matched_positive_ids.add(fid)
                base["match_status"] = "TP"
            else:
                matched_trap_ids.add(fid)
                base["match_status"] = "FP_TRAP"
        elif strict_candidates:
            base["match_status"] = "DUPLICATE_MATCH_FP"
            base["notes"] = "A compatible GT entry was already consumed by an earlier scanner finding"
        elif line_candidates:
            cwe_mismatch_count += 1
            base["match_status"] = "CWE_MISMATCH_FP"
            expected = sorted({c for r in line_candidates for c in r["_acceptable"]})
            base["notes"] = "Location overlaps GT, but reported CWE is not acceptable; GT acceptable CWEs=" + ";".join(expected)
        else:
            base["match_status"] = "UNMATCHED_FP"
            if candidates:
                base["notes"] = "No GT line span within tolerance in this file"
            else:
                base["notes"] = "No GT entry for this source file"
        audit_rows.append(base)

    positives = [r for rows in gt_by_source.values() for r in rows if r["_vulnerable"]]
    traps = [r for rows in gt_by_source.values() for r in rows if not r["_vulnerable"]]
    tp = len(matched_positive_ids)
    fp = len(findings) - tp
    fn = len(positives) - tp
    tn = len(traps) - len(matched_trap_ids)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0

    summary = {
        "split": args.split,
        "scoring_method": "RealVuln-style strict match: normalized file + CWE in acceptable_cwes + line tolerance",
        "line_tolerance": args.line_tolerance,
        "bandit_report": str(report_path),
        "ground_truth_file": str(gt_path),
        "ground_truth_scope": "Python files only (.py)",
        "ground_truth_records_all_languages_before_filter": len(gt_rows_all),
        "ground_truth_records_python_only": len(gt_rows),
        "bandit_findings_all_before_non_python_filter": len(findings_all),
        "non_python_bandit_findings_excluded": non_python_findings_excluded,
        "source_index_file": str(index_path),
        "scope_warning": "If only labelled source files were downloaded/scanned, these are subset results, not full-repository benchmark scores.",
        "bandit_findings": len(findings),
        "ground_truth_vulnerabilities": len(positives),
        "ground_truth_false_positive_traps": len(traps),
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "precision": precision,
        "recall": recall,
        "F1": f_beta(precision, recall, 1),
        "F2": f_beta(precision, recall, 2),
        "F3": f_beta(precision, recall, 3),
        "FPR_on_traps": fp / (fp + tn) if (fp + tn) else 0.0,
        "unmapped_bandit_paths": unmapped_paths,
        "location_only_positive_overlap_findings_diagnostic_not_scored": location_only_positive_count,
        "location_only_trap_overlap_findings_diagnostic_not_scored": location_only_trap_count,
        "CWE_mismatch_findings": cwe_mismatch_count,
        "invalid_ground_truth_rows_skipped": invalid_gt,
        "bandit_report_errors": len(bandit_data.get("errors", [])),
    }

    audit_path = data_dir / f"bandit_{args.split}_python_match_audit.csv"
    summary_path = data_dir / f"bandit_{args.split}_python_evaluation_summary.json"
    with audit_path.open("w", encoding="utf-8-sig", newline="") as handle:
        fieldnames = list(audit_rows[0].keys()) if audit_rows else [
            "finding_number", "filename", "repo_id", "commit_sha", "source_file", "line_number",
            "bandit_test_id", "bandit_test_name", "bandit_cwe", "severity", "confidence",
            "match_status", "matched_finding_id", "matched_gt_cwe", "notes"
        ]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(audit_rows)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("=== Bandit evaluation ===")
    print(f"Split: {args.split}")
    print(f"Bandit findings scored (Python files): {len(findings)}")
    print(f"Ground-truth records (Python only): {len(gt_rows)}")
    print(f"Ground-truth vulnerabilities: {len(positives)}")
    print(f"Ground-truth false-positive traps: {len(traps)}")
    print("\nConfusion matrix:")
    print(f"  TP: {tp}")
    print(f"  FP: {fp}")
    print(f"  FN: {fn}")
    print(f"  TN: {tn}")
    print("\nMetrics:")
    print(f"  Precision: {precision:.4f}")
    print(f"  Recall:    {recall:.4f}")
    print(f"  F1:        {summary['F1']:.4f}")
    print(f"  F2:        {summary['F2']:.4f}")
    print(f"  F3:        {summary['F3']:.4f}")
    print(f"  FPR traps: {summary['FPR_on_traps']:.4f}")
    print("\nMatching diagnostics (not additional scores):")
    print(f"  Unmapped Bandit paths: {unmapped_paths}")
    print(f"  Location overlaps with vulnerable GT rows: {location_only_positive_count}")
    print(f"  Location overlaps with trap GT rows: {location_only_trap_count}")
    print(f"  CWE mismatch findings: {cwe_mismatch_count}")
    print(f"  Invalid GT rows skipped: {invalid_gt}")
    print(f"  Bandit report errors: {len(bandit_data.get('errors', []))}")
    if bandit_data.get("errors"):
        for err in bandit_data["errors"]:
            print(f"    {err.get('filename', '')}: {err.get('reason', '')}")
    print("\nFiles written:")
    print(f"  Audit CSV: {audit_path}")
    print(f"  Summary:   {summary_path}")
    print("\nIMPORTANT: Python-only labelled-source-file subset result, not a full-repository benchmark score.")
    print("Caution: the custom analyzer currently uses an expected-category crosswalk; this strict CWE score is not directly comparable without a shared scoring protocol.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
