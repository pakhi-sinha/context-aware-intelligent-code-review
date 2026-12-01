#!/usr/bin/env python3
"""Evaluate the existing local pattern analyzer on the RealVuln development split.

Scope: downloaded Python source files listed in source_index.csv, development split only.
The analyzer receives source text only (context=''); benchmark labels/descriptions are
loaded separately and are never passed to analyzer.analyze().

Matching protocol:
- Same repository, commit and relative file path.
- Prediction line must be within +/- 10 lines of a ground-truth line range.
- Predicted analyzer category must map to the ground-truth expected_category using
  the explicit crosswalk below.
- One-to-one maximum-cardinality matching; a GT row can receive at most one TP.
- Remaining predictions are FP; unmatched vulnerable GT rows are FN.
- False-positive traps are reported separately and contribute TN/FP-trap counts.

This is a custom category/location evaluation, not a CWE-based official score.
The category crosswalk is an explicit operational mapping and should be described
in the report/paper. A sensitivity analysis with a narrower crosswalk is advisable.
"""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "phase1_data"
SOURCE_ROOT = DATA / "source_code"
INDEX_PATH = SOURCE_ROOT / "source_index.csv"
GT_PATH = DATA / "ground_truth_manifest.csv"
OUT_PRED = DATA / "custom_analyzer_development_predictions.csv"
OUT_AUDIT = DATA / "custom_analyzer_development_match_audit.csv"
OUT_SUMMARY = DATA / "custom_analyzer_development_evaluation_summary.json"

# Explicit crosswalk based on the analyzer's rule semantics and the observed dataset
# taxonomy. Keep this mapping visible and report it with the experiment.
CATEGORY_CROSSWALK = {
    "Dynamic execution": {"injection"},
    "Unsafe deserialization": {"injection"},
    "Command injection": {"injection"},
    "SQL injection": {"injection"},
    "Secret handling": {"data_exposure", "auth", "session_config"},
    "Cryptography": {"auth", "data_exposure", "other"},
}
# Reliability advice is useful in the product but is not included in this security
# vulnerability benchmark's primary prediction denominator.
NON_SECURITY_CATEGORIES = {"Reliability"}
LINE_TOLERANCE = 10


def norm_rel(value: str) -> str:
    return str(value or "").replace("\\", "/").lstrip("./")


def truthy(value: Any) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes"}


def line_distance(line: int, start: int, end: int) -> int:
    if start <= line <= end:
        return 0
    if line < start:
        return start - line
    return line - end


def load_analyzer():
    analyzer_path = ROOT.parent / "analyzer.py"
    if not analyzer_path.exists():
        raise FileNotFoundError(
            f"Could not find existing analyzer.py at {analyzer_path}. "
            "Run this script from phase1_starter beside the project root."
        )
    spec = importlib.util.spec_from_file_location("phase1_existing_analyzer", analyzer_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load analyzer module: {analyzer_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    if not callable(getattr(module, "analyze", None)):
        raise AttributeError("analyzer.py does not expose a callable analyze() function")
    return module


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def maximum_matching(pred_indices: list[int], gt_indices: list[int], edges: dict[int, list[int]]) -> dict[int, int]:
    """Maximum-cardinality bipartite matching, preferring nearest-line edges."""
    gt_to_pred: dict[int, int] = {}

    def visit(pred_idx: int, seen: set[int]) -> bool:
        for gt_idx in edges.get(pred_idx, []):
            if gt_idx in seen:
                continue
            seen.add(gt_idx)
            previous = gt_to_pred.get(gt_idx)
            if previous is None or visit(previous, seen):
                gt_to_pred[gt_idx] = pred_idx
                return True
        return False

    # Most constrained predictions first, then stable order.
    ordered = sorted(pred_indices, key=lambda p: (len(edges.get(p, [])), p))
    for pred_idx in ordered:
        visit(pred_idx, set())
    return {pred_idx: gt_idx for gt_idx, pred_idx in gt_to_pred.items()}


def main() -> int:
    for required in (INDEX_PATH, GT_PATH):
        if not required.exists():
            raise FileNotFoundError(f"Required file not found: {required}")

    analyzer = load_analyzer()
    index_rows = load_csv(INDEX_PATH)
    gt_all = load_csv(GT_PATH)

    # Restrict both the source corpus and the labels to the exact same scope.
    source_rows = [
        r for r in index_rows
        if r.get("split") == "development"
        and r.get("status") == "downloaded"
        and r.get("file", "").lower().endswith(".py")
    ]
    gt_rows = [
        r for r in gt_all
        if r.get("split") == "development"
        and r.get("file", "").lower().endswith(".py")
    ]

    source_by_key: dict[tuple[str, str, str], dict[str, str]] = {}
    for r in source_rows:
        key = (r["repo_id"], r["commit_sha"], norm_rel(r["file"]))
        source_by_key[key] = r

    # Prepare ground truth independently of the analyzer invocation.
    gt: list[dict[str, Any]] = []
    gt_by_file: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for row in gt_rows:
        try:
            start = int(row["start_line"])
            end = int(row["end_line"])
            if start < 1 or end < start:
                continue
        except (TypeError, ValueError):
            continue
        key = (row["repo_id"], row["commit_sha"], norm_rel(row["file"]))
        item = {
            "repo_id": row["repo_id"],
            "commit_sha": row["commit_sha"],
            "file": norm_rel(row["file"]),
            "start_line": start,
            "end_line": end,
            "expected_category": row["expected_category"],
            "is_vulnerable": truthy(row["is_vulnerable"]),
            "finding_id": row.get("finding_id", ""),
            "primary_cwe": row.get("primary_cwe", ""),
        }
        gt_by_file[key].append(len(gt))
        gt.append(item)

    predictions: list[dict[str, Any]] = []
    skipped_source_errors: list[dict[str, str]] = []
    non_security_count = 0
    unmapped_rule_categories: Counter[str] = Counter()

    # Analyze code only; no benchmark labels/descriptions/context are passed in.
    for source_row in sorted(source_rows, key=lambda r: (r["repo_id"], r["file"])):
        rel_path = norm_rel(source_row["source_path"])
        full_path = SOURCE_ROOT.joinpath(*rel_path.split("/"))
        key = (source_row["repo_id"], source_row["commit_sha"], norm_rel(source_row["file"]))
        if not full_path.is_file():
            skipped_source_errors.append({"source_path": rel_path, "error": "source file missing"})
            continue
        try:
            code = full_path.read_text(encoding="utf-8-sig", errors="replace")
            findings, _notes = analyzer.analyze(code, language="Python", context="")
        except Exception as exc:  # preserve the error for reproducibility
            skipped_source_errors.append({"source_path": rel_path, "error": f"{type(exc).__name__}: {exc}"})
            continue

        for finding in findings:
            category = str(getattr(finding, "category", ""))
            title = str(getattr(finding, "title", ""))
            try:
                line = int(getattr(finding, "line"))
            except (TypeError, ValueError):
                continue
            if category in NON_SECURITY_CATEGORIES:
                non_security_count += 1
                continue
            acceptable = CATEGORY_CROSSWALK.get(category)
            if not acceptable:
                unmapped_rule_categories[category] += 1
                continue
            predictions.append({
                "repo_id": key[0],
                "commit_sha": key[1],
                "file": key[2],
                "line": line,
                "rule_category": category,
                "accepted_gt_categories": sorted(acceptable),
                "title": title,
                "severity": str(getattr(finding, "severity", "")),
                "confidence": str(getattr(finding, "confidence", "")),
                "evidence": str(getattr(finding, "evidence", "")),
                "explanation": str(getattr(finding, "explanation", "")),
                "recommendation": str(getattr(finding, "recommendation", "")),
                "source_path": rel_path,
            })

    # Candidate GT row edges for each prediction, within same file and category.
    vulnerable_gt_indices = [i for i, row in enumerate(gt) if row["is_vulnerable"]]
    trap_gt_indices = [i for i, row in enumerate(gt) if not row["is_vulnerable"]]
    vuln_edges: dict[int, list[int]] = {}
    trap_edges: dict[int, list[int]] = {}
    location_vuln_edges: dict[int, list[int]] = {}

    for p_idx, pred in enumerate(predictions):
        key = (pred["repo_id"], pred["commit_sha"], pred["file"])
        acceptable = set(pred["accepted_gt_categories"])
        for gt_idx in gt_by_file.get(key, []):
            row = gt[gt_idx]
            distance = line_distance(pred["line"], row["start_line"], row["end_line"])
            if distance > LINE_TOLERANCE:
                continue
            if row["is_vulnerable"]:
                location_vuln_edges.setdefault(p_idx, []).append(gt_idx)
                if row["expected_category"] in acceptable:
                    vuln_edges.setdefault(p_idx, []).append(gt_idx)
            elif row["expected_category"] in acceptable:
                trap_edges.setdefault(p_idx, []).append(gt_idx)

    # Sort candidate edges by distance and then stable GT index.
    for p_idx, candidates in vuln_edges.items():
        pred = predictions[p_idx]
        candidates.sort(key=lambda i: (line_distance(pred["line"], gt[i]["start_line"], gt[i]["end_line"]), i))
    for p_idx, candidates in trap_edges.items():
        pred = predictions[p_idx]
        candidates.sort(key=lambda i: (line_distance(pred["line"], gt[i]["start_line"], gt[i]["end_line"]), i))

    tp_assignment = maximum_matching(list(range(len(predictions))), vulnerable_gt_indices, vuln_edges)
    matched_predictions = set(tp_assignment)
    matched_vuln_gt = set(tp_assignment.values())

    # Predictions not credited as TP may independently match a labelled trap.
    remaining_pred = [i for i in range(len(predictions)) if i not in matched_predictions]
    # Do not count the same trap twice.
    used_traps: set[int] = set()
    trap_assignment: dict[int, int] = {}
    for p_idx in sorted(remaining_pred, key=lambda p: (len(trap_edges.get(p, [])), p)):
        for gt_idx in trap_edges.get(p_idx, []):
            if gt_idx not in used_traps:
                trap_assignment[p_idx] = gt_idx
                used_traps.add(gt_idx)
                break

    duplicate_assignment: dict[int, int] = {}
    already_matched_vuln_candidates = set(matched_vuln_gt)
    category_mismatch_predictions: set[int] = set()
    fp_trap_predictions = set(trap_assignment)
    unmatched_predictions: set[int] = set()

    # Audit each prediction exactly once.
    audit_rows: list[dict[str, Any]] = []
    for p_idx, pred in enumerate(predictions):
        status = "UNMATCHED_FP"
        matched_gt = None
        if p_idx in tp_assignment:
            status = "TP"
            matched_gt = gt[tp_assignment[p_idx]]
        elif p_idx in trap_assignment:
            status = "FP_TRAP"
            matched_gt = gt[trap_assignment[p_idx]]
        else:
            # A candidate vulnerable row exists but was already assigned to another
            # prediction: classify as duplicate rather than a generic unmatched FP.
            duplicate_candidates = [i for i in vuln_edges.get(p_idx, []) if i in already_matched_vuln_candidates]
            if duplicate_candidates:
                status = "DUPLICATE_MATCH_FP"
                duplicate_assignment[p_idx] = duplicate_candidates[0]
                matched_gt = gt[duplicate_candidates[0]]
            elif location_vuln_edges.get(p_idx):
                status = "CATEGORY_MISMATCH_FP"
                category_mismatch_predictions.add(p_idx)
            else:
                unmatched_predictions.add(p_idx)

        audit_rows.append({
            "prediction_index": p_idx,
            "repo_id": pred["repo_id"],
            "commit_sha": pred["commit_sha"],
            "file": pred["file"],
            "predicted_line": pred["line"],
            "rule_category": pred["rule_category"],
            "title": pred["title"],
            "severity": pred["severity"],
            "confidence": pred["confidence"],
            "match_status": status,
            "matched_finding_id": matched_gt["finding_id"] if matched_gt else "",
            "matched_expected_category": matched_gt["expected_category"] if matched_gt else "",
            "matched_start_line": matched_gt["start_line"] if matched_gt else "",
            "matched_end_line": matched_gt["end_line"] if matched_gt else "",
            "line_distance": line_distance(pred["line"], matched_gt["start_line"], matched_gt["end_line"]) if matched_gt else "",
            "accepted_gt_categories": ";".join(pred["accepted_gt_categories"]),
            "source_path": pred["source_path"],
            "evidence": pred["evidence"],
        })

    tp = len(tp_assignment)
    fp = len(predictions) - tp
    fn = len(vulnerable_gt_indices) - tp
    trap_count = len(trap_gt_indices)
    fp_traps = len(trap_assignment)
    tn = trap_count - fp_traps
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    f2_denom = 4 * precision + recall
    f2 = 5 * precision * recall / f2_denom if f2_denom else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    trap_fpr = fp_traps / trap_count if trap_count else 0.0

    status_counts = Counter(r["match_status"] for r in audit_rows)
    summary = {
        "experiment": "existing_custom_analyzer_development_python_subset",
        "split": "development",
        "language_scope": "Python only",
        "analyzer_context": "empty string; keyword context guidance not used for scoring",
        "source_files_indexed": len(source_rows),
        "source_files_analyzed": len(source_rows) - len(skipped_source_errors),
        "source_errors": skipped_source_errors,
        "ground_truth_records_python": len(gt),
        "ground_truth_vulnerabilities": len(vulnerable_gt_indices),
        "ground_truth_false_positive_traps": trap_count,
        "security_predictions_scored": len(predictions),
        "non_security_reliability_advisories_excluded": non_security_count,
        "unmapped_rule_categories_excluded": dict(unmapped_rule_categories),
        "line_tolerance_plus_minus": LINE_TOLERANCE,
        "category_crosswalk": {k: sorted(v) for k, v in CATEGORY_CROSSWALK.items()},
        "matching": "same repository+commit+file; line within tolerance; accepted expected_category; one-to-one maximum-cardinality matching",
        "confusion_counts": {"TP": tp, "FP": fp, "FN": fn, "TN": tn},
        "metrics": {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "f2": f2,
            "false_positive_rate_benchmark_fp_over_fp_plus_tn": fpr,
            "false_positive_trap_rate": trap_fpr,
        },
        "prediction_audit_status_counts": dict(status_counts),
        "matched_false_positive_traps": fp_traps,
        "unmatched_vulnerable_ground_truth": fn,
        "note": "Subset-scoped result; not a full-repository benchmark score. The category crosswalk is a study-defined mapping, not a CWE equivalence.",
    }

    pred_fields = [
        "repo_id", "commit_sha", "file", "line", "rule_category", "accepted_gt_categories",
        "title", "severity", "confidence", "evidence", "explanation", "recommendation", "source_path",
    ]
    audit_fields = [
        "prediction_index", "repo_id", "commit_sha", "file", "predicted_line", "rule_category",
        "title", "severity", "confidence", "match_status", "matched_finding_id",
        "matched_expected_category", "matched_start_line", "matched_end_line", "line_distance",
        "accepted_gt_categories", "source_path", "evidence",
    ]
    write_csv(OUT_PRED, predictions, pred_fields)
    write_csv(OUT_AUDIT, audit_rows, audit_fields)
    OUT_SUMMARY.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print("=== Existing custom analyzer evaluation ===")
    print("Split: development | Language: Python only | Context: empty")
    print(f"Source files analyzed: {summary['source_files_analyzed']}/{len(source_rows)}")
    print(f"Python ground-truth records: {len(gt)}")
    print(f"  Vulnerabilities: {len(vulnerable_gt_indices)}")
    print(f"  False-positive traps: {trap_count}")
    print(f"Security predictions scored: {len(predictions)}")
    print(f"Non-security reliability advisories excluded: {non_security_count}")
    print("\nConfusion counts:")
    print(f"  TP: {tp}\n  FP: {fp}\n  FN: {fn}\n  TN: {tn}")
    print("\nMetrics:")
    print(f"  Precision: {precision:.4f}")
    print(f"  Recall:    {recall:.4f}")
    print(f"  F1:        {f1:.4f}")
    print(f"  F2:        {f2:.4f}")
    print(f"  Benchmark FPR: {fpr:.4f}")
    print(f"  Trap FPR:       {trap_fpr:.4f}")
    print("\nAudit statuses:")
    for status, count in sorted(status_counts.items()):
        print(f"  {status}: {count}")
    if skipped_source_errors:
        print("\nSource errors:")
        for item in skipped_source_errors:
            print(f"  {item['source_path']}: {item['error']}")
    print("\nFiles written:")
    print(f"  Predictions: {OUT_PRED}")
    print(f"  Audit CSV:   {OUT_AUDIT}")
    print(f"  Summary:     {OUT_SUMMARY}")
    print("\nIMPORTANT: this is a Python source-file-subset result using the explicit category crosswalk above.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise
