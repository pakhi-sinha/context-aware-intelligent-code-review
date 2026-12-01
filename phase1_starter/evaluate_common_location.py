#!/usr/bin/env python3
"""Shared location-only evaluation for Bandit, the custom analyzer, and their union.

Scope: development split, Python-labelled source files only.

This is deliberately a LOCATION/localisation evaluation, not a semantic/CWE score:
- Same repository ID, commit SHA and relative file path.
- Prediction line within +/- 10 lines of a labelled range.
- No CWE or expected-category condition is used, so all systems have the same rule.
- One-to-one maximum-cardinality matching; each vulnerable GT row can earn one TP.
- Remaining predictions are checked against false-positive trap rows one-to-one.
- Combined system is the exact-source-line union of both prediction sets. Exact
  duplicate locations are collapsed; predictions from different lines remain.

Retain the native strict-CWE Bandit score and custom-category score as separate
secondary results. Do not describe this location-only metric as semantic accuracy.
"""
from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "phase1_data"
GT_PATH = DATA / "ground_truth_manifest.csv"
INDEX_PATH = DATA / "source_code" / "source_index.csv"
BANDIT_PATH = DATA / "bandit_development.json"
CUSTOM_PATH = DATA / "custom_analyzer_development_predictions.csv"
OUT_SUMMARY = DATA / "common_location_evaluation_summary.json"
OUT_AUDIT = DATA / "common_location_evaluation_audit.csv"
TOLERANCE = 10


def norm(value: Any) -> str:
    s = str(value or "").replace("\\", "/")
    s = re.sub(r"/+", "/", s)
    while s.startswith("./"):
        s = s[2:]
    return s.strip("/").casefold()


def is_true(value: Any) -> bool:
    return str(value).strip().casefold() in {"true", "1", "yes"}


def line_distance(line: int, start: int, end: int) -> int:
    if start <= line <= end:
        return 0
    return start - line if line < start else line - end


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def source_rel_from_bandit(filename: str) -> str | None:
    s = str(filename or "").replace("\\", "/")
    marker = "/source_code/"
    pos = s.casefold().find(marker)
    if pos >= 0:
        return norm(s[pos + len(marker):])
    marker2 = "source_code/"
    pos = s.casefold().find(marker2)
    if pos >= 0:
        return norm(s[pos + len(marker2):])
    return None


def maximum_matching(pred_indices: list[int], edges: dict[int, list[int]]) -> dict[int, int]:
    """Return prediction-index -> GT-index maximum-cardinality assignment."""
    gt_to_pred: dict[int, int] = {}

    def visit(p_idx: int, seen: set[int]) -> bool:
        for g_idx in edges.get(p_idx, []):
            if g_idx in seen:
                continue
            seen.add(g_idx)
            prior = gt_to_pred.get(g_idx)
            if prior is None or visit(prior, seen):
                gt_to_pred[g_idx] = p_idx
                return True
        return False

    ordered = sorted(pred_indices, key=lambda p: (len(edges.get(p, [])), p))
    for p_idx in ordered:
        visit(p_idx, set())
    return {p_idx: g_idx for g_idx, p_idx in gt_to_pred.items()}


def f_beta(p: float, r: float, beta: float) -> float:
    den = beta * beta * p + r
    return 0.0 if den == 0 else (1 + beta * beta) * p * r / den


def evaluate(name: str, predictions: list[dict[str, Any]], gt: list[dict[str, Any]],
             gt_by_file: dict[tuple[str, str, str], list[int]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    positives = [i for i, row in enumerate(gt) if row["vulnerable"]]
    traps = [i for i, row in enumerate(gt) if not row["vulnerable"]]

    pos_edges: dict[int, list[int]] = {}
    trap_edges: dict[int, list[int]] = {}
    for p_idx, pred in enumerate(predictions):
        key = (pred["repo_id"], pred["commit_sha"], pred["file"])
        candidates = gt_by_file.get(key, [])
        for g_idx in candidates:
            row = gt[g_idx]
            if line_distance(pred["line"], row["start"], row["end"]) <= TOLERANCE:
                target = pos_edges if row["vulnerable"] else trap_edges
                target.setdefault(p_idx, []).append(g_idx)
        for edge_map in (pos_edges, trap_edges):
            if p_idx in edge_map:
                edge_map[p_idx].sort(key=lambda g: (
                    line_distance(pred["line"], gt[g]["start"], gt[g]["end"]),
                    gt[g]["finding_id"]
                ))

    tp_assign = maximum_matching(list(range(len(predictions))), pos_edges)
    matched_pos = set(tp_assign.values())
    remaining = [p for p in range(len(predictions)) if p not in tp_assign]
    trap_assign = maximum_matching(remaining, trap_edges)
    matched_traps = set(trap_assign.values())

    audit: list[dict[str, Any]] = []
    for p_idx, pred in enumerate(predictions):
        status = "UNMATCHED_LOCATION_FP"
        matched = ""
        matched_category = ""
        matched_distance: Any = ""
        if p_idx in tp_assign:
            g_idx = tp_assign[p_idx]
            status = "TP_LOCATION"
        elif p_idx in trap_assign:
            g_idx = trap_assign[p_idx]
            status = "FP_TRAP_LOCATION"
        else:
            reused_positive = [g for g in pos_edges.get(p_idx, []) if g in matched_pos]
            if reused_positive:
                g_idx = reused_positive[0]
                status = "DUPLICATE_LOCATION_FP"
            else:
                g_idx = None
        if g_idx is not None:
            matched = gt[g_idx]["finding_id"]
            matched_category = gt[g_idx]["expected_category"]
            matched_distance = line_distance(pred["line"], gt[g_idx]["start"], gt[g_idx]["end"])
        audit.append({
            "system": name,
            "prediction_id": pred.get("prediction_id", p_idx),
            "source_system": pred.get("source_system", name),
            "repo_id": pred.get("repo_id", ""),
            "commit_sha": pred.get("commit_sha", ""),
            "file": pred.get("file", ""),
            "line": pred.get("line", ""),
            "rule_or_title": pred.get("rule_or_title", ""),
            "status": status,
            "matched_finding_id": matched,
            "matched_expected_category_diagnostic_only": matched_category,
            "line_distance": matched_distance,
        })

    tp = len(tp_assign)
    fp = len(predictions) - tp
    fn = len(positives) - tp
    tn = len(traps) - len(matched_traps)
    precision = tp / len(predictions) if predictions else 0.0
    recall = tp / len(positives) if positives else 0.0
    f1 = f_beta(precision, recall, 1)
    summary = {
        "system": name,
        "predictions": len(predictions),
        "ground_truth_vulnerabilities": len(positives),
        "ground_truth_false_positive_traps": len(traps),
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "precision_location_only": precision,
        "recall_location_only": recall,
        "F1_location_only": f1,
        "F2_location_only": f_beta(precision, recall, 2),
        "F3_location_only": f_beta(precision, recall, 3),
        "benchmark_FPR_FP_over_FP_plus_TN": fp / (fp + tn) if fp + tn else 0.0,
        "trap_hit_rate": len(matched_traps) / len(traps) if traps else 0.0,
        "trap_rows_flagged": len(matched_traps),
        "line_tolerance_plus_minus": TOLERANCE,
        "matching_protocol": "same repo_id+commit_sha+file; line within +/-10; no CWE/category condition; one-to-one maximum-cardinality matching",
        "interpretation": "Location/localisation metric only. It does not verify that the scanner's vulnerability type or CWE is semantically correct.",
    }
    return summary, audit


def main() -> int:
    required = [GT_PATH, INDEX_PATH, BANDIT_PATH, CUSTOM_PATH]
    missing = [str(p) for p in required if not p.is_file()]
    if missing:
        print("Missing required input(s):\n" + "\n".join(missing), file=sys.stderr)
        return 2

    index_rows = read_csv(INDEX_PATH)
    source_index: dict[str, dict[str, str]] = {}
    for row in index_rows:
        if row.get("split") == "development" and row.get("status") == "downloaded":
            source_index[norm(row.get("source_path", ""))] = row

    gt_raw = [r for r in read_csv(GT_PATH)
              if r.get("split") == "development" and r.get("file", "").lower().endswith(".py")]
    gt: list[dict[str, Any]] = []
    gt_by_file: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for row in gt_raw:
        try:
            start, end = int(row["start_line"]), int(row["end_line"])
            if start < 1 or end < start:
                continue
        except (KeyError, ValueError, TypeError):
            continue
        item = {
            "repo_id": row["repo_id"],
            "commit_sha": row["commit_sha"],
            "file": norm(row["file"]),
            "start": start,
            "end": end,
            "vulnerable": is_true(row["is_vulnerable"]),
            "finding_id": row.get("finding_id", ""),
            "expected_category": row.get("expected_category", ""),
        }
        key = (item["repo_id"], item["commit_sha"], item["file"])
        gt_by_file[key].append(len(gt))
        gt.append(item)

    # Load Bandit predictions and resolve absolute/relative scanner filenames via source_index.
    bandit_data = json.loads(BANDIT_PATH.read_text(encoding="utf-8"))
    bandit_predictions: list[dict[str, Any]] = []
    bandit_unmapped = 0
    for i, finding in enumerate(bandit_data.get("results", []), 1):
        rel = source_rel_from_bandit(finding.get("filename", ""))
        idx = source_index.get(rel or "")
        if not idx or not str(idx.get("file", "")).lower().endswith(".py"):
            bandit_unmapped += 1
            bandit_predictions.append({
                "prediction_id": f"B{i}", "source_system": "Bandit", "repo_id": "__UNMAPPED__",
                "commit_sha": "", "file": norm(finding.get("filename", "")),
                "line": int(finding.get("line_number") or 1),
                "rule_or_title": finding.get("test_id", ""),
            })
            continue
        bandit_predictions.append({
            "prediction_id": f"B{i}", "source_system": "Bandit",
            "repo_id": idx["repo_id"], "commit_sha": idx["commit_sha"],
            "file": norm(idx["file"]), "line": int(finding.get("line_number") or 1),
            "rule_or_title": finding.get("test_id", ""),
        })

    custom_rows = read_csv(CUSTOM_PATH)
    custom_predictions: list[dict[str, Any]] = []
    for i, row in enumerate(custom_rows, 1):
        try:
            line = int(row["line"])
        except (KeyError, ValueError, TypeError):
            continue
        custom_predictions.append({
            "prediction_id": f"C{i}", "source_system": "Custom analyzer",
            "repo_id": row["repo_id"], "commit_sha": row["commit_sha"],
            "file": norm(row["file"]), "line": line,
            "rule_or_title": row.get("title", row.get("rule_category", "")),
        })

    # Exact source+line union. Where both tools report the exact same point, retain
    # one combined prediction and list both tools in source_system.
    combined_by_key: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    for pred in bandit_predictions + custom_predictions:
        key = (pred["repo_id"], pred["commit_sha"], pred["file"], pred["line"])
        if key not in combined_by_key:
            combined_by_key[key] = dict(pred)
            combined_by_key[key]["source_systems"] = [pred["source_system"]]
        else:
            srcs = combined_by_key[key]["source_systems"]
            if pred["source_system"] not in srcs:
                srcs.append(pred["source_system"])
            combined_by_key[key]["rule_or_title"] = str(combined_by_key[key].get("rule_or_title", "")) + " | " + str(pred.get("rule_or_title", ""))
    combined_predictions = []
    for i, (key, pred) in enumerate(sorted(combined_by_key.items()), 1):
        pred["prediction_id"] = f"U{i}"
        pred["source_system"] = "+".join(pred.pop("source_systems"))
        combined_predictions.append(pred)

    systems = [
        ("Bandit", bandit_predictions),
        ("Custom analyzer", custom_predictions),
        ("Combined exact-line union", combined_predictions),
    ]
    summaries: dict[str, Any] = {}
    audit_all: list[dict[str, Any]] = []
    for name, preds in systems:
        summary, audit = evaluate(name, preds, gt, gt_by_file)
        summaries[name] = summary
        audit_all.extend(audit)

    output = {
        "scope": "development split; Python-labelled source files only; annotated source-file subset",
        "ground_truth_records": len(gt),
        "ground_truth_vulnerabilities": sum(1 for r in gt if r["vulnerable"]),
        "ground_truth_false_positive_traps": sum(1 for r in gt if not r["vulnerable"]),
        "bandit_report_errors": len(bandit_data.get("errors", [])),
        "bandit_unmapped_or_non_python_predictions": bandit_unmapped,
        "combined_union_deduplication": "Exact (repo_id, commit_sha, file, line) only; no semantic deduplication.",
        "systems": summaries,
        "warning": "These are common location-only metrics. They do not assess CWE/category correctness and must not replace the native strict-CWE Bandit or custom-category results.",
    }
    OUT_SUMMARY.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
    fields = list(audit_all[0].keys()) if audit_all else []
    with OUT_AUDIT.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(audit_all)

    print("=== Shared location-only evaluation ===")
    print("Scope: development | Python-labelled source files | +/-10 lines")
    print(f"Ground-truth records: {len(gt)}")
    print(f"  Vulnerabilities: {sum(1 for r in gt if r['vulnerable'])}")
    print(f"  False-positive traps: {sum(1 for r in gt if not r['vulnerable'])}")
    print(f"Bandit parsing errors: {len(bandit_data.get('errors', []))}")
    print(f"Unmapped Bandit predictions: {bandit_unmapped}")
    for name, s in summaries.items():
        print(f"\n{name}:")
        print(f"  Predictions: {s['predictions']}")
        print(f"  TP={s['TP']} FP={s['FP']} FN={s['FN']} TN={s['TN']}")
        print(f"  Precision={s['precision_location_only']:.4f} Recall={s['recall_location_only']:.4f} F1={s['F1_location_only']:.4f}")
        print(f"  F2={s['F2_location_only']:.4f} F3={s['F3_location_only']:.4f}")
        print(f"  Trap hit rate={s['trap_hit_rate']:.4f} ({s['trap_rows_flagged']}/{s['ground_truth_false_positive_traps']})")
    print("\nFiles written:")
    print(f"  Summary: {OUT_SUMMARY}")
    print(f"  Audit:   {OUT_AUDIT}")
    print("\nIMPORTANT: localisation-only comparison, not semantic vulnerability classification.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise
