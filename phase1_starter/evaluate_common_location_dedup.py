#!/usr/bin/env python3
"""Deduplicated shared location-only evaluation for Bandit/custom/union.

All systems are deduplicated using the same exact key:
(repo_id, commit_sha, normalized file, line).
Matching is then one-to-one against development Python ground-truth rows using
same file and +/-10 line tolerance, without CWE/category constraints.
This is a localization-only diagnostic, not semantic vulnerability accuracy.
"""
from __future__ import annotations
import csv, json, re, sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "phase1_data"
GT_PATH = DATA / "ground_truth_manifest.csv"
INDEX_PATH = DATA / "source_code" / "source_index.csv"
BANDIT_PATH = DATA / "bandit_development.json"
CUSTOM_PATH = DATA / "custom_analyzer_development_predictions.csv"
OUT_SUMMARY = DATA / "common_location_deduplicated_evaluation_summary.json"
OUT_AUDIT = DATA / "common_location_deduplicated_evaluation_audit.csv"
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


def dedupe_predictions(rows: list[dict[str, Any]], system_name: str) -> tuple[list[dict[str, Any]], int]:
    by_key: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    raw_count = len(rows)
    for pred in rows:
        key = (pred["repo_id"], pred["commit_sha"], pred["file"], int(pred["line"]))
        if key not in by_key:
            item = dict(pred)
            item["rule_or_title"] = str(pred.get("rule_or_title", ""))
            item["source_systems"] = [str(pred.get("source_system", system_name))]
            item["merged_rule_or_title"] = [str(pred.get("rule_or_title", ""))]
            item["raw_prediction_count"] = 1
            by_key[key] = item
        else:
            item = by_key[key]
            src = str(pred.get("source_system", system_name))
            if src not in item["source_systems"]:
                item["source_systems"].append(src)
            item["merged_rule_or_title"].append(str(pred.get("rule_or_title", "")))
            item["raw_prediction_count"] += 1
    result = []
    for i, (key, pred) in enumerate(sorted(by_key.items()), 1):
        pred["prediction_id"] = f"{system_name[:1].upper()}{i}"
        pred["source_system"] = "+".join(pred.pop("source_systems"))
        pred["rule_or_title"] = " | ".join(x for x in pred.pop("merged_rule_or_title") if x)
        result.append(pred)
    return result, raw_count - len(result)


def maximum_matching(pred_indices: list[int], edges: dict[int, list[int]]) -> dict[int, int]:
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
        for g_idx in gt_by_file.get(key, []):
            row = gt[g_idx]
            if line_distance(int(pred["line"]), row["start"], row["end"]) <= TOLERANCE:
                (pos_edges if row["vulnerable"] else trap_edges).setdefault(p_idx, []).append(g_idx)
        for emap in (pos_edges, trap_edges):
            if p_idx in emap:
                emap[p_idx].sort(key=lambda g: (line_distance(int(pred["line"]), gt[g]["start"], gt[g]["end"]), gt[g]["finding_id"]))
    tp_assign = maximum_matching(list(range(len(predictions))), pos_edges)
    matched_pos = set(tp_assign.values())
    remaining = [p for p in range(len(predictions)) if p not in tp_assign]
    trap_assign = maximum_matching(remaining, trap_edges)
    matched_traps = set(trap_assign.values())
    audit = []
    for p_idx, pred in enumerate(predictions):
        status, g_idx = "UNMATCHED_LOCATION_FP", None
        if p_idx in tp_assign:
            status, g_idx = "TP_LOCATION", tp_assign[p_idx]
        elif p_idx in trap_assign:
            status, g_idx = "FP_TRAP_LOCATION", trap_assign[p_idx]
        else:
            reused = [g for g in pos_edges.get(p_idx, []) if g in matched_pos]
            if reused:
                status, g_idx = "DUPLICATE_LOCATION_FP", reused[0]
        audit.append({
            "system": name,
            "prediction_id": pred.get("prediction_id", p_idx),
            "source_system": pred.get("source_system", name),
            "repo_id": pred.get("repo_id", ""),
            "commit_sha": pred.get("commit_sha", ""),
            "file": pred.get("file", ""),
            "line": pred.get("line", ""),
            "raw_prediction_count_collapsed": pred.get("raw_prediction_count", 1),
            "rule_or_title": pred.get("rule_or_title", ""),
            "status": status,
            "matched_finding_id": gt[g_idx]["finding_id"] if g_idx is not None else "",
            "line_distance": line_distance(int(pred["line"]), gt[g_idx]["start"], gt[g_idx]["end"]) if g_idx is not None else "",
        })
    tp, fp = len(tp_assign), len(predictions) - len(tp_assign)
    fn, tn = len(positives) - tp, len(traps) - len(matched_traps)
    precision = tp / len(predictions) if predictions else 0.0
    recall = tp / len(positives) if positives else 0.0
    summary = {
        "system": name,
        "deduplicated_predictions": len(predictions),
        "ground_truth_vulnerabilities": len(positives),
        "ground_truth_false_positive_traps": len(traps),
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision_location_only": precision,
        "recall_location_only": recall,
        "F1_location_only": f_beta(precision, recall, 1),
        "F2_location_only": f_beta(precision, recall, 2),
        "F3_location_only": f_beta(precision, recall, 3),
        "benchmark_FPR_FP_over_FP_plus_TN": fp / (fp + tn) if fp + tn else 0.0,
        "trap_hit_rate": len(matched_traps) / len(traps) if traps else 0.0,
        "trap_rows_flagged": len(matched_traps),
        "line_tolerance_plus_minus": TOLERANCE,
        "matching_protocol": "deduplicate exact source locations per system; same repo_id+commit_sha+file; line within +/-10; no CWE/category condition; one-to-one maximum-cardinality matching",
        "interpretation": "Location-only metric. It does not verify vulnerability type, CWE, reachability, or exploitability.",
    }
    return summary, audit


def main() -> int:
    for p in (GT_PATH, INDEX_PATH, BANDIT_PATH, CUSTOM_PATH):
        if not p.is_file():
            print(f"Missing required input: {p}", file=sys.stderr); return 2
    index_rows = read_csv(INDEX_PATH)
    source_index = {norm(r["source_path"]): r for r in index_rows
                    if r.get("split") == "development" and r.get("status") == "downloaded"}
    gt_raw = [r for r in read_csv(GT_PATH)
              if r.get("split") == "development" and r.get("file", "").lower().endswith(".py")]
    gt: list[dict[str, Any]] = []
    gt_by_file: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for r in gt_raw:
        try:
            start, end = int(r["start_line"]), int(r["end_line"])
            if start < 1 or end < start: continue
        except (KeyError, ValueError, TypeError): continue
        item = {"repo_id": r["repo_id"], "commit_sha": r["commit_sha"], "file": norm(r["file"]),
                "start": start, "end": end, "vulnerable": is_true(r["is_vulnerable"]),
                "finding_id": r.get("finding_id", "")}
        key = (item["repo_id"], item["commit_sha"], item["file"])
        gt_by_file[key].append(len(gt)); gt.append(item)

    bd = json.loads(BANDIT_PATH.read_text(encoding="utf-8"))
    bandit_raw = []
    unmapped = 0
    for i, finding in enumerate(bd.get("results", []), 1):
        rel = source_rel_from_bandit(finding.get("filename", ""))
        idx = source_index.get(rel or "")
        if not idx or not str(idx.get("file", "")).lower().endswith(".py"):
            unmapped += 1
            continue
        try: line = int(finding.get("line_number") or 1)
        except (TypeError, ValueError): continue
        bandit_raw.append({"prediction_id": f"B{i}", "source_system": "Bandit",
            "repo_id": idx["repo_id"], "commit_sha": idx["commit_sha"], "file": norm(idx["file"]),
            "line": line, "rule_or_title": finding.get("test_id", "")})
    custom_raw = []
    for i, r in enumerate(read_csv(CUSTOM_PATH), 1):
        try: line = int(r["line"])
        except (KeyError, TypeError, ValueError): continue
        custom_raw.append({"prediction_id": f"C{i}", "source_system": "Custom analyzer",
            "repo_id": r["repo_id"], "commit_sha": r["commit_sha"], "file": norm(r["file"]),
            "line": line, "rule_or_title": r.get("title", r.get("rule_category", ""))})
    bandit, bdup = dedupe_predictions(bandit_raw, "Bandit")
    custom, cdup = dedupe_predictions(custom_raw, "Custom")
    combined_raw = bandit + custom
    combined, udup = dedupe_predictions(combined_raw, "Union")
    systems = [("Bandit", bandit), ("Custom analyzer", custom), ("Combined exact-location union", combined)]
    summaries, all_audit = {}, []
    for name, preds in systems:
        s, a = evaluate(name, preds, gt, gt_by_file)
        summaries[name] = s; all_audit.extend(a)
    output = {
        "scope": "development split; Python-labelled source files only; annotated source-file subset",
        "ground_truth_records": len(gt),
        "ground_truth_vulnerabilities": sum(x["vulnerable"] for x in gt),
        "ground_truth_false_positive_traps": sum(not x["vulnerable"] for x in gt),
        "deduplication": "Applied independently to Bandit, custom analyzer, and union using exact (repo_id, commit_sha, normalized file, line) key.",
        "raw_prediction_counts": {"Bandit": len(bandit_raw), "Custom analyzer": len(custom_raw)},
        "exact_duplicate_predictions_collapsed": {"Bandit": bdup, "Custom analyzer": cdup, "Union_extra_overlaps_collapsed": udup},
        "bandit_report_errors": len(bd.get("errors", [])),
        "unmapped_or_non_python_bandit_predictions": unmapped,
        "systems": summaries,
        "warning": "Location-only comparison; it does not establish semantic vulnerability classification or exploitability. Do not replace native CWE/category scores.",
    }
    OUT_SUMMARY.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
    fields = list(all_audit[0].keys()) if all_audit else []
    with OUT_AUDIT.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(all_audit)
    print("=== Corrected shared location-only evaluation (uniform exact-location deduplication) ===")
    print(f"Ground-truth records: {len(gt)} (vulnerable={sum(x['vulnerable'] for x in gt)}, traps={sum(not x['vulnerable'] for x in gt)})")
    print(f"Raw findings: Bandit={len(bandit_raw)}, Custom={len(custom_raw)}")
    print(f"Exact duplicate predictions collapsed: Bandit={bdup}, Custom={cdup}")
    print(f"Bandit report errors: {len(bd.get('errors', []))}; unmapped/non-Python: {unmapped}")
    for name, s in summaries.items():
        print(f"\n{name}: predictions={s['deduplicated_predictions']}")
        print(f"  TP={s['TP']} FP={s['FP']} FN={s['FN']} TN={s['TN']}")
        print(f"  Precision={s['precision_location_only']:.4f} Recall={s['recall_location_only']:.4f} F1={s['F1_location_only']:.4f}")
        print(f"  F2={s['F2_location_only']:.4f} F3={s['F3_location_only']:.4f}")
        print(f"  Trap hit rate={s['trap_hit_rate']:.4f} ({s['trap_rows_flagged']}/{s['ground_truth_false_positive_traps']})")
    print("\nFiles written:")
    print(f"  Summary: {OUT_SUMMARY}")
    print(f"  Audit:   {OUT_AUDIT}")
    print("\nNOTE: This is a localization-only, subset-scoped comparison, not semantic vulnerability classification.")
    return 0

if __name__ == "__main__":
    try: raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr); raise
