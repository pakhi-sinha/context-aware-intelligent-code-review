"""Reproducible, subset-scoped Phase 2 evaluation.

Source text is supplied to the static pipeline only. Ground-truth rows are loaded
after all selected source units have been analyzed and are used only by match().
No benchmark application is imported or executed.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import logging
import json
import platform
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "phase1_starter" / "phase1_data"
OUT = Path(__file__).resolve().parent / "results"
sys.path.insert(0, str(ROOT))


def norm(value: str) -> str:
    text = re.sub(r"/+", "/", str(value or "").replace("\\", "/")).strip("/")
    while text.startswith("./"):
        text = text[2:]
    return text.casefold()


def maximum_matching(predictions, edges, truth):
    assigned = {}
    def visit(p, seen):
        for g in sorted(edges.get(p, ()), key=lambda x: (
                max(truth[x]["start"] - predictions[p]["line"], 0,
                    predictions[p]["line"] - truth[x]["end"]), truth[x]["finding_id"])):
            if g in seen:
                continue
            seen.add(g)
            prior = next((q for q, value in assigned.items() if value == g), None)
            if prior is None or visit(prior, seen):
                assigned[p] = g
                return True
        return False
    for p in sorted(range(len(predictions)), key=lambda i: (len(edges.get(i, ())), i)):
        visit(p, set())
    return assigned


def dedupe(rows):
    result = {}
    for row in rows:
        key = (row["repo_id"], row["commit_sha"], row["file"], row["line"])
        result.setdefault(key, row)
    return [result[key] for key in sorted(result)], len(rows) - len(result)


def match(predictions, truth):
    by_file = defaultdict(list)
    for index, row in enumerate(truth):
        by_file[(row["repo_id"], row["commit_sha"], row["file"])].append(index)
    edges = defaultdict(list)
    trap_edges = defaultdict(list)
    for p, pred in enumerate(predictions):
        for g in by_file.get((pred["repo_id"], pred["commit_sha"], pred["file"]), []):
            gt = truth[g]
            distance = max(gt["start"] - pred["line"], 0, pred["line"] - gt["end"])
            if distance <= 10:
                (edges if gt["vulnerable"] else trap_edges)[p].append(g)
    assigned = maximum_matching(predictions, edges, truth)
    remaining = [row for i, row in enumerate(predictions) if i not in assigned]
    rem_idx = [i for i in range(len(predictions)) if i not in assigned]
    trap_assign = maximum_matching(remaining, {j: trap_edges[i] for j, i in enumerate(rem_idx)}, truth)
    tp, fp = len(assigned), len(predictions) - len(assigned)
    positives = sum(row["vulnerable"] for row in truth)
    traps = [row for row in truth if not row["vulnerable"]]
    trap_hits = len(trap_assign)
    precision = tp / len(predictions) if predictions else 0.0
    recall = tp / positives if positives else 0.0
    return {"predictions": len(predictions), "TP": tp, "FP": fp, "FN": positives-tp,
            "TN_traps_not_hit": len(traps)-trap_hits, "precision": precision, "recall": recall,
            "f1": 2*precision*recall/(precision+recall) if precision+recall else 0.0,
            "trap_hits": trap_hits, "trap_hit_rate": trap_hits/len(traps) if traps else 0.0,
            "protocol": "exact (repo, commit, normalized file, line) dedup; same identity and +/-10 line; one-to-one maximum-cardinality; no CWE/category condition"}


def run_split(split: str):
    from phase2.models import SourceUnit
    from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator

    index_path = DATA / "source_code" / "source_index.csv"
    with index_path.open(encoding="utf-8-sig", newline="") as stream:
        index = list(csv.DictReader(stream))
    rows = [r for r in index if r.get("split") == split and r.get("status") == "downloaded"]
    repos = sorted({r["repo_id"] for r in rows})
    def scan_row(row):
        rel = Path(row["source_path"])
        path = DATA / "source_code" / rel
        if Path(row.get("file", "")).suffix.casefold() != ".py":
            return {"skipped": {"source_path": row["source_path"], "reason": "non-Python source"}}
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
            unit = SourceUnit(source, row["file"], row["commit_sha"], split=split)
            logger = logging.getLogger(f"phase2_evaluation.{split}")
            if not logger.handlers:
                logger.addHandler(logging.NullHandler())
            logger.propagate = False
            orchestrator = AnalysisOrchestrator(logger=logger)
            report = orchestrator.analyze(unit, AnalysisOptions(
                run_custom_analyzer=True, run_bandit=True, run_ast_context=True,
                run_evidence_validation=True, run_finding_reconciliation=True,
                run_decision_policy=True, run_remediation=True,
                run_id=f"phase2-eval-{split}"))
            serialized = report.to_dict()
            finding_json = {item["finding_id"]: item for item in serialized["findings"]}
            detector_rows = []
            counts = defaultdict(int)
            for finding in report.findings:
                detail = finding_json[finding.finding_id]
                item = {"finding_id": finding.finding_id, "repo_id": row["repo_id"],
                        "commit_sha": row["commit_sha"], "file": norm(row["file"]),
                        "line": finding.start_line, "category": finding.category,
                        "title": finding.title, "detector_id": finding.detector_id,
                        "evidence_grade": finding.evidence_grade.value,
                        "detector_metadata": detail["detector_metadata"]}
                detector_rows.append(item)
                counts[finding.detector_id.split(":", 1)[0]] += 1
            item = {"repo_id": row["repo_id"], "commit_sha": row["commit_sha"],
                            "file": row["file"], "source_path": row["source_path"],
                            "source_sha256_raw": hashlib.sha256(path.read_bytes()).hexdigest(),
                            "findings": detector_rows, "report_metadata": serialized["metadata"]}
            return {"scanned": item, "counts": dict(counts),
                    "failures": [{"source_path": row["source_path"], **failure}
                                 for failure in serialized["metadata"].get("detector_failures", [])]}
        except Exception as exc:
            return {"failures": [{"source_path": row["source_path"], "stage": "source_or_report",
                                   "error_type": type(exc).__name__, "message": str(exc)[:1000]}]}

    scanned, failures, skipped, stage_counts = [], [], [], defaultdict(int)
    python_rows = [r for r in rows if Path(r.get("file", "")).suffix.casefold() == ".py"]
    skipped = [{"source_path": r["source_path"], "reason": "non-Python source"}
               for r in rows if r not in python_rows]
    # Bounded parallel source units keep the per-file Bandit subprocess affordable;
    # executor.map preserves source-index order for deterministic serialization.
    with ThreadPoolExecutor(max_workers=8) as pool:
        for result in pool.map(scan_row, python_rows):
            if "scanned" in result:
                scanned.append(result["scanned"])
                for key, value in result["counts"].items():
                    stage_counts[key] += value
            failures.extend(result.get("failures", []))

    # Labels enter only after all detector and optional-stage calls are complete.
    truth = []
    with (DATA / f"{split}.jsonl").open(encoding="utf-8") as stream:
        for raw in stream:
            if not raw.strip():
                continue
            row = json.loads(raw)
            if not str(row.get("file", "")).casefold().endswith(".py"):
                continue
            try:
                start, end = int(row["start_line"]), int(row["end_line"])
            except (KeyError, TypeError, ValueError):
                continue
            truth.append({"repo_id": row["repo_id"], "commit_sha": row["commit_sha"],
                          "file": norm(row["file"]), "start": start, "end": end,
                          "vulnerable": bool(row["is_vulnerable"]), "finding_id": row["finding_id"],
                          "primary_cwe": row.get("primary_cwe"),
                          "acceptable_cwes": row.get("acceptable_cwes", [])})

    systems = defaultdict(list)
    assessment_counts = defaultdict(int)
    remediation_counts = defaultdict(int)
    for file_result in scanned:
        for finding in file_result["findings"]:
            family = finding["detector_id"].split(":", 1)[0]
            # Match the Phase 1 custom/common-location denominator: reliability
            # advisories are retained as raw candidates but are not scored as
            # security predictions.
            if family == "baseline_pattern_rules" and finding["category"].casefold() == "reliability":
                continue
            key = (file_result["repo_id"], file_result["commit_sha"], norm(file_result["file"]), finding["line"])
            for system in (family, "combined"):
                systems[system].append({"repo_id": key[0], "commit_sha": key[1], "file": key[2],
                                        "line": key[3], "finding_id": finding["finding_id"]})
            assessment_counts[finding["evidence_grade"]] += 1
        for key, value in file_result["report_metadata"].get("validation_results", {}).items():
            assessment_counts["validation:" + str(value.get("status"))] += 1
            assessment_counts["validation_grade:" + str(value.get("evidence_grade"))] += 1
        policy = file_result["report_metadata"].get("decision_policy", {})
        for value in policy.get("decisions", {}).values():
            assessment_counts["policy:" + str(value.get("outcome"))] += 1
        for value in file_result["report_metadata"].get("remediation", {}).get("proposals", []):
            remediation_counts[str(value.get("status"))] += 1
            patch_status = (value.get("patch_validation") or {}).get("status", "NOT_RUN")
            remediation_counts["patch_validation:" + str(patch_status)] += 1
    metrics = {}
    duplicate_counts = {}
    for name in ("baseline_pattern_rules", "bandit", "ast_context", "combined"):
        unique, duplicates = dedupe(systems[name])
        metrics[name] = match(unique, truth)
        duplicate_counts[name] = duplicates
    return {"split": split, "repositories_indexed": len(repos), "repositories": repos,
            "source_index_rows": len(rows), "python_source_units_scanned": len(scanned),
            "ground_truth_python_records": len(truth),
            "ground_truth_vulnerabilities": sum(row["vulnerable"] for row in truth),
            "ground_truth_traps": sum(not row["vulnerable"] for row in truth),
            "failed": failures, "skipped": skipped, "detector_candidate_counts": dict(stage_counts),
            "exact_location_duplicate_counts": duplicate_counts, "location_metrics": metrics,
            "assessment_counts": dict(assessment_counts), "remediation_status_counts": dict(remediation_counts),
            "strict_cwe_metrics": "not calculated: Phase 2 cross-detector CWE equivalences are not defined; see raw Bandit CWE metadata in per-finding output",
            "scanned_units": scanned}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=("development", "validation", "test", "all"), default="all")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    splits = ("development", "validation", "test") if args.split == "all" else (args.split,)
    summaries = {}
    for split in splits:
        result = run_split(split)
        summaries[split] = {k: v for k, v in result.items() if k != "scanned_units"}
        (OUT / f"{split}_results.json").write_text(json.dumps(result, sort_keys=True, indent=2), encoding="utf-8")
        with (OUT / f"{split}_findings.csv").open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=["repo_id", "commit_sha", "file", "source_path", "finding_id", "line", "category", "title", "detector_id", "evidence_grade", "detector_metadata"])
            writer.writeheader()
            for unit in result["scanned_units"]:
                for finding in unit["findings"]:
                    writer.writerow({"repo_id": unit["repo_id"], "commit_sha": unit["commit_sha"],
                                     "file": unit["file"], "source_path": unit["source_path"],
                                     **{k: json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v
                                        for k, v in finding.items()}})
        del result
    with (OUT / "aggregate_comparison.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        fields = ["split", "system", "predictions", "TP", "FP", "FN", "TN_traps_not_hit",
                  "precision", "recall", "f1", "trap_hits", "trap_hit_rate"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for split, result in summaries.items():
            for system, metric in result["location_metrics"].items():
                writer.writerow({"split": split, "system": system, **{key: metric[key] for key in fields[2:]}})
    try:
        from importlib.metadata import version as package_version
        bandit_version = package_version("bandit")
    except Exception:
        bandit_version = None
    env = {"python": sys.version, "platform": platform.platform(), "utc_completed": datetime.now(timezone.utc).isoformat(),
           "bandit_version": bandit_version,
           "dataset_revision": "RealVuln-v2 v2.1.0", "scope": "annotated source-file subsets; not whole repositories"}
    (OUT / "aggregate_metrics.json").write_text(json.dumps({"environment": env, "splits": summaries}, sort_keys=True, indent=2), encoding="utf-8")
    report = ["# Phase 2 Experimental Evaluation", "", "Results are subset-scoped to annotated source files at pinned commits, not full repository checkouts.", "Ground truth was loaded only after source-unit analysis completed. No source application was executed.", "Metrics are location-only with exact-location deduplication and one-to-one ±10-line matching; they do not prove vulnerability type or exploitability.", "Strict CWE metrics are omitted because no cross-detector CWE mapping was established.", ""]
    for split, result in summaries.items():
        report += [f"## {split.title()}", "", f"Indexed repositories: {result['repositories_indexed']}; Python units scanned: {result['python_source_units_scanned']}; failures: {len(result['failed'])}; skipped: {len(result['skipped'])}.", "", "| Detector | Predictions | TP | FP | FN | Precision | Recall | F1 | Trap-hit rate |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for name, metric in result["location_metrics"].items():
            report.append(f"| {name} | {metric['predictions']} | {metric['TP']} | {metric['FP']} | {metric['FN']} | {metric['precision']:.4f} | {metric['recall']:.4f} | {metric['f1']:.4f} | {metric['trap_hit_rate']:.4f} |")
        report.append("")
    report += ["## Assessment and remediation", "", "Per-split JSON includes evidence-grade counts, validator status and grade counts, policy outcomes, remediation proposal statuses, and patch-validation statuses (including NOT_RUN). A patch syntax-validation status is only a syntactic/applicability check; it is not evidence that a vulnerability was fixed.", "", "## Reproduction", "", "Run `python phase2_evaluation/run_evaluation.py --split all`. JSON and CSV files are emitted under `phase2_evaluation/results/`; detector outputs receive source text only. Environment metadata, including Python/platform and Bandit version, is recorded in `aggregate_metrics.json`.", "", "## Limitations", "", "Bandit availability/timeouts, parse errors, unreadable/missing source, and skipped non-Python files are retained per split. Annotations are not guaranteed exhaustive. The Phase 2 source corpus is file-level and Python-oriented; results are not repository-complete. Patch syntax validation is reported as proposal validation only and is not counted as a confirmed security fix.", ""]
    (OUT / "EVALUATION_REPORT.md").write_text("\n".join(report), encoding="utf-8")
    print(json.dumps({split: {"repositories": item["repositories_indexed"], "scanned": item["python_source_units_scanned"], "failed": len(item["failed"]), "skipped": len(item["skipped"])} for split, item in summaries.items()}, indent=2))


if __name__ == "__main__":
    main()
