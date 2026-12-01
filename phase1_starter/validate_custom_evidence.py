#!/usr/bin/env python3
"""Evidence validation for the Phase 1 custom-analyzer development predictions.

This is an additive research utility. It does not modify analyzer.py or source files,
execute repository code, or consult ground-truth descriptions while validating source.
It uses Python tokenization and AST structure to triage selected evidence patterns.
AST failures are reported as needs-manual-review rather than silently discarded.
"""
from __future__ import annotations

import ast
import csv
import json
import re
import sys
import tokenize
from collections import Counter
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent
DATA = BASE / "phase1_data"
SOURCE_ROOT = DATA / "source_code"
INDEX_PATH = SOURCE_ROOT / "source_index.csv"
PREDICTIONS_PATH = DATA / "custom_analyzer_development_predictions.csv"
OUT_AUDIT = DATA / "custom_analyzer_evidence_validation.csv"
OUT_CANDIDATES = DATA / "custom_analyzer_ast_candidates.csv"
OUT_SUMMARY = DATA / "custom_analyzer_evidence_validation_summary.json"

SENSITIVE_NAMES = {
    "password", "passwd", "passphrase", "token", "reset_token",
    "access_token", "refresh_token", "secret", "api_key", "apikey",
    "credential", "credentials", "private_key", "client_secret",
}


def norm_path(value: str) -> str:
    value = str(value or "").replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.strip("/").casefold()


def dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def is_request_input(node: ast.AST) -> bool:
    """Recognise common framework request parameter accessors syntactically."""
    for child in ast.walk(node):
        if not isinstance(child, ast.Call) or not isinstance(child.func, ast.Attribute):
            continue
        if child.func.attr not in {"get", "getlist"}:
            continue
        owner = child.func.value
        owner_name = dotted_name(owner).lower()
        # Examples: request.POST.get(...), request.form.get(...), request.args.get(...)
        if owner_name.startswith("request.") and any(
            part in owner_name for part in ("post", "get", "form", "args", "query_params", "values")
        ):
            return True
    return False


def build_tainted_names(tree: ast.AST) -> set[str]:
    """Small intraprocedural, name-based source propagation; not full data-flow."""
    tainted: set[str] = set()
    assignments: list[tuple[set[str], ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = {t.id for target in node.targets for t in ast.walk(target) if isinstance(t, ast.Name)}
            assignments.append((targets, node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = {t.id for t in ast.walk(node.target) if isinstance(t, ast.Name)}
            assignments.append((targets, node.value))
        elif isinstance(node, ast.NamedExpr):
            targets = {t.id for t in ast.walk(node.target) if isinstance(t, ast.Name)}
            assignments.append((targets, node.value))

    changed = True
    while changed:
        changed = False
        for targets, value in assignments:
            if not targets:
                continue
            if is_request_input(value) or (names_in(value) & tainted):
                before = len(tainted)
                tainted.update(targets)
                changed |= len(tainted) != before
    return tainted


def comment_only_lines(source: str) -> set[int]:
    """Return lines whose non-whitespace content is a Python comment token."""
    lines = source.splitlines()
    result: set[int] = set()
    try:
        tokens = tokenize.generate_tokens(iter(source.splitlines(keepends=True)).__next__)
        comment_lines = {tok.start[0] for tok in tokens if tok.type == tokenize.COMMENT}
        for lineno in comment_lines:
            if 1 <= lineno <= len(lines) and lines[lineno - 1].lstrip().startswith("#"):
                result.add(lineno)
    except (tokenize.TokenError, IndentationError, SyntaxError, StopIteration):
        # Keep a conservative fallback for straightforward full-line comments.
        result.update(i for i, line in enumerate(lines, 1) if line.lstrip().startswith("#"))
    return result


def sensitive_output_call(call: ast.Call) -> bool:
    fn = dotted_name(call.func)
    is_output = fn == "print" or fn.startswith(("logging.", "logger.", "log."))
    return is_output and bool(set().union(*(names_in(arg) for arg in call.args), *(names_in(kw.value) for kw in call.keywords)) & SENSITIVE_NAMES)


def is_sensitive_value_call(call: ast.Call) -> bool:
    return sensitive_output_call(call)


def collect_ast_candidates(tree: ast.AST, tainted: set[str], source: str, repo_id: str,
                           commit_sha: str, file_path: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = dotted_name(node.func)

        # subprocess.Popen(..., shell=True) where the command argument is request-derived.
        if fn in {"subprocess.Popen", "Popen"}:
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if shell_true and node.args and (names_in(node.args[0]) & tainted):
                candidates.append({
                    "repo_id": repo_id, "commit_sha": commit_sha, "file": file_path,
                    "line": getattr(node, "lineno", ""), "end_line": getattr(node, "end_lineno", ""),
                    "rule": "AST_SUBPROCESS_SHELL_TRUE_REQUEST_INPUT",
                    "category": "injection", "severity": "High",
                    "evidence": "Active subprocess call uses shell=True with a request-derived command argument",
                    "status": "SUPPORTED_CANDIDATE",
                    "limitation": "Name-based intraprocedural taint heuristic; requires human verification",
                })

        # PIL.ImageMath.eval(expression) where expression is request-derived.
        if fn.endswith("ImageMath.eval") and node.args and (names_in(node.args[0]) & tainted):
            candidates.append({
                "repo_id": repo_id, "commit_sha": commit_sha, "file": file_path,
                "line": getattr(node, "lineno", ""), "end_line": getattr(node, "end_lineno", ""),
                "rule": "AST_PIL_IMAGEMATH_EVAL_REQUEST_INPUT",
                "category": "injection", "severity": "High",
                "evidence": "PIL.ImageMath.eval receives an expression variable derived from request input",
                "status": "SUPPORTED_CANDIDATE",
                "limitation": "Pillow version/runtime dependency not verified by this script",
            })

        # Credential-like variables passed to print()/logging calls.
        if sensitive_output_call(node):
            candidates.append({
                "repo_id": repo_id, "commit_sha": commit_sha, "file": file_path,
                "line": getattr(node, "lineno", ""), "end_line": getattr(node, "end_lineno", ""),
                "rule": "AST_SENSITIVE_VALUE_OUTPUT",
                "category": "data_exposure", "severity": "Medium",
                "evidence": "Output call references a credential-like variable",
                "status": "SUPPORTED_CANDIDATE",
                "limitation": "Does not prove log access, retention, or attacker reachability",
            })
    # Stable de-duplication for the same file/line/rule.
    unique: dict[tuple[str, int, str], dict[str, Any]] = {}
    for row in candidates:
        key = (row["file"], int(row["line"]), row["rule"])
        unique.setdefault(key, row)
    return list(unique.values())


def validate_prediction(row: dict[str, str], source: str, tree: ast.AST | None,
                        comments: set[int]) -> tuple[str, str]:
    try:
        line = int(row.get("line", "0"))
    except (TypeError, ValueError):
        return "INVALID_LINE", "Prediction line is not an integer"

    if line in comments:
        return "REJECT_COMMENT_ONLY", "Reported line is a full-line comment; it is not executable code"

    if tree is None:
        return "NEEDS_MANUAL_REVIEW_PARSE_ERROR", "AST parsing failed; syntactic validation unavailable"

    title = (row.get("title") or "").lower()
    calls_on_line = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                     and getattr(n, "lineno", -1) <= line <= getattr(n, "end_lineno", -1)]

    if "sensitive data in logs" in title:
        matched = [n for n in calls_on_line if isinstance(n, ast.Call) and sensitive_output_call(n)]
        if matched:
            return "SUPPORTED_SENSITIVE_VALUE_OUTPUT", "Executable output call includes a credential-like variable"
        return "REJECT_NO_SENSITIVE_VARIABLE", "Matched text does not pass a credential-like variable to print/logging"

    if "shell enabled in subprocess" in title:
        matched = [n for n in calls_on_line if isinstance(n, ast.Call)
                   and dotted_name(n.func) in {"subprocess.Popen", "Popen", "subprocess.run", "run"}
                   and any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                           for kw in n.keywords)]
        if matched:
            return "SUPPORTED_SHELL_CALL", "Executable subprocess call has shell=True"
        return "NEEDS_MANUAL_REVIEW", "No matching executable shell=True call spans this reported line"

    if "use of eval()" in title:
        matched = [n for n in calls_on_line if isinstance(n, ast.Call)
                   and dotted_name(n.func).split(".")[-1] == "eval"]
        if matched:
            api = dotted_name(matched[0].func)
            if api.endswith("ImageMath.eval"):
                return "SUPPORTED_PIL_IMAGEMATH_EVAL", "Call is PIL.ImageMath.eval, not the Python built-in eval"
            if api == "eval":
                return "SUPPORTED_BUILTIN_EVAL", "Executable Python built-in eval call found"
            return "NEEDS_MANUAL_REVIEW_API", f"Qualified eval API requires API-specific review: {api}"
        return "REJECT_NO_EXECUTABLE_EVAL", "No executable eval call covers the reported line"

    return "NEEDS_MANUAL_REVIEW", "No specialised AST validation rule for this finding type"


def main() -> int:
    for path in (INDEX_PATH, PREDICTIONS_PATH):
        if not path.exists():
            print(f"ERROR: required file not found: {path}")
            return 2

    with INDEX_PATH.open(encoding="utf-8-sig", newline="") as f:
        index_rows = list(csv.DictReader(f))
    index = {
        norm_path(r["source_path"]): r for r in index_rows
        if r["split"] == "development" and r["status"] == "downloaded"
    }

    with PREDICTIONS_PATH.open(encoding="utf-8-sig", newline="") as f:
        predictions = list(csv.DictReader(f))

    audit: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    file_cache: dict[str, tuple[str, ast.AST | None, set[int], set[str], str]] = {}
    parse_errors: list[dict[str, str]] = []

    # Parse every downloaded development Python source file, not only files that
    # already received a regex prediction. This allows AST rules to add new candidates.
    unique_entries = {r["source_path"]: r for r in index.values()
                      if r["file"].lower().endswith(".py")}
    for entry in unique_entries.values():
        source_file = SOURCE_ROOT / entry["source_path"]
        cache_key = str(source_file)
        try:
            source = source_file.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            file_cache[cache_key] = ("", None, set(), set(), str(exc))
            parse_errors.append({"file": entry["file"], "error": f"ReadError: {exc}"})
            continue
        comments = comment_only_lines(source)
        try:
            tree = ast.parse(source, filename=str(source_file))
            tainted = build_tainted_names(tree)
            file_cache[cache_key] = (source, tree, comments, tainted, "")
            candidates.extend(collect_ast_candidates(
                tree, tainted, source, entry["repo_id"], entry["commit_sha"], entry["file"]
            ))
        except SyntaxError as exc:
            error = f"SyntaxError line {exc.lineno}: {exc.msg}"
            file_cache[cache_key] = (source, None, comments, set(), error)
            parse_errors.append({"file": entry["file"], "error": error})

    for row in predictions:
        key = (row.get("repo_id", ""), row.get("commit_sha", ""), norm_path(row.get("file", "")))
        entry = next((r for r in index.values()
                      if r["repo_id"] == key[0] and r["commit_sha"] == key[1]
                      and norm_path(r["file"]) == key[2]), None)
        if entry is None:
            audit.append({**row, "evidence_status": "MISSING_SOURCE_INDEX", "evidence_reason": "No matching source index entry"})
            continue

        source_file = SOURCE_ROOT / entry["source_path"]
        cache_key = str(source_file)
        source, tree, comments, _tainted, parse_error = file_cache.get(
            cache_key, ("", None, set(), set(), "Source file was not parsed")
        )
        status, reason = validate_prediction(row, source, tree, comments)
        out = dict(row)
        out["evidence_status"] = status
        out["evidence_reason"] = reason if not parse_error else f"{reason}; {parse_error}"
        audit.append(out)

    # Deduplicate candidates across prediction rows / repeated AST walks.
    candidate_unique: dict[tuple[str, str, str, int, str], dict[str, Any]] = {}
    for item in candidates:
        k = (item["repo_id"], item["commit_sha"], norm_path(item["file"]), int(item["line"]), item["rule"])
        candidate_unique.setdefault(k, item)
    candidates = list(candidate_unique.values())

    with OUT_AUDIT.open("w", encoding="utf-8-sig", newline="") as f:
        fields = list(dict.fromkeys(k for r in audit for k in r.keys()))
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader(); writer.writerows(audit)

    candidate_fields = ["repo_id", "commit_sha", "file", "line", "end_line", "rule",
                        "category", "severity", "evidence", "status", "limitation"]
    with OUT_CANDIDATES.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=candidate_fields)
        writer.writeheader(); writer.writerows(candidates)

    counts = Counter(r["evidence_status"] for r in audit)
    candidate_counts = Counter(r["rule"] for r in candidates)
    summary = {
        "split": "development",
        "prediction_rows_reviewed": len(audit),
        "evidence_status_counts": dict(sorted(counts.items())),
        "source_python_files_indexed": len(unique_entries),
        "source_python_files_with_ast_errors": len(parse_errors),
        "ast_parse_errors": parse_errors,
        "ast_candidate_count": len(candidates),
        "ast_candidate_rule_counts": dict(sorted(candidate_counts.items())),
        "method": "Python tokenize + AST + limited name-based request-input propagation",
        "limitations": [
            "This is triage, not proof of exploitability or a manual security audit.",
            "Name-based taint propagation is intraprocedural and does not model aliases, interprocedural flow, sanitizers, or framework semantics comprehensively.",
            "Pillow runtime dependency/version is not resolved by this script.",
            "AST parse failures are retained for manual review; original source files are never modified.",
            "Ground-truth labels/descriptions are not read by this validator."
        ],
        "outputs": {
            "audit_csv": str(OUT_AUDIT),
            "ast_candidates_csv": str(OUT_CANDIDATES),
        },
    }
    OUT_SUMMARY.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("=== Custom-analyzer evidence validation ===")
    print("Prediction rows reviewed:", len(audit))
    print("Evidence statuses:")
    for name, count in sorted(counts.items()):
        print(f"  {name}: {count}")
    print("\nDevelopment Python files indexed:", len(unique_entries))
    print("Files with AST parse errors:", len(parse_errors))
    print("\nAdditional AST candidates:", len(candidates))
    for name, count in sorted(candidate_counts.items()):
        print(f"  {name}: {count}")
    print("\nFiles written:")
    print("  Audit:", OUT_AUDIT)
    print("  AST candidates:", OUT_CANDIDATES)
    print("  Summary:", OUT_SUMMARY)
    print("\nNo application code was executed and no source or ground-truth files were modified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
