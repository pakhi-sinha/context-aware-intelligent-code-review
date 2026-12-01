# Phase 2 Experimental Evaluation

Results are subset-scoped to annotated source files at pinned commits, not full repository checkouts.
Ground truth was loaded only after source-unit analysis completed. No source application was executed.
Metrics are location-only with exact-location deduplication and one-to-one ±10-line matching; they do not prove vulnerability type or exploitability.
Strict CWE metrics are omitted because no cross-detector CWE mapping was established.

## Development

Indexed repositories: 40; Python units scanned: 296; failures: 7; skipped: 59.

| Detector | Predictions | TP | FP | FN | Precision | Recall | F1 | Trap-hit rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline_pattern_rules | 89 | 80 | 9 | 1105 | 0.8989 | 0.0675 | 0.1256 | 0.0301 |
| bandit | 355 | 269 | 86 | 916 | 0.7577 | 0.2270 | 0.3494 | 0.0482 |
| ast_context | 71 | 70 | 1 | 1115 | 0.9859 | 0.0591 | 0.1115 | 0.0060 |
| combined | 367 | 272 | 95 | 913 | 0.7411 | 0.2295 | 0.3505 | 0.0602 |

## Validation

Indexed repositories: 13; Python units scanned: 92; failures: 3; skipped: 12.

| Detector | Predictions | TP | FP | FN | Precision | Recall | F1 | Trap-hit rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline_pattern_rules | 19 | 19 | 0 | 314 | 1.0000 | 0.0571 | 0.1080 | 0.0000 |
| bandit | 91 | 77 | 14 | 256 | 0.8462 | 0.2312 | 0.3632 | 0.0000 |
| ast_context | 19 | 19 | 0 | 314 | 1.0000 | 0.0571 | 0.1080 | 0.0000 |
| combined | 96 | 80 | 16 | 253 | 0.8333 | 0.2402 | 0.3730 | 0.0000 |

## Test

Indexed repositories: 13; Python units scanned: 80; failures: 0; skipped: 9.

| Detector | Predictions | TP | FP | FN | Precision | Recall | F1 | Trap-hit rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline_pattern_rules | 22 | 21 | 1 | 290 | 0.9545 | 0.0675 | 0.1261 | 0.0000 |
| bandit | 103 | 82 | 21 | 229 | 0.7961 | 0.2637 | 0.3961 | 0.0444 |
| ast_context | 16 | 16 | 0 | 295 | 1.0000 | 0.0514 | 0.0979 | 0.0000 |
| combined | 106 | 85 | 21 | 226 | 0.8019 | 0.2733 | 0.4077 | 0.0444 |

## Assessment and remediation

Per-split JSON includes evidence-grade counts, validator status and grade counts, policy outcomes, remediation proposal statuses, and patch-validation statuses (including NOT_RUN). A patch syntax-validation status is only a syntactic/applicability check; it is not evidence that a vulnerability was fixed.

## Reproduction

Run `python phase2_evaluation/run_evaluation.py --split all`. JSON and CSV files are emitted under `phase2_evaluation/results/`; detector outputs receive source text only. Environment metadata, including Python/platform and Bandit version, is recorded in `aggregate_metrics.json`.

## Limitations

Bandit availability/timeouts, parse errors, unreadable/missing source, and skipped non-Python files are retained per split. Annotations are not guaranteed exhaustive. The Phase 2 source corpus is file-level and Python-oriented; results are not repository-complete. Patch syntax validation is reported as proposal validation only and is not counted as a confirmed security fix.
