# Phase 1 Research Report

## Project
**Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System**

## 1. Phase 1 objective

Phase 1 established a reproducible research dataset, retrieved the exact source revisions referenced by its annotations, checked source-to-annotation line mapping, and measured initial static-analysis baselines. It also prototyped evidence-triage checks to identify limitations in purely pattern-based findings.

This phase is a research-preparation and baseline stage. It does not claim that the proposed contextual system has already been implemented or that the observed results establish its effectiveness.

## 2. Dataset and split design

- Dataset: `Kolega-Dev/RealVuln-v2`, revision `v2.1.0`.
- Split seed: `20261126`.
- Split method recorded by the preparation script: repository-level, stratified by authorship, 60/20/20.
- Repositories: 66 total; 40 development, 13 validation, 13 test.
- Finding records: 2,182 total.
- Source retrieval: 548 unique annotated source-file references across 66 repository revisions.
- Retrieved files: 548; failed/missing files: 0.

| Split | Repositories | Finding rows | Vulnerable rows | False-positive traps |
|---|---:|---:|---:|---:|
| Development | 40 | 1,421 | 1,239 | 182 |
| Validation | 13 | 395 | 344 | 51 |
| Test | 13 | 366 | 319 | 47 |

The source downloader retrieved only files referenced by annotations, not every file in each repository. Consequently, all reported scanner results are **annotated-source-file-subset results**, not full-repository scans or official full-repository benchmark scores.

## 3. Source integrity checks

The source retrieval report records 548 downloaded files, zero cached files on the initial retrieval run, and zero missing/failed files. The source index records split, repository ID, repository URL, commit SHA, relative source path and retrieval status; it intentionally omits labels, CWE values, severities and descriptions.

The source validation run checked all 2,182 finding records:

- 548 unique source-index entries and 548 readable unique source files.
- 2,182 valid recorded line ranges.
- Zero out-of-range line references.
- Zero invalid line metadata.
- Zero missing index entries or source files.
- Zero other source/index errors.

This verifies retrieval and line-bound integrity only. It does not independently verify the truth of every vulnerability annotation or the completeness of the benchmark labels.

## 4. Common evaluation scope

The custom analyzer only analyzes Python. For the common comparison, the development ground truth was filtered to Python files:

- 1,351 Python finding records.
- 1,185 vulnerable records.
- 166 false-positive-trap records.
- 296 indexed Python source files analyzed by the custom analyzer.

The original custom analyzer (`analyzer.py`) was not modified. Its baseline was run with an empty context string; keyword-based context reminders were not included in security scoring.

### 4.1 Bandit strict-CWE baseline

- Tool: Bandit 1.9.4, Python 3.14.6.
- Raw findings: 365.
- Matching: normalized source file, accepted CWE, and line tolerance of ±10; one-to-one matching.
- TP: 163; FP: 202; FN: 1,022; TN/traps not flagged: 164.
- Precision: 0.4466.
- Recall: 0.1376.
- F1: 0.2103.
- F2: 0.1596.
- F3: 0.1478.
- Trap hit rate: 2/166 = 1.20% based on the strict-CWE audit's `FP_TRAP` status.

Audit breakdown of the 365 raw findings: 163 TP, 44 unmatched FP, 133 CWE-mismatch FP, 23 duplicate-match FP and 2 FP-trap hits. One Python source file (`vulnerable-tornado-app/.../server.py`) could not be parsed by Bandit because it contains Python 2 print-statement syntax at line 53. Fourteen vulnerable ground-truth records are associated with that file; they remain missed in the end-to-end result. The source was not converted or modified.

### 4.2 Existing custom analyzer baseline

- Scope: Python development files; 296/296 files analyzed.
- Raw security predictions scored: 90.
- Non-security reliability advisories excluded: 47.
- Matching: same repository, commit and file; line tolerance ±10; study-defined accepted-category crosswalk; one-to-one maximum-cardinality matching.
- TP: 80; FP: 10; FN: 1,105; TN/traps not flagged: 164.
- Precision: 0.8889.
- Recall: 0.0675.
- F1: 0.1255.
- F2: 0.0828.
- Benchmark FP/(FP+TN): 0.0575.
- Trap hit rate: 2/166 = 1.20%.

The study-defined category crosswalk used was:

| Custom finding category | Accepted expected categories |
|---|---|
| Dynamic execution | injection |
| Unsafe deserialization | injection |
| Command injection | injection |
| SQL injection | injection |
| Secret handling | auth, data_exposure, session_config |
| Cryptography | auth, data_exposure, other |

This broad crosswalk is not a CWE equivalence and should be reported transparently. The custom score is therefore a native, crosswalk-based result and should not be directly compared to Bandit's strict-CWE score as though the matching conditions were identical.

### 4.3 Corrected common location-only comparison

To provide a shared head-to-head comparison, a second protocol ignores CWE/category agreement and measures only whether a prediction localizes to a ground-truth record in the same repository revision and file within ±10 lines. One-to-one maximum-cardinality matching is used. Exact duplicate predictions at the same `(repo_id, commit_sha, file, line)` are collapsed uniformly for each system before scoring.

| Metric | Bandit | Custom analyzer | Combined exact-location union |
|---|---:|---:|---:|
| Raw predictions | 365 | 90 | — |
| Exact duplicates collapsed | 10 | 1 | — |
| Unique predictions | 355 | 89 | 365 |
| TP | 269 | 80 | 272 |
| FP | 86 | 9 | 93 |
| FN | 916 | 1,105 | 913 |
| TN/traps not flagged | 158 | 161 | 156 |
| Precision | 0.7577 | 0.8989 | 0.7452 |
| Recall | 0.2270 | 0.0675 | 0.2295 |
| F1 | 0.3494 | 0.1256 | 0.3510 |
| F2 | 0.2640 | 0.0828 | 0.2664 |
| F3 | 0.2441 | 0.0744 | 0.2466 |
| Trap rows flagged | 8/166 | 5/166 | 10/166 |
| Trap hit rate | 0.0482 | 0.0301 | 0.0602 |

The custom analyzer had 89 unique source locations; 79 were also reported by Bandit, and 10 were custom-only. The union contains 365 unique locations. Relative to deduplicated Bandit, the combined system's location-only F1 increases from 0.3494 to 0.3510 (about 0.16 percentage points), while trap hits increase from 8 to 10.

These are **localization-only** metrics. They do not establish that a finding's CWE, vulnerability class, exploitability or remediation is correct. The combined union is a simple exact-location union, not semantic finding deduplication or conflict resolution. The modest improvement does not demonstrate a major benefit from simple scanner combination.

## 5. Evidence-validation prototype

An initial development-only evidence validator reviewed the 90 custom-analyzer predictions using tokenization, AST inspection and limited intraprocedural, name-based request-input propagation.

| Evidence status | Count |
|---|---:|
| NEEDS_MANUAL_REVIEW | 60 |
| REJECT_COMMENT_ONLY | 2 |
| REJECT_NO_SENSITIVE_VARIABLE | 2 |
| SUPPORTED_BUILTIN_EVAL | 18 |
| SUPPORTED_PIL_IMAGEMATH_EVAL | 1 |
| SUPPORTED_SENSITIVE_VALUE_OUTPUT | 5 |
| SUPPORTED_SHELL_CALL | 2 |

The prototype also emitted nine additional AST candidate records:

- 6 sensitive-value-output candidates.
- 2 subprocess shell-true/request-input candidates.
- 1 PIL ImageMath eval/request-input candidate.

Inspection found substantial overlap with Bandit or the original custom analyzer. One candidate at `pygoat/introduction/views.py:314` was a new location outside the benchmark's ±10-line annotation coverage. It shows request-derived `passwd` printed to output, but there is no nearby ground-truth record. It is retained as an **unlabelled manual-review candidate**, not counted as TP or FP, and must not be added to the benchmark labels without an independent annotation process.

A custom-only location triage also exposed important examples:

- An active `subprocess.Popen(..., shell=True)` command at `pygoat/introduction/views.py:430–434`; the original regex matched a commented-out `check_output` line immediately above it.
- `PIL.ImageMath.eval()` at line 588 receives a request-derived expression. This is distinct from Python's built-in `eval`; its dependency/runtime version was not resolved by the validator.
- Credential/token output candidates, commented-out statements, and harmless text containing the word `password` demonstrate why context is needed.

The evidence validator is triage, not proof of exploitability. It does not comprehensively model aliases, interprocedural flow, sanitizers, framework semantics, logging access/retention, or runtime dependencies. One Python 2 syntax file failed Python 3 AST parsing. No application code was executed and source files were not modified.

## 6. Key findings and interpretation

1. The retrieved source and annotation line references are internally consistent for all 2,182 records.
2. The existing custom analyzer has high precision but very low recall under its study-defined crosswalk, reflecting its intentionally narrow regex rules.
3. Bandit has broader coverage but produces many unmatched/CWE-mismatched predictions under strict scoring.
4. The common location-only evaluation suggests that a simple union adds only a modest amount of localization coverage and flags more safe traps.
5. AST and token-based checks can reject obvious comment-only matches and detect some source-to-sink patterns, but 60 of 90 original predictions remain in manual-review status.
6. At least one plausible credential-output issue is outside the current annotation coverage, showing that benchmark labels may not be exhaustive.

No precision, recall or F1 claim is made for the proposed Phase 2 contextual engine; it has not yet been built or evaluated.

## 7. Limitations

- Only annotated source-file references were retrieved and scanned, not complete repository checkouts.
- One Python 2 file was not parsed by Python 3 Bandit/AST tooling.
- Ground-truth labels may not exhaustively annotate every issue in a file; unlabelled candidates cannot be assigned benchmark TP/FP status.
- The custom category crosswalk is study-defined and broad; it is not a CWE equivalence.
- The common comparison is location-only and does not assess vulnerability-type correctness.
- AST request-input propagation is heuristic and intraprocedural; it is not a complete taint analysis.
- The validation and test labels have not been used for tuning or final evaluation. They must remain held out.
- No automated fixes, sandbox patch validation or regression testing have been implemented in this phase.

## 8. Reproducibility and artifacts

Key local artifacts (relative to `phase1_starter/phase1_data/`):

- `split_manifest.json`
- `retrieval_summary.json`
- `source_code/source_index.csv`
- `ground_truth_manifest.csv`
- `development.jsonl`, `validation.jsonl`, `test.jsonl`
- `bandit_development.json`
- `bandit_development_python_evaluation_summary.json`
- `bandit_development_python_match_audit.csv`
- `custom_analyzer_development_predictions.csv`
- `custom_analyzer_development_match_audit.csv`
- `custom_analyzer_development_evaluation_summary.json`
- `common_location_deduplicated_evaluation_summary.json`
- `common_location_deduplicated_evaluation_audit.csv`
- `custom_analyzer_evidence_validation_summary.json`
- `custom_analyzer_evidence_validation.csv`
- `custom_analyzer_ast_candidates.csv`

Recorded environment: Python 3.14.6; Bandit 1.9.4. The original project `analyzer.py` remains the baseline implementation and should be preserved unchanged.

## 9. Phase 1 exit decision

**Phase 1 research preparation and baseline experiments are complete**, subject to a final local artifact-integrity/freeze check. The authoritative common comparison is the uniformly deduplicated location-only result in Section 4.3. Native strict-CWE Bandit and native category-crosswalk custom-analyzer scores remain separate results in Sections 4.1 and 4.2.

Phase 2 may now proceed in a separate branch or worktree. Preserve the original analyzer, dataset, labels, split manifests and Phase 1 result files. Use development for implementation/debugging, validation for design/tuning, and test only for the final held-out evaluation. Do not feed ground-truth labels/descriptions to systems under evaluation.
