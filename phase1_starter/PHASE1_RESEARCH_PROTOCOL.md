# Phase 1 — Research Design and Benchmark Preparation

**Project:** Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System  
**Current implementation:** Phase 0 Streamlit prototype (local Python pattern rules + optional Bandit)  
**Protocol status:** Initial pilot protocol; freeze revisions before the held-out test run.

## 1. Purpose and scope

Phase 1 turns the current proof of concept into an evaluable research project. It defines the research questions, benchmark, annotation format, comparison modes, metrics and reproducibility rules before the main experiments.

The first evaluation is deliberately limited to **Python security-finding detection and source-location evidence**. It does not establish general code-review quality across all languages or all types of software defects.

## 2. Dataset selection

### Selected dataset

Use **RealVuln v2.1.0**, dataset ID `Kolega-Dev/RealVuln-v2`, pinned to revision `v2.1.0`.

- 66 Python repositories.
- 2,182 human-reviewed entries: 1,902 vulnerability entries and 280 false-positive traps.
- Labels include vulnerability status, CWE information, file path, source-line range, severity and rationale.
- The repository metadata includes repository URLs and pinned commit identifiers.
- Dataset release licence: Apache-2.0.

**Why it fits:** the current prototype is Python-focused and security-oriented. The dataset contains Python code, human-reviewed labels, benign/false-positive traps and source locations, which are useful for evaluating detection and evidence localisation.

**Scope limitation:** this is a vulnerability-scanning benchmark built around intentionally vulnerable applications. It is not a full benchmark of real-world pull-request review quality. The report must state this limitation and avoid claiming that results generalise to every code-review task.

### Data-use rules

1. Pin the dataset to `v2.1.0`; do not use a moving `main` revision for the final experiment.
2. Use the `findings` and `repos` subsets only for labels and repository metadata.
3. Do **not** load or use the dataset's `scan_results` subset as model input or ground truth for our own scoring. It contains other scanner outputs and would risk circular evaluation.
4. Obtain repository source at the recorded pinned commit. Do not run target applications. Static analysis reads source; it does not require executing untrusted repository code.
5. Do not pass ground-truth descriptions, labels, CWE labels, or vulnerable line numbers to an LLM being evaluated. Those fields are reserved for scoring.
6. Preserve the dataset's licence and attribution. Check the original repository's licence before redistributing any source snapshot.

## 3. Repository-level data split

Create a deterministic split using seed `20261126`, grouped by `repo_id` and stratified by the dataset's `authorship` field where available:

- 60% development split: prompt/rule development and debugging.
- 20% validation split: threshold selection and protocol checks.
- 20% held-out test split: final evaluation only, after prompts, rules and thresholds are frozen.

No repository may appear in more than one split. With the 26 human-authored and 40 LLM-generated repositories in v2, the intended counts are approximately:

| Authorship | Development | Validation | Test | Total |
|---|---:|---:|---:|---:|
| Human-authored | 16 | 5 | 5 | 26 |
| LLM-generated | 24 | 8 | 8 | 40 |
| **Total** | **40** | **13** | **13** | **66** |

The preparation script writes the actual split assignments. Inspect the generated manifest before using it. If the dataset's metadata fields differ from expectations, stop and resolve the schema rather than silently creating an incorrect split.

## 4. Ground-truth and prediction schemas

### Ground-truth fields to retain

`finding_id`, `repo_id`, `repo_url`, `commit_sha`, `authorship`, `is_vulnerable`, `primary_cwe`, `acceptable_cwes`, `file`, `start_line`, `end_line`, `severity`, `expected_category`, `description`, `source`, `manually_verified`, `split`.

The description and labels are ground truth. They must not be included in the system prompt or input given to a model under evaluation.

### Prediction schema

Every system variant should emit one JSON object per finding with these fields:

```json
{
  "prediction_id": "unique-id",
  "system_variant": "B0|B1|B2|B3|B4",
  "repo_id": "repository-id",
  "file": "relative/path.py",
  "start_line": 10,
  "end_line": 10,
  "cwe_candidates": ["CWE-78"],
  "severity": "high|medium|low|critical|unknown",
  "evidence": "short source excerpt supporting the claim",
  "explanation": "why the code may be vulnerable",
  "recommendation": "suggested next step",
  "source_engine": "local_rules|bandit|llm|hybrid",
  "abstained": false,
  "model_id": null,
  "prompt_version": null
}
```

Do not populate fields with invented values. A model that cannot support a finding should be allowed to abstain or return no finding.

## 5. Research questions

- **RQ1:** Does evidence validation reduce unsupported code-review findings compared with ordinary hybrid review?
- **RQ2:** What effect does evidence validation have on recall and source-line localisation accuracy?
- **RQ3:** Does calibrated abstention improve precision at a useful level of review coverage?
- **RQ4:** Does isolated test-based validation improve the reliability of candidate fixes?

These are hypotheses to test, not established results.

## 6. Baselines and system variants

Run all variants on the same held-out repositories and the same pinned source commits.

| ID | Variant | Input and behaviour |
|---|---|---|
| B0 | Static only | Existing local regex rules plus optional Bandit. Preserve source-engine attribution. |
| B1 | LLM only | LLM sees the target code unit without extra repository context. Do not provide labels or ground-truth line locations. |
| B2 | Contextual LLM | Same model/task as B1, but add bounded surrounding code (for example, enclosing function/class and a documented line window). Do not provide ground truth. |
| B3 | Ordinary hybrid | Combine B0 and B2 findings using only basic, documented deduplication. No evidence-validation or abstention layer. |
| B4 | Hybrid + evidence validation | B3 plus mechanical source-location/evidence checks, duplicate/conflict handling and an explicit uncertain/abstain outcome. |

Keep model version, prompt, temperature, context window, tool versions and execution settings fixed across runs. If a particular baseline cannot be completed, report it as unavailable; do not substitute an unlabelled result.

## 7. Category mapping and eligibility

The current local rules are not equivalent to a complete CWE taxonomy. Before scoring, maintain an explicit, reviewed mapping from each supported local rule or Bandit test ID to one or more relevant CWE identifiers.

Initial candidate mappings for review:

- `eval()` pattern → CWE-95 (eval injection), where the context supports that classification.
- `exec()` pattern → CWE-94 (code injection), subject to context.
- unsafe pickle loading → CWE-502 (deserialization of untrusted data).
- `os.system()` / shell-enabled subprocess → CWE-78 (OS command injection), where user-controlled command input is involved.
- SQL f-string rule → CWE-89 (SQL injection).
- hard-coded credential rule → CWE-798 (hard-coded credentials).

These are candidate mappings, not automatic ground truth. Confirm each mapping against the exact rule and benchmark annotation. Do not force reliability/style findings (such as bare `except`) into vulnerability metrics if there is no defensible CWE mapping. Report them separately as qualitative findings or exclude them from this security benchmark score.

## 8. Matching and scoring protocol

Use the benchmark's documented matching concept: match on **file path + compatible CWE + source-line proximity**, using the dataset's published ±10-line tolerance. Each ground-truth positive and each prediction can be matched at most once. Preserve unmatched predictions and unmatched positives for error analysis.

- **TP:** prediction matched to a vulnerable ground-truth entry.
- **FP:** prediction not matched to a vulnerable ground-truth entry, including a prediction that flags a false-positive trap.
- **FN:** vulnerable ground-truth entry with no matched prediction.
- **TN:** correctly unflagged false-positive-trap entry (report separately if the chosen scoring implementation supports it).

Metrics:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2 × Precision × Recall / (Precision + Recall)
- Unsupported-finding rate = unsupported predictions / all predictions (state the exact operational definition used).
- Duplicate rate = redundant predictions / all predictions (define duplicates using same file, compatible weakness/category and overlapping or near-identical location).
- Localisation: report exact-line match rate and the benchmark's tolerant ±10-line match rate separately.
- Coverage = cases with a non-abstained output / all evaluated cases.
- For abstention, report precision and recall alongside coverage; a model must not improve precision merely by abstaining on almost everything.
- For Phase 4, report patch application rate, tests passed, regression outcomes and security-check outcomes. These metrics do not apply until fix validation is implemented.

If a denominator is zero, report the metric as `N/A`, not zero.

## 9. Annotation and review guidelines

The RealVuln labels are the initial benchmark ground truth. For any additional examples collected manually:

1. Record repository and pinned commit, file path and exact line range.
2. Record whether the code is vulnerable, the weakness/CWE, severity and a concise rationale.
3. Record the exact source evidence supporting the label.
4. Add a benign/false-positive-trap example where appropriate.
5. Have a second reviewer inspect a subset if possible; record disagreements and how they were resolved.
6. Do not use model outputs as ground truth.
7. Do not alter held-out test labels after viewing model results; if a label error is discovered, document the correction and version the protocol.

## 10. Reproducibility checklist

Record for every run:

- Dataset ID and exact revision (`v2.1.0`).
- Repository IDs, source URLs and pinned commit SHAs.
- Split seed and repository-level split manifest.
- Local rule version / Git commit.
- Bandit version and configuration.
- LLM provider, exact model identifier, prompt version, temperature and date (if used).
- Context construction rules and maximum context window.
- Raw predictions, normalised predictions, match outcomes and run logs.
- API errors, timeouts, skipped repositories and costs where applicable.

Do not expose private project source, API keys or confidential code to external model providers without permission.

## 11. Immediate Phase 1 completion criteria

Phase 1 is complete when:

- [ ] The dataset revision is downloaded and its licence recorded.
- [ ] The repository and label schema has been inspected.
- [ ] A deterministic repository-level split is generated and reviewed.
- [ ] A prediction JSON schema is fixed.
- [ ] The local-rule/Bandit-to-CWE mapping is reviewed.
- [ ] B0–B4 inputs and behaviours are documented.
- [ ] Metric definitions and matching rules are frozen.
- [ ] A small development smoke test can be reproduced.

Only then should the main Phase 2 integration and held-out experiment proceed.

## References / dataset source

- RealVuln v2 dataset card: https://huggingface.co/datasets/Kolega-Dev/RealVuln-v2
- RealVuln benchmark repository: https://github.com/kolega-ai/Real-Vuln-Benchmark
- RealVuln methodology: https://realvuln.com/methodology.html
- Paper: John Pellew and Faizan Raza, *RealVuln: Benchmarking Rule-Based, General-Purpose LLM, and Security-Specialized Scanners on Real-World Code*, arXiv:2604.13764.

**Important:** this protocol is a practical pilot design. Any change to dataset, split, mappings, prompts or metrics must be documented before the final test run.
