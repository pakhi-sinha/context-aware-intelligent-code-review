# B3 vs B4 evaluation

## Definitions

The project phase plan defines:

- **B3 — Ordinary hybrid:** combine static-analyzer and LLM findings with basic deduplication.
- **B4 — Hybrid + evidence validation:** B3 plus source-grounding/location checks and uncertainty handling.

This harness uses the Phase 2 custom, Bandit and AST detectors as the static-analysis side, plus the optional LLM reviewer. Both conditions are derived from one detector pass for each source unit. B3 uses the raw candidate set with the Phase 1 exact-location deduplication. B4 applies the existing `EvidenceValidator`, reconciliation, and `DecisionEngine`; it emits only `HUMAN_REVIEW` locations and separately counts rejection, abstention, and conflicts. No production detector or policy rules are changed for this evaluation.

### B4 operationalisation and outcome accounting

The policy gate is the existing Phase 2 policy, with no evaluation-specific threshold changes. A `HUMAN_REVIEW` finding means its supported construct warrants human assessment; it is the only policy outcome emitted as a B4 prediction. `CONFLICT_REVIEW` and `ABSTAIN` remain abstentions. `UNSUPPORTED_EVIDENCE` is retained as a rejected evidence claim, not as proof that the source is safe. At location level, any `HUMAN_REVIEW` yields `REPORT`; otherwise conflict yields `CONFLICT_REVIEW`, all-unsupported findings yield `UNSUPPORTED_EVIDENCE`, and incomplete/missing outcomes yield `ABSTAIN`. The machine-readable result retains each finding's policy outcome and the deduplicated location outcome.

Coverage uses the number of basic-deduplicated candidate locations as its denominator and counts `REPORT` and `UNSUPPORTED_EVIDENCE` (the policy engine's `REJECT`) as non-abstaining outcomes. Abstention rate counts `ABSTAIN` and `CONFLICT_REVIEW`. Precision/recall/F1 use emitted `HUMAN_REVIEW` locations as predictions; selective precision/risk use those same locations. Coverage is a policy-resolution measure, not detection coverage. Stage failures are recorded separately and never converted to policy abstentions. A missing LLM result is not an abstention and does not enter the candidate-location denominator; surviving findings from other detectors remain eligible, and unmatched annotated positives remain false negatives.

Non-AST findings receive `PARTIAL`/`INCONCLUSIVE` validation when the validator can confirm source identity, line range and excerpt correspondence but the adapter has not supplied AST evidence that independently verifies its rule-specific claim. This is an evidence limitation, not a negative vulnerability finding. The existing decision policy requires recognized rules and supported, strong evidence with a `REPORT` recommendation for `HUMAN_REVIEW`; consequently, many baseline, Bandit and LLM candidates remain abstained under this B4 operationalisation. That is a restrictive property of the selected policy, not a new B4-specific policy change, and should be considered when interpreting B4 against the broader definition of source grounding/location checks plus uncertainty handling.

Each evaluation writes a deterministic, label-free per-source JSONL ledger to `results/ledgers/<split>.jsonl`, including stage status, request attempts/retries, failures, checkpoint reuse, finding IDs, validation outcomes and policy reasons. Per-candidate B4 accounting is included in the split result. The ledger is built from scan outputs before ground-truth labels are read.

## Reproduction

For Gemini through the OpenAI-compatible endpoint, set `LLM_PROVIDER=gemini`, `GEMINI_API_KEY`, and `GEMINI_MODEL` in the process environment or Streamlit secrets. For Google-native Gemma, set `LLM_PROVIDER=google`, `GOOGLE_API_KEY` (or the backward-compatible `GEMINI_API_KEY` fallback), and optionally `GOOGLE_MODEL` (default `gemma-4-26b-a4b-it`; `gemma-4-31b-it` is also supported). The harness selects the same shared Phase 2 provider factory as the application. OpenAI-compatible configuration remains supported with `OPENAI_API_KEY`, `PHASE2_LLM_MODEL`, and `PHASE2_LLM_API_URL`. Preflight reports provider, model, and credential presence only; it never prints the key. An LLM request sends public benchmark source text to the configured HTTPS endpoint; do not run unless that data transfer and any provider charges are acceptable.

Evaluation requests are serialized through one shared transport, with at least six seconds between request starts (10 RPM). HTTP 429/503 responses honor `Retry-After` when bounded, otherwise use exponential delays; at most two retries are made. Successful source-unit results are checkpointed after each completed analysis under `phase3_evaluation/results/checkpoints/` and resumed only when source identity, provider/model and analysis-code fingerprint match. B3 and B4 share that single analysis result per source unit.

Checkpoint schema v2 requires an exact analysis-code fingerprint match for both cache-key lookup and identity fallback, plus matching source hash, detector-output digest, provider/model and completed stages. Older checkpoint records lacking that fingerprint remain preserved on disk but are not reused.

```powershell
$env:LLM_PROVIDER = "gemini"
$env:GEMINI_MODEL = "gemini-3.5-flash-lite"
# Set GEMINI_API_KEY securely in the process environment before this step.
python phase3_evaluation/evaluate_b3_b4.py --preflight --split all
python phase3_evaluation/evaluate_b3_b4.py --split development
python phase3_evaluation/evaluate_b3_b4.py --split validation
python phase3_evaluation/evaluate_b3_b4.py --split test
```

Run development first for any protocol adjustments. Do not change policy or matching rules based on validation/test outcomes. The test split is final held-out evaluation only. `--split all` is also available after the protocol is fixed.

Outputs go under `phase3_evaluation/results/`: one JSON file per split, aggregate JSON/CSV, and a concise Markdown comparison. Detector-output hashes document the shared B3/B4 candidates. Failures and skipped units are retained. Phase 1 exact-location deduplication and the one-to-one ±10-line matcher are reused. No CWE/category equivalence is inferred.

Ground-truth files are read by the evaluation layer only after all analysis calls for a split finish. Detector, validator, reconciliation, and policy components receive `SourceUnit` data only. Source applications are never executed.

## Metric interpretation and limitations

Coverage is the proportion of basic-deduplicated candidate locations receiving a non-abstain policy outcome (REPORT or REJECT). Abstention includes ABSTAIN and CONFLICT_REVIEW. Selective precision/risk are measured on HUMAN_REVIEW locations only. These are triage measures, not calibrated probabilities. A false positive means an unmatched location under the frozen annotations and matching protocol; annotations may be incomplete. LLM outputs can vary across calls and providers, so the recorded model and detector-output hashes are part of reproducibility evidence. Syntax checks or remediation status are not counted as confirmed fixes.

Without API credentials, the harness stops before source scanning and before reading labels. It does not substitute mocked LLM output for measured B3/B4 results.
