# Phase 3 — B3 vs B4 Evaluation

B3 follows the project plan: ordinary hybrid, static-analyzer plus LLM findings with basic deduplication. B4 follows the plan: B3 plus source-grounding/location checks and uncertainty handling. The B4 implementation uses the existing deterministic evidence validator and policy abstention; B3 and B4 share one detector-output pass per source unit. Only recognized, SUPPORTED, STRONG evidence with a REPORT recommendation becomes HUMAN_REVIEW; this existing policy gate is stricter than location correspondence alone and is not tuned for F1.

Ground-truth labels are opened only after the split's detector and assessment calls finish. They are passed only to the evaluation matcher. The Phase 1 exact-location deduplication and one-to-one ±10-line matcher are reused. No CWE/category equivalence is inferred.

Coverage is the proportion of basic-deduplicated candidate locations with a non-abstaining decision (REPORT or REJECT); ABSTAIN and CONFLICT_REVIEW contribute to abstention rate. Selective precision/risk and prediction metrics use HUMAN_REVIEW locations only. Stage failures are reported separately, and missing LLM outputs do not count as policy abstentions or enter the candidate denominator. These are triage metrics, not probabilities.

| Split | Condition | N predictions | Precision | Recall | F1 | Coverage | Abstention | Selective precision | Selective risk | Trap hits | Conflicts | Failures |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| development | B3 | 18 | 0.9444 | 0.0143 | 0.0283 | 1.0000 | 0.0000 | 0.9444 | 0.0556 | 0 | 8 | 2 |
| development | B4 | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | — | — | 0 | 8 | 2 |

## Reproduction

Set `OPENAI_API_KEY` in the environment or `.streamlit/secrets.toml`; optionally configure `PHASE2_LLM_MODEL` and `PHASE2_LLM_API_URL`. This sends the public benchmark source snippets to the configured provider. Run `python phase3_evaluation/evaluate_b3_b4.py --split all`. The script pins repository commit identities from the existing source index, writes per-split JSON and comparison JSON/CSV, and never executes source applications.

## Limitations

Report incomplete or failed source units and detector/validation/policy stage failures alongside all scores. Unscanned annotated positives remain false negatives. LLM generations can vary by provider/model even at temperature zero; detector-output hashes are saved to identify the shared candidates. Validation outcomes and policy decisions are deterministic given those candidate outputs. No tuning is performed on validation or test data; any policy changes must use development data only.
