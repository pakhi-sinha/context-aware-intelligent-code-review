# Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System

## What this is
A Phase 0 proof-of-concept interface demonstrating the intended user journey: enter code and change context, run transparent Python pattern checks, inspect evidence-linked findings, read recommendations, and export a JSON report.

## Run locally
1. Install Python 3.10 or later.
2. Open a terminal in this folder.
3. Run `pip install -r requirements.txt`.
4. Run `streamlit run app.py`.
5. Paste Python code, describe the module/change context, then select **Analyze code**.

## What it currently demonstrates
- Streamlit UI for code and context input.
- Selected regex/pattern checks for common Python security/reliability concerns.
- Evidence snippet and approximate line number for each match.
- Severity, explanation, recommendation, and an illustrative fix idea.
- Context-triggered review reminders.
- JSON report export.
- A visible phase roadmap for future work.

## Important limitations
This is a prototype to communicate the idea and proposed workflow, not the completed research system. It is not a full security scanner. Pattern matching can produce false positives and false negatives. Context currently generates reminders; it does not perform deep semantic reasoning. Suggested fixes are not automatically applied, tested, or guaranteed correct. There is no LLM, Semgrep/Bandit integration, GitHub PR integration, Java analysis, or sandboxed execution yet.

## Research roadmap
1. **Phase 0 — Concept demonstration:** this working UI and transparent rule checks.
2. **Phase 1 — Research design:** finalize questions, dataset, baselines, metrics, and threat model.
3. **Phase 2 — Hybrid review engine:** static analyzer + context-aware LLM, normalized findings.
4. **Phase 3 — Evidence validation (proposed differentiator):** verify location and supporting evidence, deduplicate conflicts, and abstain on weakly supported findings.
5. **Phase 4 — Candidate fix validation:** generate patches, apply only in a disposable environment, run tests/lint/security checks, report failures.
6. **Phase 5 — GitHub integration and evaluation:** PR workflow and controlled comparisons against baselines.

Do not describe planned components as implemented. Report results only after the experiments have actually been run.
