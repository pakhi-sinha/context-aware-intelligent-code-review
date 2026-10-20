# Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System

## Run locally
1. Use Python 3.10 or later.
2. Install dependencies: `pip install -r requirements.txt`
3. Launch: `streamlit run app.py`

## Run regression tests
`python -m unittest -v test_app.py`

Tests cover SQL f-string detection (including a query assigned before `conn.execute`), `os.system`, language gating, empty input, and explicit context limitations.

## Capabilities
- Streamlit code/context input
- Transparent Python pattern rules
- Evidence snippets, line numbers, severity, recommendations, and illustrative fix ideas
- Keyword-triggered context reminders
- JSON report export

## Limitations
This is a rule-based prototype, not a completed research system. Regex rules can miss vulnerabilities and flag safe code. Context reminders are not deep semantic analysis. Fixes are not applied or tested. No external LLM, Bandit/Semgrep, GitHub PR integration, Java analyzer, or sandboxed validation is connected.

## Roadmap
Define research questions, dataset, baselines, metrics, and threat model; integrate a real analyzer and LLM; evaluate evidence validation and abstention; validate candidate patches in a disposable environment; then consider GitHub integration.
Do not report planned components as implemented or claim evaluation results until experiments have actually been run.
