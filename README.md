# Context-Aware Code Review Prototype — button/feedback fix

## Files
- `app.py`: Streamlit interface. This is the main file for Streamlit Community Cloud.
- `analyzer.py`: rule-based analysis functions.
- `test_app.py`: automated unit tests (run separately; not a Streamlit entry point).
- `requirements.txt`: dependencies.

## Run locally
```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

## Run tests
```bash
python -m unittest -v test_app.py
```

The interface now uses a Streamlit form submit button, shows an explicit success message even when no rules match, and displays a readable error if analysis raises an exception. `analyzer.py` is separated from Streamlit so tests can run without importing the UI framework.

## Limitations
This is a rule-based prototype. Pattern matching can miss issues and report false positives. Context reminders are keyword-based. Fix suggestions are illustrative only; no fix is applied or tested. No LLM, full static-analysis engine, Java analysis, GitHub integration, or sandboxed validation is implemented.
