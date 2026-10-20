# Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System

## What is implemented in this version
- Streamlit UI for code/context input and JSON export.
- Transparent local Python pattern rules.
- Optional Bandit static analysis for additional Python security checks.
- Normalized findings include source engine, severity, confidence, source line, evidence, and recommended next steps.
- The submitted code is sent to Bandit as source text on standard input. The application does not execute submitted code.
- If Bandit fails, local rule findings remain available and the UI shows a warning.

## Windows setup
Open PowerShell in the folder containing `app.py`.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest -v test_app.py
.\.venv\Scripts\python.exe -m streamlit run app.py
```

The `test_app.py` suite is separate from the Streamlit app. A passing suite checks only the test cases it covers.

## How to run manual tests
1. In the sidebar, update **Change / module context** so it describes the snippet being reviewed. For addition use `Simple arithmetic helper function`; for a SQL example use `Database query using parameterized SQL`.
2. Ensure **Run Bandit static analysis** is checked.
3. Click **Analyze code** and inspect every finding source, line, evidence, and severity.
4. Download the JSON report and check that it reflects the current input.
5. If Bandit cannot run, the app should display a warning while retaining local rule results.

## Test suite coverage
- SQL f-string detection and line number
- SQL f-string direct execution
- Parameterized SQL not flagged by the local SQL f-string rule
- `os.system`, hard-coded secret pattern, `eval`, bare `except`
- Clean arithmetic code and non-Python language gating
- Bandit JSON normalization, empty result reports, and scanner error handling (mocked)

The tests for the Bandit adapter use a mocked CLI response. To establish actual Bandit behaviour, also run live examples through the deployed app with Bandit installed.

## Limits
This remains a prototype. Pattern rules and Bandit may miss issues or report false positives. Context reminders are keyword-based, not deep semantic reasoning. Suggested fixes are illustrative and are not applied/tested. No external LLM, Java analysis, GitHub integration, or sandboxed patch validation is implemented.
