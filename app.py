import json
from dataclasses import asdict
import streamlit as st
from analyzer import analyze, SEVERITY_ORDER
from bandit_runner import scan_with_bandit, BanditScannerError

PROJECT_TITLE = "Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System"
DEFAULT_CODE = '''import os
import sqlite3

def run_query(user_input):
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    conn = sqlite3.connect("app.db")
    return conn.execute(query).fetchall()

def run_command(user_input):
    os.system("echo " + user_input)
'''

st.set_page_config(page_title="Context-Aware Code Review", page_icon="🔎", layout="wide")
st.title(PROJECT_TITLE)
st.caption("Python prototype combining transparent pattern rules with optional Bandit static analysis. Findings require human verification.")

with st.sidebar:
    st.header("Review settings")
    language = st.selectbox("Language", ["Python", "Java (not implemented)"])
    context = st.text_area("Change / module context", "Database query helper used by a web API", height=110,
                           help="Tailor this description to the code you are reviewing. Reminders are keyword-based.")
    use_bandit = st.checkbox("Run Bandit static analysis", value=True,
                             help="Bandit analyses submitted Python source through stdin; the app does not execute that source.")
    st.info("Local regex rules and optional Bandit. No external LLM, GitHub integration, automatic patching, or sandboxed fix validation.")

st.subheader("1. Input: code + context")
with st.form("review_form", clear_on_submit=False):
    code = st.text_area("Paste code to review", value=DEFAULT_CODE, height=270, key="submitted_code")
    submitted = st.form_submit_button("Analyze code", type="primary", use_container_width=True)

if submitted:
    try:
        findings, notes = analyze(code, language, context)
        scanner_warning = None
        if use_bandit and language == "Python":
            try:
                findings.extend(scan_with_bandit(code))
            except BanditScannerError as exc:
                scanner_warning = str(exc)
        # Retain duplicate evidence from different engines, but sort consistently.
        findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 3), f.line, f.title, f.source))
        st.session_state["review_result"] = {
            "findings": [asdict(f) for f in findings],
            "notes": notes,
            "language": language,
            "context": context,
            "line_count": len(code.splitlines()),
            "character_count": len(code),
            "bandit_enabled": bool(use_bandit and language == "Python"),
            "bandit_warning": scanner_warning,
        }
        st.session_state["review_error"] = None
    except Exception as exc:
        st.session_state["review_error"] = f"Analysis could not be completed: {type(exc).__name__}: {exc}"
        st.session_state.pop("review_result", None)

if submitted and st.session_state.get("review_error"):
    st.error(st.session_state["review_error"])

if st.session_state.get("review_result") is not None:
    result = st.session_state["review_result"]
    fs, notes = result["findings"], result["notes"]
    st.success(f"Analysis completed for {result['line_count']} lines ({result['character_count']} characters).")
    if result.get("bandit_warning"):
        st.warning("The local rule checks ran, but Bandit could not complete: " + result["bandit_warning"])
    elif result.get("bandit_enabled"):
        st.caption("Bandit static analysis was enabled for this review.")
    st.subheader("2. Findings with evidence and proposed next steps")
    c1, c2, c3 = st.columns(3)
    c1.metric("Total findings", len(fs))
    c2.metric("High severity", sum(f["severity"] == "High" for f in fs))
    c3.metric("Needs human verification", len(fs))
    st.markdown("**Context reminders**")
    for note in notes:
        st.write("• " + note)
    if not fs:
        st.warning("Analysis ran successfully, but none of the enabled analysers reported a finding. This does not prove the code is secure.")
    for i, f in enumerate(fs, 1):
        with st.expander(f"{i}. [{f['severity']}] {f['title']} — line {f['line']}", expanded=True):
            st.write(f"**Source:** {f.get('source', 'Local pattern rules')} · **Category:** {f['category']} · **Confidence label:** {f['confidence']}")
            st.write("**Evidence snippet**")
            st.code(f"Line {f['line']}: {f['evidence']}", language="python")
            st.write("**Why it may matter:** " + f["explanation"])
            st.write("**Recommendation:** " + f["recommendation"])
            st.write("**Next step / illustrative fix idea:**")
            st.code(f["illustrative_fix"], language="python")
            st.caption("Review surrounding code and run appropriate tests before applying changes.")
    report = {
        "project": PROJECT_TITLE,
        "prototype_stage": "Rule-based checks + optional Bandit static analysis",
        "language": result["language"],
        "context": result["context"],
        "source_line_count": result["line_count"],
        "bandit_enabled": result["bandit_enabled"],
        "bandit_warning": result["bandit_warning"],
        "findings": fs,
        "context_notes": notes,
        "limitations": [
            "Local rules and Bandit can both produce false positives and false negatives.",
            "Context reminders are keyword-based rather than semantic reasoning.",
            "Suggested fixes are illustrative; this application does not apply or test patches.",
            "No external LLM, Java analysis, GitHub integration, or sandboxed validation is connected.",
        ],
    }
    st.download_button("Download JSON review report", json.dumps(report, indent=2, ensure_ascii=False),
                       "code_review_report.json", "application/json")

st.divider()
st.subheader("Research roadmap")
st.markdown("""
- **Implemented prototype:** local pattern rules, evidence-linked findings, JSON export, and optional Bandit static analysis.
- **Next research stage:** define a labelled dataset, baselines, metrics, and a reproducible test protocol.
- **Proposed contribution:** validate findings against source evidence, deduplicate conflicts, and abstain when support is weak.
- **Future work:** candidate patch validation in a disposable environment and GitHub integration.

Do not report components or results as implemented until they have been verified.
""")
