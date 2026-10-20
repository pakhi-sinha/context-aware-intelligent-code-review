import json
from dataclasses import asdict
import streamlit as st
from analyzer import analyze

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
st.caption("Rule-based Python prototype. Findings are candidates for human review, not proof of exploitability.")

with st.sidebar:
    st.header("Review settings")
    language = st.selectbox("Language", ["Python", "Java (not implemented)"])
    context = st.text_area("Change / module context", "Database query helper used by a web API", height=110)
    st.info("Local pattern rules only. No external LLM, full static-analysis engine, GitHub integration, or sandboxed validation.")

st.subheader("1. Input: code + context")
with st.form("review_form", clear_on_submit=False):
    code = st.text_area("Paste code to review", value=DEFAULT_CODE, height=270, key="submitted_code")
    submitted = st.form_submit_button("Analyze code", type="primary", use_container_width=True)

if submitted:
    try:
        findings, notes = analyze(code, language, context)
        st.session_state["review_result"] = {
            "findings": [asdict(f) for f in findings],
            "notes": notes,
            "language": language,
            "context": context,
            "line_count": len(code.splitlines()),
            "character_count": len(code),
        }
        st.session_state["review_error"] = None
    except Exception as exc:
        st.session_state["review_error"] = f"Analysis could not be completed: {type(exc).__name__}: {exc}"
        st.session_state.pop("review_result", None)

if submitted and st.session_state.get("review_error"):
    st.error(st.session_state["review_error"])

if st.session_state.get("review_result") is not None:
    result = st.session_state["review_result"]
    fs = result["findings"]
    notes = result["notes"]
    st.success(f"Analysis completed for {result['line_count']} lines ({result['character_count']} characters).")
    st.subheader("2. Findings with evidence and proposed next steps")
    c1, c2, c3 = st.columns(3)
    c1.metric("Pattern matches", len(fs))
    c2.metric("High severity", sum(f["severity"] == "High" for f in fs))
    c3.metric("Needs human verification", len(fs))
    st.markdown("**Context reminders**")
    for note in notes:
        st.write("• " + note)
    if not fs:
        st.warning("Analysis ran successfully, but none of the configured patterns matched this code. This does not prove the code is secure.")
    for i, f in enumerate(fs, 1):
        with st.expander(f"{i}. [{f['severity']}] {f['title']} — line {f['line']}", expanded=True):
            st.write(f"**Category:** {f['category']} · **Confidence label:** {f['confidence']}")
            st.write("**Evidence snippet**")
            st.code(f"Line {f['line']}: {f['evidence']}", language="python")
            st.write("**Why it may matter:** " + f["explanation"])
            st.write("**Recommendation:** " + f["recommendation"])
            st.write("**Illustrative fix idea (not an automatic patch):**")
            st.code(f["illustrative_fix"], language="python")
            st.caption("Review surrounding code and run tests before applying changes.")
    report = {
        "project": PROJECT_TITLE,
        "prototype_stage": "Rule-based prototype",
        "language": result["language"],
        "context": result["context"],
        "source_line_count": result["line_count"],
        "findings": fs,
        "context_notes": notes,
        "limitations": [
            "Pattern-based checks can produce false positives and false negatives.",
            "Context reminders are keyword-based rather than semantic reasoning.",
            "Suggested fixes are illustrative, not automatically applied or tested.",
            "No Java analysis, external LLM, GitHub integration, or sandboxed validation is connected."
        ]
    }
    st.download_button("Download JSON review report", json.dumps(report, indent=2, ensure_ascii=False),
                       "code_review_report.json", "application/json")

st.divider()
st.subheader("Research roadmap")
st.markdown("""
- **Phase 0:** transparent rules, evidence-linked findings, and JSON export.
- **Phase 1:** define research questions, dataset, baselines, metrics, and test protocol.
- **Phase 2:** integrate a real static analyzer and context-aware LLM.
- **Phase 3 (proposed contribution):** validate findings against source evidence, deduplicate conflicts, and abstain when support is weak.
- **Phase 4:** validate candidate patches in a disposable environment.
- **Phase 5:** integrate with GitHub and evaluate against baselines.

Do not describe planned components as implemented or report results before running experiments.
""")
