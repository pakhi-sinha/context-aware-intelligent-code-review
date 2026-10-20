import re
import json
import streamlit as st
from dataclasses import dataclass, asdict

PROJECT_TITLE = "Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System"

st.set_page_config(page_title="Context-Aware Code Review", page_icon="🔎", layout="wide")
st.title(PROJECT_TITLE)
st.caption("Phase 0 proof of concept — rule-based Python checks only. This demonstrates the proposed workflow, not the final research system.")

DEFAULT_CODE = """import os
import sqlite3

def run_query(user_input):
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    conn = sqlite3.connect("app.db")
    return conn.execute(query).fetchall()

def run_command(user_input):
    os.system("echo " + user_input)
"""

@dataclass
class Finding:
    severity: str
    category: str
    title: str
    line: int
    evidence: str
    explanation: str
    recommendation: str
    illustrative_fix: str
    confidence: str
    status: str = "Needs human verification"

# Intentionally transparent pattern checks. These are not a substitute for a full analyzer.
RULES = [
    (r"\beval\s*\(", "High", "Dynamic execution", "Use of eval()",
     "eval() evaluates a string as code and may execute untrusted input.",
     "Avoid eval; parse the expected data format instead.",
     "Use a safe parser such as json.loads() when the input is JSON.", "High"),
    (r"\bexec\s*\(", "High", "Dynamic execution", "Use of exec()",
     "exec() executes dynamically constructed code.",
     "Remove dynamic execution or redesign the operation.",
     "Implement the required operation explicitly without exec().", "High"),
    (r"\bpickle\.loads?\s*\(", "High", "Unsafe deserialization", "Pickle deserialization",
     "Unpickling untrusted data can execute arbitrary code.",
     "Do not unpickle untrusted input.",
     "Prefer a non-executable format such as JSON for suitable data.", "High"),
    (r"\bsubprocess\.(?:run|Popen|call)\s*\([^\n]*shell\s*=\s*True", "High", "Command injection", "Shell enabled in subprocess",
     "shell=True can be dangerous when untrusted input reaches a command string.",
     "Prefer an argument list and shell=False; validate arguments.",
     "Use subprocess.run([program, validated_arg], shell=False, check=True).", "High"),
    (r"\bos\.system\s*\(", "High", "Command injection", "Use of os.system()",
     "os.system() invokes a shell; concatenated user input may enable command injection.",
     "Prefer subprocess.run with an argument list and shell=False.",
     "Use subprocess.run([program, validated_arg], shell=False, check=True).", "High"),
    (r"\b(?:password|api_key|secret|token)\s*=\s*['\"][^'\"]{5,}['\"]", "High", "Secret handling", "Possible hard-coded secret",
     "A credential-like variable appears to contain a string literal.",
     "Load secrets from environment variables or a secret manager; rotate any real exposed credential.",
     "Read the value from os.environ or a secret manager.", "Medium"),
    (r"\bcursor\.execute\s*\(\s*f['\"]", "High", "SQL injection", "Possible SQL built with an f-string",
     "An SQL query appears to be constructed with an f-string.",
     "Use parameterized queries and pass values separately.",
     "Use cursor.execute('SELECT ... WHERE field = ?', (value,)).", "High"),
    (r"\b(?:hashlib\.md5|hashlib\.sha1)\s*\(", "Medium", "Cryptography", "Weak hash function",
     "MD5 and SHA-1 are unsuitable for modern security-sensitive uses.",
     "Choose an algorithm appropriate to the purpose; use Argon2/bcrypt for passwords.",
     "Replace with an appropriate modern algorithm.", "Medium"),
    (r"\bexcept\s*:", "Low", "Reliability", "Bare except clause",
     "A bare except can hide unexpected failures.",
     "Catch specific exception types.",
     "Replace with except SpecificException as exc:.", "High"),
    (r"\bprint\s*\(.*(?:password|token|secret|api_key)", "Medium", "Secret handling", "Possible sensitive data in logs",
     "A print statement may expose sensitive information.",
     "Avoid logging secrets; redact sensitive values.",
     "Log a redacted status message instead.", "Medium"),
]

def context_guidance(context):
    ctx = (context or "").lower()
    notes = []
    if any(k in ctx for k in ["authentication", "login", "password", "credential"]):
        notes.append("Context prompt: check password storage, session handling, authorization, and rate limiting.")
    if any(k in ctx for k in ["database", "sql", "query", "repository"]):
        notes.append("Context prompt: check parameterized queries, access controls, and least-privilege database access.")
    if any(k in ctx for k in ["api", "endpoint", "request", "web"]):
        notes.append("Context prompt: check input validation, authorization, and safe error handling.")
    if not notes:
        notes.append("Add the change purpose, expected behavior, and affected component to give a reviewer useful context.")
    return notes

def analyze(code, language, context):
    findings = []
    notes = context_guidance(context)
    if language != "Python":
        return findings, notes + ["Java analysis is planned for a later phase; this prototype currently runs Python pattern checks only."]
    lines = code.splitlines()
    for pattern, severity, category, title, explanation, recommendation, fix, confidence in RULES:
        for match in re.finditer(pattern, code, re.MULTILINE):
            line_no = code.count("\n", 0, match.start()) + 1
            evidence = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else match.group(0)
            findings.append(Finding(severity, category, title, line_no, evidence, explanation,
                                    recommendation, fix, confidence))
    dedup = {(f.line, f.title): f for f in findings}
    ordered = sorted(dedup.values(), key=lambda f: ({"High": 0, "Medium": 1, "Low": 2}.get(f.severity, 3), f.line))
    return ordered, notes

with st.sidebar:
    st.header("Review settings")
    language = st.selectbox("Language", ["Python", "Java (planned)"])
    context = st.text_area("Change / module context", "Database query helper used by a web API", height=110)
    st.info("Current stage: local pattern rules. No external LLM, GitHub integration, full static analyzer, or sandboxed test execution is connected.")

st.subheader("1. Input: code + context")
code = st.text_area("Paste code to review", DEFAULT_CODE, height=270)
if st.button("Analyze code", type="primary", use_container_width=True):
    findings, notes = analyze(code, language, context)
    st.session_state["findings"] = findings
    st.session_state["notes"] = notes
    st.session_state["language"] = language
    st.session_state["context"] = context

if "findings" in st.session_state:
    fs, notes = st.session_state["findings"], st.session_state["notes"]
    st.subheader("2. Output: findings with evidence and proposed next steps")
    c1, c2, c3 = st.columns(3)
    c1.metric("Pattern matches", len(fs))
    c2.metric("High severity", sum(f.severity == "High" for f in fs))
    c3.metric("Requires human verification", len(fs))
    st.markdown("**Context reminders**")
    for note in notes:
        st.write("• " + note)
    if not fs:
        st.warning("No configured rule matched. This does not prove the code is secure.")
    for i, f in enumerate(fs, 1):
        with st.expander(f"{i}. [{f.severity}] {f.title} — line {f.line}", expanded=True):
            st.write(f"**Category:** {f.category} · **Confidence label:** {f.confidence}")
            st.write("**Evidence snippet**")
            st.code(f"Line {f.line}: {f.evidence}", language="python")
            st.write("**Why it may matter:** " + f.explanation)
            st.write("**Recommendation:** " + f.recommendation)
            st.write("**Illustrative fix idea (not an automatic patch):**")
            st.code(f.illustrative_fix, language="python")
            st.caption("Verify the full function and run tests before applying any change.")
    report = {
        "project": PROJECT_TITLE,
        "prototype_stage": "Phase 0 — rule-based proof of concept",
        "language": st.session_state["language"],
        "context": st.session_state["context"],
        "findings": [asdict(f) for f in fs],
        "context_notes": notes,
        "limitations": [
            "Pattern-based checks only; no semantic LLM review.",
            "Context currently produces review reminders rather than deep context reasoning.",
            "Suggested fixes are illustrative, not automatically applied or tested.",
            "No Java, GitHub pull-request integration, or sandboxed validation yet."
        ]
    }
    st.download_button("Download JSON review report", json.dumps(report, indent=2), "code_review_report.json", "application/json")

st.divider()
st.subheader("How this prototype grows into the research system")
st.markdown("""
**Phase 0 (this demo):** show code/context input, evidence-linked findings, and suggested next steps.  
**Phase 1:** establish literature-backed requirements, dataset, baseline systems, and evaluation protocol.  
**Phase 2:** connect a real static analyzer and a context-aware LLM; normalize findings into one schema.  
**Phase 3 (proposed research contribution):** validate each finding against exact source evidence, deduplicate conflicts, and abstain when support is weak.  
**Phase 4:** generate candidate patches and validate them in an isolated environment using tests, lint, and security checks.  
**Phase 5:** integrate with GitHub pull requests and evaluate against baselines using precision, recall, F1, unsupported-finding rate, localization accuracy, patch success, latency, and cost.
""")
