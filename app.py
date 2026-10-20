import re
import json
from dataclasses import dataclass, asdict
from typing import List, Tuple
import streamlit as st

PROJECT_TITLE = "Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System"
st.set_page_config(page_title="Context-Aware Code Review", page_icon="🔎", layout="wide")
st.title(PROJECT_TITLE)
st.caption("Prototype with transparent Python pattern checks. Findings require human verification.")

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

RULES = [
    (r"\beval\s*\(", "High", "Dynamic execution", "Use of eval()",
     "eval() evaluates a string as Python code; risk depends on input control.",
     "Avoid eval() for data parsing and validate inputs.",
     "For JSON input, use json.loads(value) rather than eval(value).", "High"),
    (r"\bexec\s*\(", "High", "Dynamic execution", "Use of exec()",
     "exec() executes dynamically supplied Python code.",
     "Avoid dynamic code execution where possible.",
     "Implement the required operation explicitly without exec().", "High"),
    (r"\bpickle\.loads?\s*\(", "High", "Unsafe deserialization", "Pickle deserialization",
     "Loading pickle data from an untrusted source can execute attacker-controlled code.",
     "Do not deserialize untrusted pickle data.",
     "Use a non-executable format such as JSON when appropriate.", "High"),
    (r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)\n]*\bshell\s*=\s*True",
     "High", "Command injection", "Shell enabled in subprocess",
     "shell=True can expose shell interpretation risks, especially if input influences the command.",
     "Prefer an argument list with shell=False and validate arguments.",
     "Use subprocess.run([program, validated_arg], shell=False, check=True).", "High"),
    (r"\bos\.system\s*\(", "High", "Command injection", "Use of os.system()",
     "os.system() invokes a shell; risk increases when untrusted input is concatenated into the command.",
     "Prefer subprocess.run with an argument list and shell=False.",
     "Use subprocess.run([program, validated_arg], shell=False, check=True).", "High"),
    (r"\b(?:password|api_key|secret|token)\s*=\s*['\"][^'\"]{5,}['\"]",
     "High", "Secret handling", "Possible hard-coded secret",
     "A credential-like variable appears assigned a string literal; it may be a placeholder.",
     "Load real secrets from environment variables or a secret manager.",
     "Read the value from os.environ or a secret manager.", "Medium"),
    # Detect query f-strings both at execution sites and in variables such as query = f"SELECT ..."
    (r"""(?is)(?:\b(?:cursor|conn|connection|db)\.execute\s*\(\s*f['"][^'"]*\b(?:select|insert|update|delete|where)\b|(?:\b(?:query|sql|statement)\s*=\s*f['"][^'"]*\b(?:select|insert|update|delete|where)\b)""",
     "High", "SQL injection", "Possible SQL built with an f-string",
     "An SQL statement appears to interpolate values into query text. Verify whether input is untrusted.",
     "Use parameterized queries and pass values separately.",
     "Use conn.execute('SELECT ... WHERE field = ?', (value,)).", "High"),
    (r"\b(?:hashlib\.md5|hashlib\.sha1)\s*\(", "Medium", "Cryptography", "Weak hash function",
     "MD5 and SHA-1 are unsuitable for many modern security-sensitive uses.",
     "Choose an algorithm appropriate to the purpose; use Argon2id or bcrypt for password storage.",
     "Replace with an appropriate modern algorithm for the intended use.", "Medium"),
    (r"\bexcept\s*:", "Low", "Reliability", "Bare except clause",
     "A bare except can hide unexpected failures.",
     "Catch specific exception types.",
     "Use except SpecificException as exc: and handle the error.", "High"),
    (r"\bprint\s*\([^)\n]*(?:password|token|secret|api_key)",
     "Medium", "Secret handling", "Possible sensitive data in logs",
     "A print statement appears to reference a credential-like term.",
     "Avoid logging secrets and redact sensitive values.",
     "Log a redacted status message instead.", "Medium"),
]
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}

def context_guidance(context: str) -> List[str]:
    ctx = (context or "").lower()
    notes = []
    if any(k in ctx for k in ["authentication", "login", "password", "credential"]):
        notes.append("Context reminder: review password storage, session handling, authorization, and rate limiting.")
    if any(k in ctx for k in ["database", "sql", "query", "repository"]):
        notes.append("Context reminder: review parameterized queries, access controls, and least-privilege database access.")
    if any(k in ctx for k in ["api", "endpoint", "request", "web"]):
        notes.append("Context reminder: review input validation, authorization, and safe error handling.")
    if not notes:
        notes.append("Add the change purpose, expected behavior, and affected component to guide a human review.")
    notes.append("These reminders are keyword-based; they are not deep semantic or whole-project context analysis.")
    return notes

def analyze(code: str, language: str, context: str) -> Tuple[List[Finding], List[str]]:
    findings = []
    notes = context_guidance(context)
    if language != "Python":
        return findings, notes + ["Java analysis is not implemented in this prototype."]
    lines = code.splitlines()
    for rule in RULES:
        pattern, severity, category, title, explanation, recommendation, fix, confidence = rule
        for match in re.finditer(pattern, code, re.MULTILINE):
            line_no = code.count("\\n", 0, match.start()) + 1
            evidence = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else match.group(0).strip()
            findings.append(Finding(severity, category, title, line_no, evidence, explanation,
                                    recommendation, fix, confidence))
    dedup = {}
    for finding in findings:
        dedup.setdefault((finding.line, finding.title), finding)
    ordered = sorted(dedup.values(), key=lambda f: (SEVERITY_ORDER.get(f.severity, 3), f.line, f.title))
    return ordered, notes

with st.sidebar:
    st.header("Review settings")
    language = st.selectbox("Language", ["Python", "Java (not implemented)"])
    context = st.text_area("Change / module context", "Database query helper used by a web API", height=110)
    st.info("Local pattern rules only. No external LLM, full static-analysis engine, GitHub integration, or sandboxed validation.")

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
    c3.metric("Needs human verification", len(fs))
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
            st.caption("Review surrounding code and run tests before applying changes.")
    report = {
        "project": PROJECT_TITLE,
        "prototype_stage": "Rule-based prototype",
        "language": st.session_state["language"],
        "context": st.session_state["context"],
        "findings": [asdict(f) for f in fs],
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
