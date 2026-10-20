import re
from dataclasses import dataclass
from typing import List, Tuple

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
    source: str = "Local pattern rules"

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}

# Transparent pattern rules. They are intentionally narrow heuristics, not a complete scanner.
RULES = [
    (r"\beval\s*\(", "High", "Dynamic execution", "Use of eval()",
     "eval() evaluates a string as Python code; risk depends on whether input is untrusted.",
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
    (r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^\)\n]*\bshell\s*=\s*True",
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
    # Handles SQL f-strings assigned to common query names and passed directly to execute().
    (r"(?is)(?:\b(?:cursor|conn|connection|db)\.execute\s*\(\s*f['\"][^'\"]*\b(?:select|insert|update|delete|where)\b|\b(?:query|sql|statement)\s*=\s*f['\"][^'\"]*\b(?:select|insert|update|delete|where)\b)",
     "High", "SQL injection", "Possible SQL built with an f-string",
     "An SQL statement appears to interpolate values into query text. Verify whether input is untrusted.",
     "Use parameterized queries and pass values separately.",
     "Use conn.execute('SELECT ... WHERE field = ?', (value,)).", "High"),
    (r"\b(?:hashlib\.md5|hashlib\.sha1)\s*\(", "Medium", "Cryptography", "Weak hash function",
     "MD5 and SHA-1 are unsuitable for many modern security-sensitive uses.",
     "Choose an algorithm appropriate to the purpose; use a password-hashing algorithm for passwords.",
     "Replace with an appropriate modern algorithm for the intended use.", "Medium"),
    (r"\bexcept\s*:", "Low", "Reliability", "Bare except clause",
     "A bare except can hide unexpected failures.",
     "Catch specific exception types.",
     "Use except SpecificException as exc: and handle the error.", "High"),
    (r"\bprint\s*\([^\)\n]*(?:password|token|secret|api_key)",
     "Medium", "Secret handling", "Possible sensitive data in logs",
     "A print statement appears to reference a credential-like term.",
     "Avoid logging secrets and redact sensitive values.",
     "Log a redacted status message instead.", "Medium"),
]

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
    notes.append("Context reminders are keyword-based, not deep semantic or whole-project analysis.")
    return notes

def analyze(code: str, language: str = "Python", context: str = "") -> Tuple[List[Finding], List[str]]:
    notes = context_guidance(context)
    if language != "Python":
        return [], notes + ["This prototype currently analyses Python only; Java analysis is not implemented."]
    if not isinstance(code, str):
        raise TypeError("Code input must be text.")
    lines = code.splitlines()
    matches = []
    for pattern, severity, category, title, explanation, recommendation, fix, confidence in RULES:
        # Compile separately so regex problems are clearly attributable during development.
        compiled = re.compile(pattern, re.MULTILINE)
        for match in compiled.finditer(code):
            line_no = code.count("\n", 0, match.start()) + 1
            evidence = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else match.group(0).strip()
            matches.append(Finding(severity, category, title, line_no, evidence,
                                   explanation, recommendation, fix, confidence))
    unique = {}
    for finding in matches:
        unique.setdefault((finding.line, finding.title), finding)
    findings = sorted(unique.values(), key=lambda f: (SEVERITY_ORDER.get(f.severity, 3), f.line, f.title))
    return findings, notes
