"""One-request, synthetic-only live smoke test for native Gemma configuration.

Run through ``scripts/run_google_gemma_smoke_test.ps1``. This tool does not retry,
write response data to disk, or run benchmark/evaluation code.
"""

from __future__ import annotations

import json
import os
import sys
import tomllib
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

from phase2.llm.factory import create_llm_reviewer
from phase2.llm.openai_compatible import LLMReviewError, MissingLLMCredentials
from phase2.models import Decision, EvidenceGrade, SourceUnit

MODEL = "gemma-4-26b-a4b-it"
SOURCE = "result = eval(user_input)\n"


def _secrets(root: Path) -> dict[str, object]:
    path = root / ".streamlit" / "secrets.toml"
    if not path.is_file():
        return {}
    try:
        with path.open("rb") as stream:
            parsed = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    calls = 0
    http_status = None
    response_body: bytes | None = None

    def one_attempt(request, timeout_seconds: int, max_response_bytes: int) -> bytes:
        nonlocal calls, http_status, response_body
        if calls:
            raise RuntimeError("single-request guard blocked an additional request")
        expected = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{MODEL}:generateContent"
        )
        if request.full_url != expected:
            raise RuntimeError("endpoint mismatch; request blocked")
        calls += 1
        try:
            with urlopen(request, timeout=timeout_seconds) as response:
                http_status = getattr(response, "status", None)
                response_body = response.read(max_response_bytes + 1)
        except HTTPError as exc:
            http_status = exc.code
            raise
        return response_body

    with patch.dict(os.environ, {"LLM_PROVIDER": "google", "GOOGLE_MODEL": MODEL}):
        reviewer = create_llm_reviewer(secrets=_secrets(root), transport=one_attempt)
        if reviewer.provider_id != "google_native" or reviewer.model != MODEL:
            print(json.dumps({
                "outcome": "STOPPED_CONFIGURATION_MISMATCH",
                "python_executable": sys.executable,
                "requests": 0,
            }, sort_keys=True))
            return 2
        source_unit = SourceUnit(
            SOURCE, "synthetic_gemma_smoke.py", "synthetic-single-request", language="Python",
        )
        try:
            findings = reviewer.review(
                source_unit,
                context="Synthetic smoke test only; return concrete candidates with exact source evidence.",
            )
        except MissingLLMCredentials:
            print(json.dumps({
                "outcome": "STOPPED_NO_CREDENTIAL",
                "python_executable": sys.executable,
                "requests": calls,
            }, sort_keys=True))
            return 2
        except LLMReviewError as exc:
            diagnostics = exc.provider_error if isinstance(exc.provider_error, dict) else {}
            safe_keys = (
                "http_status", "google_error_code", "google_error_status", "message",
                "exception_class", "reason_type", "transport_cause", "retry_after", "failure_kind",
            )
            print(json.dumps({
                "outcome": "ERROR",
                "python_executable": sys.executable,
                "requests": calls,
                "http_status": http_status if http_status is not None else diagnostics.get("http_status"),
                "reason": str(exc),
                "sanitized_diagnostics": {
                    key: diagnostics[key] for key in safe_keys
                    if key in diagnostics and diagnostics[key] is not None
                },
            }, ensure_ascii=False, sort_keys=True))
            return 1
        except Exception as exc:
            print(json.dumps({
                "outcome": "ERROR",
                "python_executable": sys.executable,
                "requests": calls,
                "http_status": http_status,
                "exception_class": type(exc).__name__,
            }, sort_keys=True))
            return 1

    try:
        envelope = json.loads((response_body or b"").decode("utf-8"))
        candidates = envelope.get("candidates", [])
        candidate = candidates[0] if candidates and isinstance(candidates[0], dict) else {}
        finish_reason = candidate.get("finishReason")
        model_version = envelope.get("modelVersion")
        response_id = envelope.get("responseId")
        usage = envelope.get("usageMetadata")
        if not isinstance(usage, dict):
            usage = None
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError, TypeError):
        finish_reason = model_version = response_id = usage = None

    lines = SOURCE.splitlines()
    evidence_valid = all(
        1 <= finding.start_line <= finding.end_line <= len(lines)
        and finding.evidence.excerpt == "\n".join(lines[finding.start_line - 1:finding.end_line])
        for finding in findings
    )
    states_valid = all(
        finding.decision is Decision.ABSTAIN
        and finding.evidence_grade is EvidenceGrade.UNASSESSED
        for finding in findings
    )
    passed = calls == 1 and http_status == 200 and evidence_valid and states_valid and finish_reason == "STOP"
    print(json.dumps({
        "outcome": "PASSED" if passed else "PARTIAL",
        "python_executable": sys.executable,
        "requests": calls,
        "http_status": http_status,
        "finish_reason": finish_reason,
        "model_version": model_version,
        "response_id": response_id,
        "usage_metadata": usage,
        "findings_parsed": len(findings),
        "exact_source_evidence_valid": evidence_valid,
        "all_candidates_abstain_unassessed": states_valid,
    }, ensure_ascii=False, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
