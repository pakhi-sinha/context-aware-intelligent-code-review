"""Google Gemini/Gemma native generateContent reviewer using stdlib HTTP."""

from __future__ import annotations

import json
from urllib.parse import quote
from urllib.request import Request

from ..models import Finding, SourceUnit
from .openai_compatible import (
    MAX_RESPONSE_BYTES,
    LLMReviewError,
    OpenAICompatibleLLMReviewer,
)

GOOGLE_GENERATE_CONTENT_BASE = "https://generativelanguage.googleapis.com/v1beta/models/"
DEFAULT_GOOGLE_MODEL = "gemma-4-26b-a4b-it"
SUPPORTED_GOOGLE_MODELS = frozenset({"gemma-4-26b-a4b-it", "gemma-4-31b-it"})


class GoogleNativeLLMReviewer(OpenAICompatibleLLMReviewer):
    """Use Google's native REST API while sharing the existing finding normalizer."""

    provider_id = "google_native"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: int = 20,
        transport=None,
    ) -> None:
        # Reuse the bounded transport, common source/input checks, prompt policy,
        # and strict _normalize_findings contract from the established reviewer.
        super().__init__(
            api_key=api_key, model=model or DEFAULT_GOOGLE_MODEL,
            endpoint="https://generativelanguage.googleapis.com/", provider="openai",
            timeout_seconds=timeout_seconds, transport=transport,
        )
        self.provider = "google"
        self.provider_id = "google_native"
        model_path = quote(self.model, safe="-_.")
        self.endpoint = f"{GOOGLE_GENERATE_CONTENT_BASE}{model_path}:generateContent"

    def review(self, source_unit: SourceUnit, context: str = "") -> tuple[Finding, ...]:
        api_key = self._validate_review_input(
            source_unit,
            context,
            credential_names=("GOOGLE_API_KEY", "GEMINI_API_KEY"),
            credential_label="GOOGLE_API_KEY or GEMINI_API_KEY",
        )
        user_text = json.dumps(
            self._review_user_payload(source_unit, context), ensure_ascii=False,
        )
        request_body = {
            "systemInstruction": {"parts": [{"text": self._review_system_prompt(source_unit)}]},
            "contents": [{"role": "user", "parts": [{"text": user_text}]}],
            "generationConfig": {"temperature": 0, "maxOutputTokens": 1800},
        }
        request = Request(
            self.endpoint,
            data=json.dumps(request_body, ensure_ascii=False).encode("utf-8"),
            headers={
                "x-goog-api-key": api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        raw = self._post_request(request, api_key=api_key, source_unit=source_unit)
        try:
            envelope = json.loads(raw.decode("utf-8"))
            candidates = envelope["candidates"]
            if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
                raise TypeError("candidate is missing")
            candidate = candidates[0]
            finish_reason = candidate.get("finishReason")
            if finish_reason != "STOP":
                raise LLMReviewError("Google model response was incomplete or blocked")
            parts = candidate["content"]["parts"]
            if not isinstance(parts, list):
                raise TypeError("candidate parts are malformed")
            text_parts = [part["text"] for part in parts
                          if isinstance(part, dict) and isinstance(part.get("text"), str)]
            if not text_parts or not "".join(text_parts).strip():
                raise LLMReviewError("Google model returned an empty response")
            content = "".join(text_parts)
        except LLMReviewError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, IndexError, TypeError, RecursionError):
            raise LLMReviewError("Google model returned a malformed response") from None
        payload = self._decode_findings_json(content)
        return self._normalize_findings(source_unit, payload)


__all__ = ["GoogleNativeLLMReviewer", "SUPPORTED_GOOGLE_MODELS", "DEFAULT_GOOGLE_MODEL"]
