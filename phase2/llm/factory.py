"""Shared environment/Streamlit configuration for supported LLM reviewers."""

from __future__ import annotations

import os
from collections.abc import Mapping

from .openai_compatible import OpenAICompatibleLLMReviewer, Transport
from .google_native import GoogleNativeLLMReviewer


def create_llm_reviewer(
    *,
    secrets: Mapping[str, object] | None = None,
    timeout_seconds: int = 20,
    transport: Transport | None = None,
) -> OpenAICompatibleLLMReviewer | GoogleNativeLLMReviewer:
    """Construct the selected reviewer; environment values precede Streamlit secrets."""
    def configured(name: str, default: object = None) -> object:
        value = os.getenv(name)
        if value:
            return value
        if secrets is not None:
            try:
                value = secrets.get(name)
            except Exception:
                value = None
        return value if value not in (None, "") else default

    provider_value = configured("LLM_PROVIDER", "openai")
    if not isinstance(provider_value, str):
        raise TypeError("LLM_PROVIDER must be a string")
    provider = provider_value.strip().casefold()
    if provider == "google":
        # Apply environment-over-secrets precedence across both accepted names:
        # an environment GEMINI_API_KEY must not lose to a secret GOOGLE_API_KEY.
        api_key = next(
            (os.getenv(name) for name in ("GOOGLE_API_KEY", "GEMINI_API_KEY")
             if os.getenv(name, "").strip()),
            None,
        )
        if not api_key:
            api_key = configured("GOOGLE_API_KEY") or configured("GEMINI_API_KEY")
        model = configured("GOOGLE_MODEL", "gemma-4-26b-a4b-it")
        return GoogleNativeLLMReviewer(
            api_key=api_key, model=model, timeout_seconds=timeout_seconds, transport=transport,
        )
    if provider == "gemini":
        return OpenAICompatibleLLMReviewer(
            api_key=configured("GEMINI_API_KEY"),
            model=configured("GEMINI_MODEL", "gemini-3.8-flash"),
            provider="gemini", timeout_seconds=timeout_seconds, transport=transport,
        )
    if provider in {"openai", "openai_compatible"}:
        return OpenAICompatibleLLMReviewer(
            api_key=configured("OPENAI_API_KEY"),
            model=configured("PHASE2_LLM_MODEL", "gpt-4o-mini"),
            endpoint=configured("PHASE2_LLM_API_URL", "https://api.openai.com/v1/chat/completions"),
            provider="openai", timeout_seconds=timeout_seconds, transport=transport,
        )
    raise ValueError("LLM_PROVIDER must be 'openai', 'gemini', or 'google'")
