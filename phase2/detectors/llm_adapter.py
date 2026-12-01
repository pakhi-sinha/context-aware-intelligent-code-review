"""Detector adapter for optional provider-backed LLM review."""

from __future__ import annotations

from collections.abc import Sequence

from ..interfaces import Detector
from ..llm.interface import LLMReviewer
from ..llm.openai_compatible import OpenAICompatibleLLMReviewer
from ..models import Finding, SourceUnit


class LLMReviewAdapter:
    detector_id = "llm_review"

    def __init__(self, reviewer: LLMReviewer | None = None, *, context: str = "") -> None:
        self.reviewer = reviewer if reviewer is not None else OpenAICompatibleLLMReviewer()
        self.context = context

    def detect(self, source_unit: SourceUnit) -> Sequence[Finding]:
        findings = self.reviewer.review(source_unit, context=self.context)
        if isinstance(findings, (str, bytes)) or not isinstance(findings, Sequence):
            raise TypeError("LLM reviewer must return a sequence of Finding instances")
        if any(not isinstance(finding, Finding) for finding in findings):
            raise TypeError("LLM reviewer returned a non-Finding result")
        return tuple(findings)
