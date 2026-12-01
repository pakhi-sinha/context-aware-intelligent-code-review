"""Provider-neutral optional LLM interface; core analysis does not depend on it."""

from typing import Protocol, Sequence

from ..models import Finding, SourceUnit


class LLMReviewer(Protocol):
    provider_id: str

    def review(self, source_unit: SourceUnit, context: str = "") -> Sequence[Finding]:
        """Return candidate findings. Implementations must not receive labels."""
