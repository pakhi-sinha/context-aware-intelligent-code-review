"""Interfaces for independent detectors and evidence validators."""

from collections.abc import Mapping
from typing import Any, Protocol, Sequence

from .models import Finding, SourceUnit, ValidationResult


class Detector(Protocol):
    detector_id: str

    def detect(self, source_unit: SourceUnit) -> Sequence[Finding]:
        """Return candidates derived only from the supplied source unit."""


class Validator(Protocol):
    validator_id: str

    def validate(self, source_unit: SourceUnit, finding: Finding) -> ValidationResult:
        """Assess a complete candidate against its original source unit."""


class DecisionPolicy(Protocol):
    policy_version: str

    def evaluate(
        self,
        findings: Sequence[Finding],
        *,
        validation_results: Mapping[str, ValidationResult | Mapping[str, Any]] | None = None,
        reconciliation: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        """Return deterministic recommendations without mutating findings."""
