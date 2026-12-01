"""Adapter for the existing Bandit command-line wrapper."""

from __future__ import annotations

import re
from typing import Sequence

from bandit_runner import BanditScannerError, scan_with_bandit

from ..models import Decision, Evidence, EvidenceGrade, Finding, SourceUnit
from .baseline_adapter import DetectorAdapterError


_TEST_ID = re.compile(r"\(([^()]+)\)\s*$")


class BanditAdapter:
    detector_id = "bandit"

    def __init__(self, timeout_seconds: int = 15) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive integer")
        self.timeout_seconds = timeout_seconds

    def detect(self, source_unit: SourceUnit) -> Sequence[Finding]:
        if source_unit.language != "Python":
            return ()
        try:
            bandit_findings = scan_with_bandit(source_unit.source, timeout_seconds=self.timeout_seconds)
        except BanditScannerError:
            raise
        except (OSError, TimeoutError, ValueError) as exc:
            raise BanditScannerError(f"Bandit scan failed: {exc}") from exc

        line_count = len(source_unit.source.splitlines())
        findings = []
        for item in bandit_findings:
            line = item.line
            if isinstance(line, bool) or not isinstance(line, int) or not 1 <= line <= line_count:
                raise DetectorAdapterError(
                    f"Bandit returned invalid line {line!r} for {source_unit.file} ({line_count} lines)."
                )
            match = _TEST_ID.search(item.category)
            test_id = match.group(1) if match else item.category
            detector_id = f"bandit:{test_id}"
            cwe_metadata = getattr(item, "cwe", None)
            evidence = Evidence(
                start_line=line,
                end_line=line,
                excerpt=item.evidence,
                detector_id=self.detector_id,
            )
            findings.append(Finding(
                file=source_unit.file,
                commit_sha=source_unit.commit_sha,
                source_hash=source_unit.source_hash,
                start_line=line,
                end_line=line,
                category=item.category,
                title=item.title,
                evidence=evidence,
                severity=item.severity,
                detector_id=detector_id,
                decision=Decision.ABSTAIN,
                decision_reason="Bandit static-analysis candidate; not validated by Phase 2.",
                evidence_grade=EvidenceGrade.UNASSESSED,
                detector_metadata={
                    "engine": "bandit",
                    "test_id": test_id,
                    "reported_confidence_label": item.confidence,
                    "cwe_metadata": cwe_metadata,
                    "cwe_metadata_available": cwe_metadata is not None,
                },
            ))
        return tuple(findings)
