"""Adapter for the frozen custom regex-rule analyzer."""

from __future__ import annotations

from typing import Sequence

from analyzer import analyze

from ..models import Decision, Evidence, EvidenceGrade, Finding, SourceUnit


class DetectorAdapterError(RuntimeError):
    """Raised when a baseline result cannot be safely normalized."""


class BaselineRuleAdapter:
    detector_id = "baseline_pattern_rules"

    def detect(self, source_unit: SourceUnit) -> Sequence[Finding]:
        if source_unit.language != "Python":
            return ()
        baseline_findings, _notes = analyze(source_unit.source, source_unit.language, "")
        line_count = len(source_unit.source.splitlines())
        findings = []
        for item in baseline_findings:
            line = item.line
            if isinstance(line, bool) or not isinstance(line, int) or not 1 <= line <= line_count:
                raise DetectorAdapterError(
                    f"Custom analyzer returned invalid line {line!r} for {source_unit.file} ({line_count} lines)."
                )
            detector_id = f"baseline_pattern_rules:{item.title}"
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
                decision_reason="Baseline pattern-rule candidate; not validated by Phase 2.",
                evidence_grade=EvidenceGrade.UNASSESSED,
                detector_metadata={
                    "engine": "custom_regex_rules",
                    "reported_confidence_label": item.confidence,
                    "reported_status": item.status,
                    "reported_source": item.source,
                },
            ))
        return tuple(findings)
