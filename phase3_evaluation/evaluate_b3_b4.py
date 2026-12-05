"""Evaluate the documented B3/B4 hybrid conditions on Phase 1 source subsets.

Ground truth is opened only in ``evaluate_split`` after ``scan_split`` has
completed every detector and assessment call. Source units contain source-index
metadata and source text only; labels never enter Phase 2 components.
"""

from __future__ import annotations

import argparse
import csv
import functools
import hashlib
import json
import logging
import math
import os
import platform
import random
import sys
import tomllib
import time
import threading
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from collections import Counter, defaultdict
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "phase1_starter" / "phase1_data"
OUTPUT = Path(__file__).resolve().parent / "results"
CACHE_SCHEMA = "phase3-b3-b4-scan-cache-v2"
MIN_REQUEST_INTERVAL_SECONDS = 6.0
MAX_PROVIDER_RETRIES = 2
MAX_BACKOFF_SECONDS = 30.0
MAX_RETRY_AFTER_SECONDS = 300.0
PROVIDER_CIRCUIT_BREAKER_THRESHOLD = 6
sys.path.insert(0, str(ROOT))

# Reuse Phase 1's exact-location deduplication and one-to-one ±10-line matcher.
from phase2_evaluation.run_evaluation import dedupe, match, norm  # noqa: E402


class EvaluationError(RuntimeError):
    """A reproducible evaluation setup or output error."""


class RateLimitedRetryTransport:
    """Serialize Gemini requests, enforce 10 RPM, and retry transient throttling safely."""

    def __init__(
        self,
        transport: Callable[[Request, int, int], bytes] | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        jitter: Callable[[float, float], float] = random.uniform,
        max_wait_seconds: float = MAX_RETRY_AFTER_SECONDS,
        circuit_breaker_threshold: int = PROVIDER_CIRCUIT_BREAKER_THRESHOLD,
    ) -> None:
        self.transport = transport or self._http_transport
        self.clock = clock
        self.sleeper = sleeper
        self.jitter = jitter
        if max_wait_seconds < 0:
            raise ValueError("max_wait_seconds must be non-negative")
        if circuit_breaker_threshold < 1:
            raise ValueError("circuit_breaker_threshold must be positive")
        self.max_wait_seconds = max_wait_seconds
        self.circuit_breaker_threshold = circuit_breaker_threshold
        self._last_request_started: float | None = None
        self._lock = threading.Lock()
        self._request_attempts = 0
        self._retry_attempts = 0
        self._consecutive_transient_errors = 0
        self.stop_reason: str | None = None
        self.last_provider_error: dict[str, object] | None = None

    def counters(self) -> tuple[int, int]:
        """Return total HTTP attempts and bounded retry attempts, thread-safely."""
        with self._lock:
            return self._request_attempts, self._retry_attempts

    @property
    def is_stopped(self) -> bool:
        return self.stop_reason is not None

    @staticmethod
    def _http_transport(request: Request, timeout: int, response_limit: int) -> bytes:
        with urlopen(request, timeout=timeout) as response:
            return response.read(response_limit + 1)

    @staticmethod
    def _retry_after_seconds(error: HTTPError) -> float | None:
        raw = error.headers.get("Retry-After") if error.headers else None
        if not raw:
            return None
        try:
            numeric = float(raw.strip())
            return max(0.0, numeric) if math.isfinite(numeric) else None
        except (TypeError, ValueError):
            try:
                retry_at = parsedate_to_datetime(raw)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())
            except (TypeError, ValueError, OverflowError):
                return None

    def __call__(self, request: Request, timeout: int, response_limit: int) -> bytes:
        # One shared transport is used by the sequential split scanner. The lock
        # also prevents accidental parallel starts if called from another thread.
        with self._lock:
            if self.stop_reason is not None:
                raise RuntimeError(self.stop_reason)
            for attempt in range(MAX_PROVIDER_RETRIES + 1):
                if self._last_request_started is not None:
                    elapsed = self.clock() - self._last_request_started
                    if elapsed < MIN_REQUEST_INTERVAL_SECONDS:
                        self.sleeper(MIN_REQUEST_INTERVAL_SECONDS - elapsed)
                self._last_request_started = self.clock()
                self._request_attempts += 1
                try:
                    result = self.transport(request, timeout, response_limit)
                    self._consecutive_transient_errors = 0
                    return result
                except HTTPError as error:
                    if error.code not in {429, 503}:
                        error.close()
                        raise
                    self._consecutive_transient_errors += 1
                    retry_after = self._retry_after_seconds(error)
                    self.last_provider_error = {
                        "http_status": error.code,
                        "failure_kind": "quota_or_rate_limit" if error.code == 429 else "temporary_service_overload",
                        "retry_after": error.headers.get("Retry-After") if error.headers else None,
                    }
                    if retry_after is not None and retry_after > self.max_wait_seconds:
                        self.stop_reason = "RETRY_AFTER_EXCEEDS_MAX_WAIT"
                        raise
                    if self._consecutive_transient_errors >= self.circuit_breaker_threshold:
                        self.stop_reason = "PROVIDER_CIRCUIT_BREAKER_OPEN"
                        raise
                    if attempt >= MAX_PROVIDER_RETRIES:
                        raise
                    self._retry_attempts += 1
                    backoff = min(2.0 ** attempt, MAX_BACKOFF_SECONDS)
                    jittered_backoff = min(self.max_wait_seconds, max(0.0, self.jitter(backoff * 0.5, backoff * 1.5)))
                    delay = max(jittered_backoff, retry_after or 0.0)
                    error.close()
                    self.sleeper(delay)
            raise AssertionError("bounded provider retry loop exited unexpectedly")


_EVALUATION_LLM_TRANSPORT = RateLimitedRetryTransport()


def _llm_secrets() -> dict[str, str]:
    """Read provider settings from standard Streamlit secret files, never print them."""
    values: dict[str, str] = {}
    secret_paths = [ROOT / ".streamlit" / "secrets.toml"]
    try:
        secret_paths.append(Path.home() / ".streamlit" / "secrets.toml")
    except RuntimeError:
        pass
    for secrets_file in secret_paths:
        try:
            if secrets_file.is_file():
                with secrets_file.open("rb") as stream:
                    parsed = tomllib.load(stream)
                for name in ("GEMINI_API_KEY", "GEMINI_MODEL", "GOOGLE_API_KEY", "GOOGLE_MODEL", "LLM_PROVIDER",
                             "OPENAI_API_KEY", "PHASE2_LLM_MODEL", "PHASE2_LLM_API_URL"):
                    value = parsed.get(name)
                    if isinstance(value, str) and value.strip():
                        values[name] = value.strip()
        except (OSError, tomllib.TOMLDecodeError):
            # An unreadable optional secrets file is treated as absent; environment
            # configuration remains available and no file contents enter diagnostics.
            continue
    return values


def _llm_configuration_summary() -> dict[str, str | bool]:
    """Return non-secret effective provider/model and credential-presence metadata."""
    secrets = _llm_secrets()
    provider = os.getenv("LLM_PROVIDER") or secrets.get("LLM_PROVIDER") or "openai"
    provider = provider.strip().casefold()
    if provider == "google":
        key_names = ("GOOGLE_API_KEY", "GEMINI_API_KEY")
        model = os.getenv("GOOGLE_MODEL") or secrets.get("GOOGLE_MODEL") or "gemma-4-26b-a4b-it"
    elif provider == "gemini":
        key_names = ("GEMINI_API_KEY",)
        key_name = "GEMINI_API_KEY"
        model = os.getenv("GEMINI_MODEL") or secrets.get("GEMINI_MODEL") or "gemini-3.8-flash"
    else:
        key_names = ("OPENAI_API_KEY",)
        key_name = "OPENAI_API_KEY"
        model = os.getenv("PHASE2_LLM_MODEL") or secrets.get("PHASE2_LLM_MODEL") or "gpt-4o-mini"
    credential_present = any(
        bool(os.getenv(name, "").strip() or secrets.get(name, "").strip())
        for name in key_names
    )
    return {"provider": provider, "model": model, "credential_configured": credential_present}


def configured_api_key() -> bool:
    """Check credential presence only; never return, print, or persist key material."""
    return bool(_llm_configuration_summary()["credential_configured"])


def _default_orchestrator():
    from phase2.llm import create_llm_reviewer
    from phase2.orchestrator import AnalysisOrchestrator

    logger = logging.getLogger("phase3_evaluation")
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return AnalysisOrchestrator(
        logger=logger,
        llm_reviewer=create_llm_reviewer(
            secrets=_llm_secrets(), transport=_EVALUATION_LLM_TRANSPORT,
        ),
    )


def _index_rows(split: str) -> list[dict[str, str]]:
    path = DATA / "source_code" / "source_index.csv"
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    return [row for row in rows if row.get("split") == split and row.get("status") == "downloaded"]


@functools.lru_cache(maxsize=1)
def _analysis_code_fingerprint() -> str:
    """Invalidate resumable scans when analysis or evaluation code changes."""
    digest = hashlib.sha256()
    paths = sorted((ROOT / "phase2").rglob("*.py")) + [Path(__file__).resolve()]
    for path in paths:
        digest.update(path.relative_to(ROOT).as_posix().encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _scan_cache_key(split: str, row: Mapping[str, str], raw_source_hash: str, source_hash: str) -> str:
    config = _llm_configuration_summary()
    identity = {
        "schema": CACHE_SCHEMA,
        "analysis_code": _analysis_code_fingerprint(),
        "split": split,
        "repo_id": row.get("repo_id", ""),
        "commit_sha": row.get("commit_sha", ""),
        "file": norm(row.get("file", "")),
        "source_sha256_raw": raw_source_hash,
        "source_hash": source_hash,
        "llm_provider": config["provider"],
        "llm_model": config["model"],
    }
    return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _load_scan_checkpoint(path: Path | None) -> dict[str, dict[str, Any]]:
    cache: dict[str, dict[str, Any]] = {}
    if path is None or not path.is_file():
        return cache
    try:
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                try:
                    entry = json.loads(line)
                except (json.JSONDecodeError, RecursionError):
                    continue  # Ignore a torn final append; successful prior lines remain usable.
                if (isinstance(entry, dict) and entry.get("schema") == CACHE_SCHEMA
                        and isinstance(entry.get("cache_key"), str)
                        and isinstance(entry.get("unit"), dict)):
                    cache[entry["cache_key"]] = entry
    except OSError:
        return {}
    return cache


def _cache_identity(unit: Mapping[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(unit.get("repo_id", "")).casefold(),
        str(unit.get("commit_sha", "")).casefold(),
        str(unit.get("file", "")).replace("\\", "/").casefold(),
        str(unit.get("source_path", "")).replace("\\", "/").casefold(),
    )


def _validated_checkpoint_unit(
    unit: object,
    row: Mapping[str, str],
    *,
    raw_source_hash: str,
    source_hash: str,
    analysis_code_fingerprint: str,
    expected_provider: str,
    expected_model: str,
) -> tuple[bool, set[tuple[str, str]]]:
    """Validate the envelope and completed output before any cache reuse."""
    if not isinstance(unit, Mapping) or _cache_identity(unit) != _cache_identity({
        "repo_id": row.get("repo_id"), "commit_sha": row.get("commit_sha"),
        "file": norm(row.get("file", "")), "source_path": row.get("source_path", ""),
    }):
        return False, set()
    if unit.get("analysis_code_fingerprint") != analysis_code_fingerprint:
        return False, set()
    if unit.get("source_sha256_raw") != raw_source_hash:
        return False, set()
    if unit.get("source_hash") != source_hash:
        return False, set()
    findings = unit.get("findings")
    metadata = unit.get("report_metadata")
    if not isinstance(findings, list) or not isinstance(metadata, Mapping):
        return False, set()
    try:
        digest = hashlib.sha256(json.dumps(
            findings, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")).hexdigest()
    except (TypeError, ValueError, UnicodeEncodeError):
        return False, set()
    if digest != unit.get("detector_output_sha256"):
        return False, set()
    succeeded = metadata.get("detectors_succeeded")
    required = {"baseline_pattern_rules", "bandit", "ast_context", "llm_review"}
    if not isinstance(succeeded, list) or not required.issubset(set(succeeded)):
        return False, set()
    validation_results = metadata.get("validation_results")
    reconciliation = metadata.get("finding_reconciliation")
    decision_policy = metadata.get("decision_policy")
    if (not isinstance(validation_results, Mapping)
            or not isinstance(reconciliation, Mapping) or not reconciliation
            or not isinstance(decision_policy, Mapping)
            or not isinstance(decision_policy.get("decisions"), Mapping)):
        return False, set()
    finding_ids = {str(item.get("finding_id", "")) for item in findings}
    if (set(validation_results) != finding_ids
            or set(decision_policy["decisions"]) != finding_ids):
        return False, set()
    if _report_has_stage_failures(metadata):
        return False, set()
    for stage in ("finding_reconciliation", "decision_policy"):
        if isinstance(metadata.get(stage), Mapping) and metadata[stage].get("status") == "ERROR":
            return False, set()
    provenance: set[tuple[str, str]] = set()
    for finding in findings:
        if not isinstance(finding, Mapping):
            return False, set()
        if (finding.get("repo_id") != row.get("repo_id")
                or str(finding.get("commit_sha", "")).casefold() != str(row.get("commit_sha", "")).casefold()
                or str(finding.get("file", "")).casefold() != norm(row.get("file", "")).casefold()):
            return False, set()
        if str(finding.get("detector_id", "")).startswith("llm_review:"):
            detector_metadata = finding.get("detector_metadata")
            if not isinstance(detector_metadata, Mapping):
                return False, set()
            finding_provider = detector_metadata.get("provider_id")
            finding_model = detector_metadata.get("model")
            if not isinstance(finding_provider, str) or not isinstance(finding_model, str):
                return False, set()
            provenance.add((finding_provider, finding_model))
    if provenance and provenance != {(expected_provider, expected_model)}:
        return False, set()
    return True, provenance


def _append_scan_checkpoint(
    path: Path | None,
    cache_key: str,
    unit: Mapping[str, Any],
    *,
    provider: str,
    model: str,
    analysis_code_fingerprint: str,
) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    record = json.dumps({"schema": CACHE_SCHEMA, "cache_key": cache_key,
                         "analysis_code_fingerprint": analysis_code_fingerprint,
                         "llm_provider": provider, "llm_model": model, "unit": unit},
                        ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(record + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def _report_has_stage_failures(metadata: Mapping[str, Any]) -> bool:
    if metadata.get("detector_failures") or metadata.get("validation_failures"):
        return True
    for key in ("finding_reconciliation", "decision_policy"):
        stage = metadata.get(key, {})
        if isinstance(stage, Mapping) and stage.get("status") == "ERROR":
            return True
    return False


def _ledger_record(
    row: Mapping[str, Any],
    unit: Mapping[str, Any] | None,
    *,
    checkpoint_reused: bool,
    request_attempts: int = 0,
    retry_attempts: int = 0,
    scan_failure: Mapping[str, Any] | None = None,
    analysis_code_fingerprint: str | None = None,
    llm_provider: str | None = None,
    llm_model: str | None = None,
    pending_reason: str | None = None,
) -> dict[str, Any]:
    """Build a label-free, JSON-safe per-source trace of the analysis stages."""
    metadata = unit.get("report_metadata", {}) if isinstance(unit, Mapping) else {}
    metadata = metadata if isinstance(metadata, Mapping) else {}
    succeeded = set(metadata.get("detectors_succeeded", ()))
    failures = [dict(item) for item in metadata.get("detector_failures", ()) if isinstance(item, Mapping)]
    validation_failures = [dict(item) for item in metadata.get("validation_failures", ()) if isinstance(item, Mapping)]

    detector_stages = ("baseline_pattern_rules", "bandit", "ast_context", "llm_review")
    stage_status = {
        stage: ("FAILED" if any(item.get("detector_id") == stage for item in failures)
                else "SUCCEEDED" if stage in succeeded else "MISSING")
        for stage in detector_stages
    }
    stage_status["evidence_validation"] = (
        "FAILED" if validation_failures else
        "SUCCEEDED" if "validation_results" in metadata or "evidence_validation" in succeeded else "MISSING"
    )
    for metadata_key, ledger_key in (("finding_reconciliation", "finding_reconciliation"),
                                     ("decision_policy", "decision_policy")):
        stage = metadata.get(metadata_key, {})
        if isinstance(stage, Mapping) and stage.get("status") == "ERROR":
            stage_status[ledger_key] = "FAILED"
        elif isinstance(stage, Mapping) and stage:
            stage_status[ledger_key] = "SUCCEEDED"
        else:
            stage_status[ledger_key] = "MISSING"

    findings = unit.get("findings", ()) if isinstance(unit, Mapping) else ()
    validation = metadata.get("validation_results", {})
    policy_stage = metadata.get("decision_policy", {})
    decisions = policy_stage.get("decisions", {}) if isinstance(policy_stage, Mapping) else {}
    validation_records = {}
    if isinstance(validation, Mapping):
        for finding_id, result in sorted(validation.items()):
            if isinstance(result, Mapping):
                validation_records[str(finding_id)] = {
                    key: result.get(key, [])
                    for key in ("status", "evidence_grade", "recommended_decision",
                                "validation_reasons", "missing_evidence", "supporting_observations")
                }
    policy_records = {}
    if isinstance(decisions, Mapping):
        for finding_id, result in sorted(decisions.items()):
            if isinstance(result, Mapping):
                policy_records[str(finding_id)] = {
                    "outcome": result.get("outcome", "MISSING"),
                    "recommended_decision": result.get("recommended_decision", "MISSING"),
                    "reason_codes": sorted(set(result.get("reason_codes", ()))),
                }

    row_is_python = Path(str(row.get("file", ""))).suffix.casefold() == ".py"
    if pending_reason:
        overall_status = "PENDING_PROVIDER_STOP"
    elif not row_is_python:
        overall_status = "SKIPPED"
    elif scan_failure is not None:
        overall_status = "FAILED"
    elif failures or validation_failures or any(value == "FAILED" for value in stage_status.values()):
        overall_status = "COMPLETED_WITH_STAGE_FAILURES"
    elif any(value == "MISSING" for value in stage_status.values()):
        overall_status = "INCOMPLETE"
    elif checkpoint_reused:
        overall_status = "COMPLETED_REUSED"
    elif unit is None:
        overall_status = "FAILED"
    else:
        overall_status = "COMPLETED"
    return {
        "repo_id": row.get("repo_id", ""),
        "commit_sha": row.get("commit_sha", ""),
        "file": norm(str(row.get("file", ""))),
        "source_path": row.get("source_path", ""),
        "source_sha256_raw": unit.get("source_sha256_raw") if isinstance(unit, Mapping) else None,
        "analysis_code_fingerprint": (
            analysis_code_fingerprint
            or (unit.get("analysis_code_fingerprint") if isinstance(unit, Mapping) else None)
        ),
        "llm_provider": llm_provider,
        "llm_model": llm_model,
        "status": overall_status,
        "checkpoint_reused": checkpoint_reused,
        "execution_stop_reason": pending_reason,
        "llm_request_attempts": request_attempts,
        "llm_retry_attempts": retry_attempts,
        "stage_status": dict(sorted(stage_status.items())),
        "failures": sorted(failures + validation_failures + ([dict(scan_failure)] if scan_failure else []),
                            key=lambda item: (str(item.get("detector_id", item.get("stage", ""))),
                                              str(item.get("error_type", "")),
                                              str(item.get("message", "")))),
        "finding_ids": sorted(str(item.get("finding_id", "")) for item in findings if isinstance(item, Mapping)),
        "findings": [
            {key: item.get(key) for key in ("finding_id", "detector_id", "line", "category", "title")}
            for item in sorted(findings, key=lambda value: str(value.get("finding_id", "")))
            if isinstance(item, Mapping)
        ],
        "validation_outcomes": validation_records,
        "policy_outcomes": policy_records,
    }


def _write_evaluation_ledger(path: Path, records: Sequence[Mapping[str, Any]]) -> None:
    """Write the source ledger deterministically without source text or labels."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(item, ensure_ascii=False, sort_keys=True, allow_nan=False,
                        separators=(",", ":")) for item in records]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8", newline="\n")


def scan_split(
    split: str,
    *,
    rows: Sequence[Mapping[str, str]] | None = None,
    source_root: Path | None = None,
    orchestrator_factory: Callable[[], Any] | None = None,
    checkpoint_path: Path | None = None,
) -> dict[str, Any]:
    """Run identical detector outputs once, with validation/policy after detection.

    This function never opens or accepts ground-truth records. The returned
    detector findings are the shared inputs from which both B3 and B4 are built.
    """
    from phase2.models import SourceUnit
    from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator

    if split not in {"development", "validation", "test"}:
        raise ValueError("split must be development, validation, or test")
    selected = list(rows) if rows is not None else _index_rows(split)
    base = source_root or (DATA / "source_code")
    make_orchestrator = orchestrator_factory or _default_orchestrator
    units: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    ledger: list[dict[str, Any]] = []
    cached_units = _load_scan_checkpoint(checkpoint_path)
    resumed = 0
    pending_source_units: list[dict[str, str]] = []
    config = _llm_configuration_summary()
    expected_provider = "gemini" if config["provider"] == "gemini" else "openai_compatible"
    expected_model = str(config["model"])
    analysis_fingerprint = _analysis_code_fingerprint()
    rows_by_identity = {
        _cache_identity({**row, "file": norm(row.get("file", ""))}): row
        for row in selected if Path(row.get("file", "")).suffix.casefold() == ".py"
    }
    validated_cache: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for entry in cached_units.values():
        candidate = entry.get("unit") if isinstance(entry, Mapping) else None
        if not isinstance(candidate, Mapping):
            continue
        if (entry.get("analysis_code_fingerprint") != analysis_fingerprint
                or entry.get("llm_provider") != expected_provider
                or entry.get("llm_model") != expected_model):
            continue
        identity = _cache_identity(candidate)
        indexed_row = rows_by_identity.get(identity)
        if indexed_row is None:
            continue
        try:
            source_path = base / Path(indexed_row.get("source_path", ""))
            raw_digest = hashlib.sha256(source_path.read_bytes()).hexdigest()
            indexed_source = SourceUnit(source_path.read_text(encoding="utf-8", errors="replace"),
                                        indexed_row["file"], indexed_row["commit_sha"], split=split)
        except OSError:
            continue
        valid, _ = _validated_checkpoint_unit(
            candidate, indexed_row, raw_source_hash=raw_digest,
            source_hash=indexed_source.source_hash,
            analysis_code_fingerprint=analysis_fingerprint,
            expected_provider=expected_provider, expected_model=expected_model,
        )
        if valid:
            validated_cache[identity].append(dict(entry))
    for row in sorted(selected, key=lambda item: (item.get("repo_id", ""), item.get("file", ""), item.get("source_path", ""))):
        rel_file = row.get("file", "")
        source_path = row.get("source_path", "")
        if Path(rel_file).suffix.casefold() != ".py":
            skipped.append({"source_path": source_path, "reason": "non-Python source"})
            ledger.append(_ledger_record(row, None, checkpoint_reused=False,
                                         analysis_code_fingerprint=analysis_fingerprint,
                                         llm_provider=expected_provider, llm_model=expected_model))
            continue
        before_attempts, before_retries = _EVALUATION_LLM_TRANSPORT.counters()
        path = base / Path(source_path)
        try:
            source_text = path.read_text(encoding="utf-8", errors="replace")
            source_unit = SourceUnit(
                source_text, rel_file, row["commit_sha"], split=split
            )
            raw_source_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            cache_key = _scan_cache_key(split, row, raw_source_hash, source_unit.source_hash)
            cached_entry = cached_units.get(cache_key)
            cached = cached_entry.get("unit") if isinstance(cached_entry, Mapping) else None
            cache_reused = False
            cache_valid = False
            if isinstance(cached_entry, Mapping) and isinstance(cached, Mapping):
                cache_valid, _ = _validated_checkpoint_unit(
                    cached, row, raw_source_hash=raw_source_hash,
                    source_hash=source_unit.source_hash,
                    analysis_code_fingerprint=analysis_fingerprint,
                    expected_provider=expected_provider, expected_model=expected_model,
                )
                cache_valid = cache_valid and (
                    cached_entry.get("analysis_code_fingerprint") == analysis_fingerprint
                    and cached_entry.get("llm_provider") == expected_provider
                    and cached_entry.get("llm_model") == expected_model
                )
            if not cache_valid:
                cached = None
            if cached is None:
                identity = _cache_identity({**row, "file": norm(rel_file)})
                matches = validated_cache.get(identity, [])
                valid_matches = []
                for entry in matches:
                    candidate = entry.get("unit")
                    if not isinstance(candidate, Mapping):
                        continue
                    valid, _ = _validated_checkpoint_unit(
                        candidate, row, raw_source_hash=raw_source_hash,
                        source_hash=source_unit.source_hash,
                        analysis_code_fingerprint=analysis_fingerprint,
                        expected_provider=expected_provider, expected_model=expected_model,
                    )
                    if (valid and entry.get("analysis_code_fingerprint") == analysis_fingerprint
                            and entry.get("llm_provider") == expected_provider
                            and entry.get("llm_model") == expected_model):
                        valid_matches.append(candidate)
                unique_matches = {
                    hashlib.sha256(json.dumps(candidate, sort_keys=True, separators=(",", ":"),
                                             ensure_ascii=False).encode("utf-8")).hexdigest(): candidate
                    for candidate in valid_matches
                }
                if len(unique_matches) == 1:
                    cached = next(iter(unique_matches.values()))
            if cached is not None:
                units.append(cached)
                resumed += 1
                ledger.append(_ledger_record(row, cached, checkpoint_reused=True,
                                             analysis_code_fingerprint=analysis_fingerprint,
                                             llm_provider=expected_provider, llm_model=expected_model))
                continue
            if _EVALUATION_LLM_TRANSPORT.is_stopped:
                pending_source_units.append({
                    "repo_id": str(row.get("repo_id", "")),
                    "commit_sha": str(row.get("commit_sha", "")),
                    "file": norm(str(row.get("file", ""))),
                    "source_path": str(row.get("source_path", "")),
                })
                ledger.append(_ledger_record(
                    row, None, checkpoint_reused=False,
                    analysis_code_fingerprint=analysis_fingerprint,
                    llm_provider=expected_provider, llm_model=expected_model,
                    pending_reason=_EVALUATION_LLM_TRANSPORT.stop_reason,
                ))
                continue
            report = make_orchestrator().analyze(source_unit, AnalysisOptions(
                run_custom_analyzer=True,
                run_bandit=True,
                run_ast_context=True,
                run_evidence_validation=True,
                run_finding_reconciliation=True,
                run_decision_policy=True,
                run_remediation=False,
                run_llm_review=True,
                run_id=f"phase3-b3-b4-{split}",
            ))
            serialized = report.to_dict()
            details = {item["finding_id"]: item for item in serialized["findings"]}
            findings = []
            for finding in report.findings:
                detail = details[finding.finding_id]
                findings.append({
                    "finding_id": finding.finding_id,
                    "repo_id": row["repo_id"],
                    "commit_sha": row["commit_sha"],
                    "file": norm(rel_file),
                    "line": finding.start_line,
                    "detector_id": finding.detector_id,
                    "category": finding.category,
                    "title": finding.title,
                    "evidence_grade": finding.evidence_grade.value,
                    "detector_metadata": detail["detector_metadata"],
                })
            digest = hashlib.sha256(json.dumps(
                findings, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")).hexdigest()
            unit = {
                "repo_id": row["repo_id"],
                "commit_sha": row["commit_sha"],
                "file": norm(rel_file),
                "source_path": source_path,
                "source_sha256_raw": raw_source_hash,
                "source_hash": source_unit.source_hash,
                "analysis_code_fingerprint": analysis_fingerprint,
                "detector_output_sha256": digest,
                "findings": findings,
                "report_metadata": serialized["metadata"],
            }
            units.append(unit)
            after_attempts, after_retries = _EVALUATION_LLM_TRANSPORT.counters()
            ledger.append(_ledger_record(
                row, unit, checkpoint_reused=False,
                request_attempts=after_attempts - before_attempts,
                retry_attempts=after_retries - before_retries,
                analysis_code_fingerprint=analysis_fingerprint,
                llm_provider=expected_provider, llm_model=expected_model,
            ))
            if not _report_has_stage_failures(serialized["metadata"]):
                _append_scan_checkpoint(
                    checkpoint_path, cache_key, unit,
                    provider=expected_provider, model=expected_model,
                    analysis_code_fingerprint=analysis_fingerprint,
                )
                cached_units[cache_key] = {
                    "schema": CACHE_SCHEMA, "cache_key": cache_key,
                    "analysis_code_fingerprint": analysis_fingerprint,
                    "llm_provider": expected_provider, "llm_model": expected_model, "unit": unit,
                }
        except Exception as exc:
            failure = {
                "repo_id": row.get("repo_id", ""),
                "commit_sha": row.get("commit_sha", ""),
                "file": rel_file,
                "source_path": source_path,
                "error_type": type(exc).__name__,
                "message": str(exc)[:500],
            }
            failures.append(failure)
            after_attempts, after_retries = _EVALUATION_LLM_TRANSPORT.counters()
            ledger.append(_ledger_record(
                row, None, checkpoint_reused=False,
                request_attempts=after_attempts - before_attempts,
                retry_attempts=after_retries - before_retries,
                scan_failure=failure,
                analysis_code_fingerprint=analysis_fingerprint,
                llm_provider=expected_provider, llm_model=expected_model,
            ))
    ledger.sort(key=lambda item: (item["repo_id"], item["commit_sha"], item["file"], item["source_path"]))
    stage_failure_counts: Counter[str] = Counter()
    for item in ledger:
        for failure in item["failures"]:
            stage_failure_counts[str(failure.get("detector_id", failure.get("stage", "source_or_report")))] += 1
    return {"units": units, "failures": failures, "skipped": skipped, "resumed_units": resumed,
            "ledger": ledger, "stage_failure_counts": dict(sorted(stage_failure_counts.items())),
            "execution_stopped": _EVALUATION_LLM_TRANSPORT.is_stopped,
            "stop_reason": _EVALUATION_LLM_TRANSPORT.stop_reason,
            "pending_source_units": pending_source_units}


def _candidate_locations(units: Sequence[Mapping[str, Any]]) -> tuple[
    list[dict[str, Any]], int, dict[tuple[str, str, str, int], list[str]],
    dict[tuple[str, str, str, int], list[dict[str, Any]]],
]:
    raw: list[dict[str, Any]] = []
    finding_ids: dict[tuple[str, str, str, int], list[str]] = defaultdict(list)
    policy_records: dict[tuple[str, str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for unit in units:
        metadata = unit["report_metadata"]
        policy_stage = metadata.get("decision_policy", {})
        decisions = policy_stage.get("decisions", {}) if isinstance(policy_stage, Mapping) else {}
        for finding in unit["findings"]:
            if (finding["detector_id"].split(":", 1)[0] == "baseline_pattern_rules"
                    and finding["category"].casefold() == "reliability"):
                continue
            row = {
                "repo_id": finding["repo_id"], "commit_sha": finding["commit_sha"],
                "file": finding["file"], "line": finding["line"],
                "finding_id": finding["finding_id"],
            }
            raw.append(row)
            key = (row["repo_id"], row["commit_sha"], row["file"], row["line"])
            decision = decisions.get(finding["finding_id"], {})
            decision = decision if isinstance(decision, Mapping) else {}
            outcome = str(decision.get("outcome", "MISSING"))
            finding_ids[key].append(outcome)
            policy_records[key].append({
                "finding_id": str(finding["finding_id"]),
                "outcome": outcome,
                "reason_codes": sorted(set(decision.get("reason_codes", ()))),
                "validation_status": decision.get("validation_status", "MISSING"),
                "evidence_grade": decision.get("evidence_grade", "UNASSESSED"),
            })
    unique, duplicates = dedupe(raw)
    for records in policy_records.values():
        records.sort(key=lambda item: (item["finding_id"], item["outcome"]))
    return unique, duplicates, finding_ids, policy_records


def _location_policy_outcome(outcomes: Sequence[str]) -> str:
    """Collapse duplicate-location policy records conservatively and deterministically."""
    if "HUMAN_REVIEW" in outcomes:
        return "REPORT"
    if "CONFLICT_REVIEW" in outcomes:
        return "ABSTAIN_CONFLICT"
    if "ABSTAIN" in outcomes or "MISSING" in outcomes or not outcomes:
        return "ABSTAIN"
    if all(item == "UNSUPPORTED_EVIDENCE" for item in outcomes):
        return "REJECT"
    return "ABSTAIN"


def _metrics(predictions: Sequence[Mapping[str, Any]], truth: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    return match(list(predictions), list(truth))


def compare_conditions(
    units: Sequence[Mapping[str, Any]],
    truth: Sequence[Mapping[str, Any]],
    *,
    scan_failures: Sequence[Mapping[str, Any]] = (),
    skipped: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Score B3/B4 from shared detector output and evaluation-only labels."""
    b3, duplicate_count, outcomes_by_location, policy_records_by_location = _candidate_locations(units)
    b4 = []
    status_counts: Counter[str] = Counter()
    policy_outcome_counts: Counter[str] = Counter()
    policy_reason_counts: Counter[str] = Counter()
    candidate_outcome_records: list[dict[str, Any]] = []
    for candidate in b3:
        key = (candidate["repo_id"], candidate["commit_sha"], candidate["file"], candidate["line"])
        raw_outcomes = outcomes_by_location.get(key, ())
        status = _location_policy_outcome(raw_outcomes)
        status_counts[status] += 1
        policy_outcome_counts.update(raw_outcomes or ("MISSING",))
        for record in policy_records_by_location.get(key, ()):
            policy_reason_counts.update(record["reason_codes"])
        metric_status = {
            "REPORT": "REPORT",
            "ABSTAIN_CONFLICT": "CONFLICT_REVIEW",
            "REJECT": "UNSUPPORTED_EVIDENCE",
            "ABSTAIN": "ABSTAIN",
        }[status]
        candidate_outcome_records.append({
            **candidate,
            "policy_findings": policy_records_by_location.get(key, []),
            "policy_outcomes": sorted(set(raw_outcomes)) or ["MISSING"],
            "location_outcome": metric_status,
        })
        if status == "REPORT":
            b4.append(candidate)

    validation_counts: Counter[str] = Counter()
    disagreement_count = 0
    conflict_policy_decisions = 0
    stage_failures: list[dict[str, Any]] = list(scan_failures)
    for unit in units:
        metadata = unit["report_metadata"]
        for result in metadata.get("validation_results", {}).values():
            validation_counts[f"status:{result.get('status', 'MISSING')}"] += 1
            validation_counts[f"grade:{result.get('evidence_grade', 'UNASSESSED')}"] += 1
        reconciliation = metadata.get("finding_reconciliation", {})
        disagreement_count += len(reconciliation.get("assessment_disagreements", []))
        conflict_policy_decisions += sum(
            1 for item in metadata.get("decision_policy", {}).get("decisions", {}).values()
            if item.get("outcome") == "CONFLICT_REVIEW"
        )
        stage_failures.extend(metadata.get("detector_failures", []))
        stage_failures.extend(metadata.get("validation_failures", []))
        if reconciliation.get("status") == "ERROR":
            stage_failures.append({"stage": "reconciliation", **reconciliation})
        policy = metadata.get("decision_policy", {})
        if isinstance(policy, Mapping) and policy.get("status") == "ERROR":
            stage_failures.append({"stage": "decision_policy", **policy})

    candidate_count = len(b3)
    b3_metrics = _metrics(b3, truth)
    b4_metrics = _metrics(b4, truth)
    b3_metrics.update({
        "coverage": 1.0 if candidate_count else None,
        "abstention_rate": 0.0,
        "selective_precision": b3_metrics["precision"] if b3 else None,
        "selective_risk": 1.0 - b3_metrics["precision"] if b3 else None,
        "abstentions": 0,
        "candidate_locations": candidate_count,
    })
    non_abstain = status_counts["REPORT"] + status_counts["REJECT"]
    b4_metrics.update({
        "coverage": non_abstain / candidate_count if candidate_count else 0.0,
        "abstention_rate": (status_counts["ABSTAIN"] + status_counts["ABSTAIN_CONFLICT"]) / candidate_count if candidate_count else 0.0,
        "selective_precision": b4_metrics["precision"] if b4 else None,
        "selective_risk": 1.0 - b4_metrics["precision"] if b4 else None,
        "abstentions": status_counts["ABSTAIN"] + status_counts["ABSTAIN_CONFLICT"],
        "candidate_locations": candidate_count,
        "reported_locations": status_counts["REPORT"],
        "rejected_locations": status_counts["REJECT"],
    })
    stage_failure_counts: Counter[str] = Counter()
    for failure in stage_failures:
        stage_failure_counts[str(failure.get("stage", failure.get("detector_id", "source_or_report")))] += 1
    return {
        "status": "COMPLETE" if not stage_failures else "INCOMPLETE",
        "matching_protocol": "Phase 1 location-only protocol: exact (repo, commit, normalized file, line) dedup; same identity and +/-10-line one-to-one maximum-cardinality matching; no CWE/category condition.",
        "b3": b3_metrics,
        "b4": b4_metrics,
        "b4_policy_location_outcomes": dict(sorted(status_counts.items())),
        "b4_candidate_outcome_accounting": {
            "candidate_locations": candidate_outcome_records,
            "finding_policy_outcome_counts": dict(sorted(policy_outcome_counts.items())),
            "finding_policy_reason_counts": dict(sorted(policy_reason_counts.items())),
            "location_outcome_counts": dict(sorted(Counter(item["location_outcome"] for item in candidate_outcome_records).items())),
            "stage_failures_are_separate_from_candidate_abstentions": True,
        },
        "validation_outcomes": dict(sorted(validation_counts.items())),
        "assessment_conflicts": disagreement_count,
        "conflict_policy_decisions": conflict_policy_decisions,
        "exact_location_duplicates_collapsed": duplicate_count,
        "source_units_analyzed": len(units),
        "source_unit_failures": list(scan_failures),
        "skipped_source_units": list(skipped),
        "stage_failure_count": len(stage_failures),
        "stage_failure_counts": dict(sorted(stage_failure_counts.items())),
        "stage_failures": stage_failures,
        "unscanned_truth_positive_records_are_fn": True,
        "strict_cwe_metrics": "omitted; no cross-detector CWE mapping is established",
    }


def _load_truth(split: str) -> list[dict[str, Any]]:
    """Evaluation-only label reader; call only after all analysis completes."""
    rows: list[dict[str, Any]] = []
    with (DATA / f"{split}.jsonl").open(encoding="utf-8") as stream:
        for raw in stream:
            if not raw.strip():
                continue
            item = json.loads(raw)
            if not str(item.get("file", "")).casefold().endswith(".py"):
                continue
            try:
                start, end = int(item["start_line"]), int(item["end_line"])
            except (KeyError, TypeError, ValueError):
                continue
            rows.append({
                "repo_id": item["repo_id"], "commit_sha": item["commit_sha"],
                "file": norm(item["file"]), "start": start, "end": end,
                "vulnerable": bool(item["is_vulnerable"]), "finding_id": item["finding_id"],
            })
    return rows


def evaluate_split(split: str, *, output_dir: Path | None = None) -> dict[str, Any]:
    rows = _index_rows(split)
    result_dir = output_dir or OUTPUT
    checkpoint_path = result_dir / "checkpoints" / f"{split}.jsonl"
    scanned = scan_split(split, rows=rows, checkpoint_path=checkpoint_path)
    ledger_path = result_dir / "ledgers" / f"{split}.jsonl"
    _write_evaluation_ledger(ledger_path, scanned.get("ledger", ()))
    # Labels are opened only after scan_split has returned and all detector calls ended.
    truth = _load_truth(split)
    result = compare_conditions(
        scanned["units"], truth,
        scan_failures=scanned["failures"], skipped=scanned["skipped"],
    )
    try:
        ledger_reference = ledger_path.relative_to(ROOT).as_posix()
    except ValueError:
        ledger_reference = str(ledger_path)
    result.update({
        "split": split,
        "repositories_indexed": len({row.get("repo_id") for row in rows}),
        "source_index_rows": len(rows),
        "python_source_units_indexed": sum(Path(row.get("file", "")).suffix.casefold() == ".py" for row in rows),
        "resumed_source_units": scanned.get("resumed_units", 0),
        "evaluation_stopped": scanned.get("execution_stopped", False),
        "evaluation_stop_reason": scanned.get("stop_reason"),
        "pending_source_units": scanned.get("pending_source_units", []),
        "pending_source_unit_count": len(scanned.get("pending_source_units", [])),
        "evaluation_ledger": ledger_reference,
        "source_ledger_records": len(scanned.get("ledger", ())),
        "source_stage_failure_counts": scanned.get("stage_failure_counts", {}),
        "ground_truth_python_records": len(truth),
        "ground_truth_vulnerabilities": sum(item["vulnerable"] for item in truth),
        "ground_truth_traps": sum(not item["vulnerable"] for item in truth),
        "shared_detector_output_hashes": [unit["detector_output_sha256"] for unit in scanned["units"]],
    })
    return result


def write_outputs(results: Mapping[str, Mapping[str, Any]]) -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for split, result in results.items():
        (OUTPUT / f"{split}_b3_b4.json").write_text(
            json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
    aggregate = {
        "protocol": {
            "B3": "Original plan definition: ordinary hybrid; static-analyzer plus LLM findings with basic deduplication.",
            "B4": "Original plan definition: B3 plus source-grounding/location checks and uncertainty handling.",
            "B4_operationalization": "The same source units and single detector-output pass feed both conditions. B3 scores basic-deduplicated candidates. B4 uses the existing deterministic EvidenceValidator and DecisionEngine; only HUMAN_REVIEW locations are emitted as predictions, while conflict and abstention outcomes are counted separately.",
            "B4_policy_threshold": "The unchanged Phase 2 policy requires a recognized rule, SUPPORTED status, STRONG evidence and REPORT recommendation for HUMAN_REVIEW. This is more restrictive than checking location correspondence alone; non-AST findings with only identity/location/excerpt correspondence remain PARTIAL/INCONCLUSIVE. This operationalization is reported transparently and is not tuned for F1.",
            "B4_location_precedence": "A location with any HUMAN_REVIEW finding maps to REPORT; otherwise CONFLICT_REVIEW takes precedence, all UNSUPPORTED_EVIDENCE findings map to UNSUPPORTED_EVIDENCE, and missing/partial/ambiguous outcomes map to ABSTAIN. Per-finding outcomes and reasons remain available in candidate accounting.",
        },
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "bandit": _package_version("bandit"),
            "streamlit": _package_version("streamlit"),
            "llm_provider": _llm_configuration_summary()["provider"],
            "llm_model": _llm_configuration_summary()["model"],
            "api_key_value_recorded": False,
        },
        "splits": results,
        "limitations": [
            "Source units are annotated source-file subsets at pinned commits, not whole repository checkouts.",
            "Matching is location-only; it does not establish CWE correctness or exploitability.",
            "Ground-truth annotations may be incomplete; unmatched findings are counted as false positives under this protocol.",
            "Selective precision/risk describe policy-emitted review locations, not calibrated probabilities.",
            "Stage failures are separate from policy abstentions. Missing LLM output is not counted as an abstention and is not a candidate location; surviving detector output remains scored, while unmatched positives remain false negatives.",
            "A syntactically validated patch is not a confirmed security fix; remediation is outside B3/B4.",
        ],
    }
    (OUTPUT / "b3_b4_comparison.json").write_text(
        json.dumps(aggregate, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    with (OUTPUT / "b3_b4_comparison.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        fields = ["split", "condition", "predictions", "TP", "FP", "FN", "precision", "recall", "f1",
                  "coverage", "abstention_rate", "selective_precision", "selective_risk", "trap_hits",
                  "trap_hit_rate", "candidate_locations"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for split, result in results.items():
            for condition in ("b3", "b4"):
                metric = result[condition]
                writer.writerow({"split": split, "condition": condition.upper(),
                                 **{field: metric.get(field) for field in fields[2:]}})
    lines = [
        "# Phase 3 — B3 vs B4 Evaluation", "",
        "B3 follows the project plan: ordinary hybrid, static-analyzer plus LLM findings with basic deduplication. B4 follows the plan: B3 plus source-grounding/location checks and uncertainty handling. The B4 implementation uses the existing deterministic evidence validator and policy abstention; B3 and B4 share one detector-output pass per source unit. Only recognized, SUPPORTED, STRONG evidence with a REPORT recommendation becomes HUMAN_REVIEW; this existing policy gate is stricter than location correspondence alone and is not tuned for F1.", "",
        "Ground-truth labels are opened only after the split's detector and assessment calls finish. They are passed only to the evaluation matcher. The Phase 1 exact-location deduplication and one-to-one ±10-line matcher are reused. No CWE/category equivalence is inferred.", "",
        "Coverage is the proportion of basic-deduplicated candidate locations with a non-abstaining decision (REPORT or REJECT); ABSTAIN and CONFLICT_REVIEW contribute to abstention rate. Selective precision/risk and prediction metrics use HUMAN_REVIEW locations only. Stage failures are reported separately, and missing LLM outputs do not count as policy abstentions or enter the candidate denominator. These are triage metrics, not probabilities.", "",
        "| Split | Condition | N predictions | Precision | Recall | F1 | Coverage | Abstention | Selective precision | Selective risk | Trap hits | Conflicts | Failures |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for split, result in results.items():
        for condition in ("b3", "b4"):
            item = result[condition]
            fmt = lambda value: "—" if value is None else f"{value:.4f}"
            lines.append(
                f"| {split} | {condition.upper()} | {item['predictions']} | {fmt(item['precision'])} | {fmt(item['recall'])} | {fmt(item['f1'])} | {fmt(item['coverage'])} | {fmt(item['abstention_rate'])} | {fmt(item['selective_precision'])} | {fmt(item['selective_risk'])} | {item['trap_hits']} | {result['assessment_conflicts']} | {result['stage_failure_count']} |"
            )
    lines += ["", "## Reproduction", "", "Set `OPENAI_API_KEY` in the environment or `.streamlit/secrets.toml`; optionally configure `PHASE2_LLM_MODEL` and `PHASE2_LLM_API_URL`. This sends the public benchmark source snippets to the configured provider. Run `python phase3_evaluation/evaluate_b3_b4.py --split all`. The script pins repository commit identities from the existing source index, writes per-split JSON and comparison JSON/CSV, and never executes source applications.", "", "## Limitations", "", "Report incomplete or failed source units and detector/validation/policy stage failures alongside all scores. Unscanned annotated positives remain false negatives. LLM generations can vary by provider/model even at temperature zero; detector-output hashes are saved to identify the shared candidates. Validation outcomes and policy decisions are deterministic given those candidate outputs. No tuning is performed on validation or test data; any policy changes must use development data only.", ""]
    (OUTPUT / "B3_B4_COMPARISON.md").write_text("\n".join(lines), encoding="utf-8")


def _package_version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("development", "validation", "test", "all"), default="all")
    parser.add_argument("--preflight", action="store_true", help="Check data and credential readiness without scanning source or reading labels.")
    args = parser.parse_args()
    if args.preflight:
        llm_summary = _llm_configuration_summary()
        print(json.dumps({
            "credential_configured": llm_summary["credential_configured"],
            "llm_provider": llm_summary["provider"],
            "llm_model": llm_summary["model"],
            "source_index_present": (DATA / "source_code" / "source_index.csv").is_file(),
            "splits": args.split,
            "labels_read": False,
        }, sort_keys=True, indent=2))
        return
    if not configured_api_key():
        provider = _llm_configuration_summary()["provider"]
        credential_name = {
            "google": "GOOGLE_API_KEY or GEMINI_API_KEY",
            "gemini": "GEMINI_API_KEY",
        }.get(provider, "OPENAI_API_KEY")
        raise SystemExit(
            f"B3/B4 evaluation requires {credential_name} in the environment or Streamlit secrets. "
            "No source was scanned and no ground-truth labels were read. Configure credentials, then rerun."
        )
    splits = ("development", "validation", "test") if args.split == "all" else (args.split,)
    outputs = {split: evaluate_split(split) for split in splits}
    write_outputs(outputs)
    print(json.dumps({split: {"status": item["status"], "b3": item["b3"], "b4": item["b4"],
                              "failures": item["stage_failure_count"]}
                      for split, item in outputs.items()}, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
