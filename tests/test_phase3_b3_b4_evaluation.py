"""Synthetic regression tests for the B3/B4 evaluation harness."""

from __future__ import annotations

import json
import tempfile
import unittest
import hashlib
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

from phase2.models import AnalysisReport, Decision, Evidence, EvidenceGrade, Finding, SourceUnit
from bandit_runner import scan_with_bandit
from phase3_evaluation.evaluate_b3_b4 import (
    _default_orchestrator,
    RateLimitedRetryTransport,
    compare_conditions,
    configured_api_key,
    evaluate_split,
    _analysis_code_fingerprint,
    _ledger_record,
    _validated_checkpoint_unit,
    scan_split,
)


def unit(findings, decisions, *, conflicts=(), validation=()):
    return {
        "repo_id": "synthetic-repo",
        "commit_sha": "synthetic-commit",
        "file": "src/example.py",
        "source_path": "development/synthetic/src/example.py",
        "findings": findings,
        "report_metadata": {
            "decision_policy": {"decisions": decisions},
            "finding_reconciliation": {"assessment_disagreements": list(conflicts)},
            "validation_results": {f"f{i}": result for i, result in enumerate(validation)},
            "detector_failures": [],
            "validation_failures": [],
        },
    }


def finding(fid, line, *, detector="ast_context:AST_BUILTIN_EVAL", category="Dynamic execution"):
    return {
        "finding_id": fid,
        "repo_id": "synthetic-repo",
        "commit_sha": "synthetic-commit",
        "file": "src/example.py",
        "line": line,
        "detector_id": detector,
        "category": category,
        "title": "synthetic candidate",
        "evidence_grade": "UNASSESSED",
        "detector_metadata": {"rule_id": "synthetic"},
    }


class EvaluationHarnessTests(unittest.TestCase):
    def test_bandit_subprocess_preserves_multilingual_unicode_source(self):
        source = '# celebration 🎉; café; 東京; Ελληνικά\nvalue = eval("café 東京 Ελληνικά 🎉")\n'
        findings = scan_with_bandit(source)
        eval_findings = [finding for finding in findings if "eval(" in finding.evidence]
        self.assertTrue(eval_findings)
        self.assertEqual(eval_findings[0].evidence, 'value = eval("café 東京 Ελληνικά 🎉")')

    def test_evaluation_transport_caps_request_starts_at_ten_per_minute(self):
        now = [0.0]
        starts = []
        sleeps = []

        def sleeper(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        def transport(_request, _timeout, _limit):
            starts.append(now[0])
            return b"{}"

        limited = RateLimitedRetryTransport(transport, clock=lambda: now[0], sleeper=sleeper)
        request = Request("https://example.test", method="POST")
        limited(request, 10, 100)
        limited(request, 10, 100)
        self.assertEqual(starts, [0.0, 6.0])
        self.assertEqual(sleeps, [6.0])

    def test_evaluation_transport_honors_retry_after_for_429_and_503(self):
        for status in (429, 503):
            with self.subTest(status=status):
                now = [0.0]
                starts = []
                sleeps = []
                attempts = [0]

                def sleeper(seconds):
                    sleeps.append(seconds)
                    now[0] += seconds

                def transport(_request, _timeout, _limit):
                    starts.append(now[0])
                    attempts[0] += 1
                    if attempts[0] == 1:
                        raise HTTPError("https://example.test", status, "retry", {"Retry-After": "8"}, None)
                    return b"ok"

                limited = RateLimitedRetryTransport(transport, clock=lambda: now[0], sleeper=sleeper)
                self.assertEqual(limited(Request("https://example.test"), 10, 100), b"ok")
                self.assertEqual(starts, [0.0, 8.0])
                self.assertEqual(sleeps, [8.0])
                self.assertEqual(limited.counters(), (2, 1))

    def test_provider_retries_are_bounded_and_backoff_is_deterministic(self):
        now = [0.0]
        attempts = []
        sleeps = []

        def sleeper(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        def throttled(_request, _timeout, _limit):
            attempts.append(now[0])
            raise HTTPError("https://example.test", 429, "retry", {}, None)

        limited = RateLimitedRetryTransport(throttled, clock=lambda: now[0], sleeper=sleeper,
                                            jitter=lambda low, _high: low)
        with self.assertRaises(HTTPError) as caught:
            limited(Request("https://example.test"), 10, 100)
        caught.exception.close()
        self.assertEqual(len(attempts), 3)  # initial request plus two retries
        self.assertEqual(attempts, [0.0, 6.0, 12.0])
        self.assertEqual(sleeps, [0.5, 5.5, 1.0, 5.0])  # jittered backoff plus 10-RPM pacing

    def test_retry_after_over_limit_stops_without_retry(self):
        attempts = []
        limited = RateLimitedRetryTransport(
            lambda *_: (attempts.append(1) or (_ for _ in ()).throw(
                HTTPError("https://example.test", 429, "retry", {"Retry-After": "301"}, None))),
            sleeper=lambda _seconds: self.fail("must not wait beyond configured maximum"),
            jitter=lambda low, _high: low,
        )
        with self.assertRaises(HTTPError) as caught:
            limited(Request("https://example.test"), 10, 100)
        caught.exception.close()
        self.assertEqual(len(attempts), 1)
        self.assertEqual(limited.stop_reason, "RETRY_AFTER_EXCEEDS_MAX_WAIT")

    def test_http_date_retry_after_is_parsed_and_non_retriable_error_is_not_retried(self):
        requested = datetime.now(timezone.utc) + timedelta(seconds=8)
        error = HTTPError("https://example.test", 503, "busy",
                          {"Retry-After": format_datetime(requested, usegmt=True)}, None)
        parsed = RateLimitedRetryTransport._retry_after_seconds(error)
        error.close()
        self.assertIsNotNone(parsed)
        self.assertGreaterEqual(parsed, 6.0)

        attempts = []

        def bad_request(*_):
            attempts.append(1)
            raise HTTPError("https://example.test", 400, "bad request", {}, None)

        limited = RateLimitedRetryTransport(bad_request, jitter=lambda low, _high: low)
        with self.assertRaises(HTTPError) as caught:
            limited(Request("https://example.test"), 10, 100)
        caught.exception.close()
        self.assertEqual(len(attempts), 1)
        self.assertEqual(limited.counters(), (1, 0))

    def test_provider_circuit_breaker_stops_repeated_transient_errors(self):
        attempts = []
        now = [0.0]

        def transport(*_):
            attempts.append(now[0])
            raise HTTPError("https://example.test", 503, "busy", {}, None)

        limited = RateLimitedRetryTransport(
            transport, clock=lambda: now[0], sleeper=lambda seconds: now.__setitem__(0, now[0] + seconds),
            jitter=lambda low, _high: low, circuit_breaker_threshold=3,
        )
        with self.assertRaises(HTTPError) as caught:
            limited(Request("https://example.test"), 10, 100)
        caught.exception.close()
        self.assertEqual(len(attempts), 3)
        self.assertEqual(limited.counters(), (3, 2))
        self.assertEqual(limited.stop_reason, "PROVIDER_CIRCUIT_BREAKER_OPEN")
        with self.assertRaisesRegex(RuntimeError, "PROVIDER_CIRCUIT_BREAKER_OPEN"):
            limited(Request("https://example.test"), 10, 100)
        self.assertEqual(len(attempts), 3)

    def test_successful_source_units_resume_without_reanalysis(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_file = root / "repo" / "src.py"
            source_file.parent.mkdir()
            source_file.write_text("value = 1\n", encoding="utf-8")
            checkpoint = root / "cache" / "development.jsonl"
            row = {"repo_id": "resume-repo", "commit_sha": "resume-commit", "split": "development",
                   "status": "downloaded", "file": "src.py", "source_path": "repo/src.py",
                   "is_vulnerable": True, "ground_truth_description": "must not be cached"}
            calls = []

            class FakeOrchestrator:
                def analyze(self, source, _options):
                    calls.append(source.source_hash)
                    return AnalysisReport(source_unit=source, findings=(), metadata={
                        "detectors_succeeded": ["baseline_pattern_rules", "bandit", "ast_context", "llm_review"],
                        "validation_results": {},
                        "finding_reconciliation": {"schema_version": "1.0"},
                        "decision_policy": {"schema_version": "1.0", "policy_version": "test", "decisions": {}},
                    })

            first = scan_split("development", rows=[row], source_root=root,
                               orchestrator_factory=FakeOrchestrator, checkpoint_path=checkpoint)
            second = scan_split("development", rows=[row], source_root=root,
                                orchestrator_factory=lambda: self.fail("successful unit should resume"),
                                checkpoint_path=checkpoint)
            self.assertEqual(len(calls), 1)
            self.assertEqual(first["units"], second["units"])
            self.assertEqual(second["resumed_units"], 1)
            self.assertNotIn("ground_truth_description", checkpoint.read_text(encoding="utf-8"))

    def test_circuit_stop_preserves_valid_checkpoint_and_marks_remaining_pending(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "repo").mkdir()
            (root / "repo" / "cached.py").write_text("value = 1\n", encoding="utf-8")
            (root / "repo" / "pending.py").write_text("value = 2\n", encoding="utf-8")
            checkpoint = root / "cache" / "development.jsonl"
            rows = [
                {"repo_id": "r", "commit_sha": "c", "split": "development", "status": "downloaded",
                 "file": "cached.py", "source_path": "repo/cached.py"},
                {"repo_id": "r", "commit_sha": "c", "split": "development", "status": "downloaded",
                 "file": "pending.py", "source_path": "repo/pending.py"},
            ]

            class SuccessfulOrchestrator:
                def analyze(self, source, _options):
                    return AnalysisReport(source_unit=source, findings=(), metadata={
                        "detectors_succeeded": ["baseline_pattern_rules", "bandit", "ast_context", "llm_review"],
                        "validation_results": {}, "finding_reconciliation": {"schema_version": "1"},
                        "decision_policy": {"schema_version": "1", "policy_version": "test", "decisions": {}},
                    })

            module = __import__("phase3_evaluation.evaluate_b3_b4", fromlist=["_EVALUATION_LLM_TRANSPORT"])
            transport = RateLimitedRetryTransport(lambda *_: b"unused", jitter=lambda low, _high: low)
            with patch.object(module, "_EVALUATION_LLM_TRANSPORT", transport):
                first = scan_split("development", rows=rows[:1], source_root=root,
                                   orchestrator_factory=SuccessfulOrchestrator, checkpoint_path=checkpoint)
                checkpoint_before = checkpoint.read_bytes()
                transport.stop_reason = "PROVIDER_CIRCUIT_BREAKER_OPEN"
                second = scan_split("development", rows=rows, source_root=root,
                                    orchestrator_factory=lambda: self.fail("pending source must not be analyzed"),
                                    checkpoint_path=checkpoint)
            self.assertEqual(first["resumed_units"], 0)
            self.assertEqual(second["resumed_units"], 1)
            self.assertEqual(second["pending_source_units"][0]["file"], "pending.py")
            self.assertEqual(second["ledger"][-1]["status"], "PENDING_PROVIDER_STOP")
            self.assertEqual(checkpoint.read_bytes(), checkpoint_before)

    def test_scan_stops_after_provider_circuit_and_records_remaining_units(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "repo").mkdir()
            for name in ("one.py", "two.py", "three.py"):
                (root / "repo" / name).write_text("value = 1\n", encoding="utf-8")
            rows = [{"repo_id": "r", "commit_sha": "c", "split": "development", "status": "downloaded",
                     "file": name, "source_path": f"repo/{name}"} for name in ("one.py", "two.py", "three.py")]
            attempts = []
            clock = [0.0]

            def throttled(*_):
                attempts.append(clock[0])
                raise HTTPError("https://example.test", 429, "limited", {}, None)

            module = __import__("phase3_evaluation.evaluate_b3_b4", fromlist=["_EVALUATION_LLM_TRANSPORT"])
            limited = RateLimitedRetryTransport(
                throttled, clock=lambda: clock[0], sleeper=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
                jitter=lambda low, _high: low, circuit_breaker_threshold=3,
            )

            class FailingOrchestrator:
                def analyze(self, _source, _options):
                    try:
                        limited(Request("https://example.test"), 10, 100)
                    except HTTPError as error:
                        error.close()
                        raise

            with patch.object(module, "_EVALUATION_LLM_TRANSPORT", limited):
                result = scan_split("development", rows=rows, source_root=root,
                                    orchestrator_factory=FailingOrchestrator)
            self.assertEqual(len(attempts), 3)
            self.assertTrue(result["execution_stopped"])
            self.assertEqual(result["stop_reason"], "PROVIDER_CIRCUIT_BREAKER_OPEN")
            self.assertEqual(len(result["pending_source_units"]), 2)
            self.assertEqual([row["status"] for row in result["ledger"]],
                             ["FAILED", "PENDING_PROVIDER_STOP", "PENDING_PROVIDER_STOP"])

    def test_identity_fallback_reuses_only_exact_fingerprint_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_file = root / "repo" / "src.py"
            source_file.parent.mkdir()
            source_file.write_text("value = eval(user_input)\n", encoding="utf-8")
            checkpoint = root / "cache" / "development.jsonl"
            row = {"repo_id": "legacy-repo", "commit_sha": "legacy-commit", "split": "development",
                   "status": "downloaded", "file": "src.py", "source_path": "repo/src.py"}

            class GeminiOrchestrator:
                def analyze(self, source, _options):
                    excerpt = source.source.rstrip("\n")
                    finding = Finding(
                        file=source.file, commit_sha=source.commit_sha, source_hash=source.source_hash,
                        start_line=1, end_line=1, category="Dynamic execution", title="eval candidate",
                        evidence=Evidence(1, 1, excerpt, "llm_review", {"rule_id": "python.eval"}),
                        detector_id="llm_review:gemini", detector_metadata={
                            "provider_id": "gemini", "model": "gemini-3.5-flash-lite",
                        },
                        decision=Decision.ABSTAIN, evidence_grade=EvidenceGrade.UNASSESSED,
                    )
                    return AnalysisReport(source_unit=source, findings=(finding,), metadata={
                        "detectors_succeeded": ["baseline_pattern_rules", "bandit", "ast_context", "llm_review"],
                        "validation_results": {finding.finding_id: {
                            "status": "INCONCLUSIVE", "evidence_grade": "PARTIAL",
                            "recommended_decision": "ABSTAIN", "validation_reasons": [],
                            "missing_evidence": [], "supporting_observations": [],
                        }},
                        "finding_reconciliation": {"schema_version": "1.0"},
                        "decision_policy": {"schema_version": "1.0", "policy_version": "test", "decisions": {
                            finding.finding_id: {"outcome": "ABSTAIN", "recommended_decision": "ABSTAIN",
                                                 "reason_codes": []},
                        }},
                    })

            with patch.dict("os.environ", {
                "LLM_PROVIDER": "gemini", "GEMINI_MODEL": "gemini-3.5-flash-lite",
            }, clear=True):
                first = scan_split("development", rows=[row], source_root=root,
                                   orchestrator_factory=GeminiOrchestrator, checkpoint_path=checkpoint)
                # Identity fallback may repair a stale lookup key only when the
                # checkpoint explicitly retains the exact analysis fingerprint.
                entry = json.loads(checkpoint.read_text(encoding="utf-8").strip())
                entry["cache_key"] = "0" * 64
                checkpoint.write_text(json.dumps(entry, sort_keys=True) + "\n", encoding="utf-8")
                second = scan_split("development", rows=[row], source_root=root,
                                    orchestrator_factory=lambda: self.fail("valid result should be reused"),
                                    checkpoint_path=checkpoint)
            self.assertEqual(first["units"], second["units"])
            self.assertEqual(second["resumed_units"], 1)

    def test_identity_fallback_rejects_fingerprint_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_file = root / "repo" / "src.py"
            source_file.parent.mkdir()
            source_file.write_text("value = 1\n", encoding="utf-8")
            checkpoint = root / "cache" / "development.jsonl"
            row = {"repo_id": "strict-repo", "commit_sha": "strict-commit", "split": "development",
                   "status": "downloaded", "file": "src.py", "source_path": "repo/src.py"}
            calls = []

            class FakeOrchestrator:
                def analyze(self, source, _options):
                    calls.append(source.source_hash)
                    return AnalysisReport(source_unit=source, findings=(), metadata={
                        "detectors_succeeded": ["baseline_pattern_rules", "bandit", "ast_context", "llm_review"],
                        "validation_results": {},
                        "finding_reconciliation": {"schema_version": "1.0"},
                        "decision_policy": {"schema_version": "1.0", "policy_version": "test", "decisions": {}},
                    })

            first = scan_split("development", rows=[row], source_root=root,
                               orchestrator_factory=FakeOrchestrator, checkpoint_path=checkpoint)
            resumed_counts = []
            for field, invalid_value in (("analysis_code_fingerprint", "stale-fingerprint"),
                                         ("llm_provider", "wrong-provider"),
                                         ("llm_model", "wrong-model")):
                entry = json.loads(checkpoint.read_text(encoding="utf-8").strip().splitlines()[-1])
                entry["cache_key"] = "1" * 64
                entry[field] = invalid_value
                if field == "analysis_code_fingerprint":
                    entry["unit"]["analysis_code_fingerprint"] = invalid_value
                checkpoint.write_text(json.dumps(entry, sort_keys=True) + "\n", encoding="utf-8")
                result = scan_split("development", rows=[row], source_root=root,
                                    orchestrator_factory=FakeOrchestrator, checkpoint_path=checkpoint)
                resumed_counts.append(result["resumed_units"])
            self.assertEqual(len(calls), 4)
            self.assertEqual(first["resumed_units"], 0)
            self.assertEqual(resumed_counts, [0, 0, 0])

    def test_checkpoint_validation_requires_hashes_and_completed_stages(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict("os.environ", {}, clear=True), \
             patch("phase3_evaluation.evaluate_b3_b4._llm_configuration_summary", return_value={
                 "provider": "openai", "model": "gpt-4o-mini", "credential_configured": False,
             }):
            root = Path(directory)
            source_file = root / "repo" / "src.py"
            source_file.parent.mkdir()
            source_file.write_text("value = 1\n", encoding="utf-8")
            checkpoint = root / "cache" / "development.jsonl"
            row = {"repo_id": "checks-repo", "commit_sha": "checks-commit", "split": "development",
                   "status": "downloaded", "file": "src.py", "source_path": "repo/src.py"}

            class FakeOrchestrator:
                def analyze(self, source, _options):
                    return AnalysisReport(source_unit=source, findings=(), metadata={
                        "detectors_succeeded": ["baseline_pattern_rules", "bandit", "ast_context", "llm_review"],
                        "validation_results": {},
                        "finding_reconciliation": {"schema_version": "1.0"},
                        "decision_policy": {"schema_version": "1.0", "policy_version": "test", "decisions": {}},
                    })

            scan_split("development", rows=[row], source_root=root,
                       orchestrator_factory=FakeOrchestrator, checkpoint_path=checkpoint)
            entry = json.loads(checkpoint.read_text(encoding="utf-8").strip())
            source = SourceUnit(source_file.read_text(encoding="utf-8"), "src.py", "checks-commit",
                                split="development")
            raw_hash = hashlib.sha256(source_file.read_bytes()).hexdigest()
            valid_args = {
                "raw_source_hash": raw_hash,
                "source_hash": source.source_hash,
                "analysis_code_fingerprint": _analysis_code_fingerprint(),
                "expected_provider": "openai_compatible",
                "expected_model": "gpt-4o-mini",
            }
            self.assertTrue(_validated_checkpoint_unit(entry["unit"], row, **valid_args)[0])

            mutations = (
                lambda item: item.update(source_sha256_raw="wrong"),
                lambda item: item.update(source_hash="wrong"),
                lambda item: item.update(detector_output_sha256="wrong"),
                lambda item: item["report_metadata"].update(detectors_succeeded=["baseline_pattern_rules"]),
                lambda item: item["report_metadata"].pop("validation_results"),
                lambda item: item["report_metadata"].pop("finding_reconciliation"),
                lambda item: item["report_metadata"].update(decision_policy={"decisions": {"unexpected": {}}}),
            )
            for mutate in mutations:
                with self.subTest(mutation=mutate):
                    candidate = json.loads(json.dumps(entry["unit"]))
                    mutate(candidate)
                    self.assertFalse(_validated_checkpoint_unit(candidate, row, **valid_args)[0])

    def test_gemini_environment_selects_real_adapter_without_exposing_key(self):
        with patch.dict("os.environ", {
            "LLM_PROVIDER": "gemini",
            "GEMINI_API_KEY": "synthetic-secret-not-for-output",
            "GEMINI_MODEL": "gemini-3.5-flash-lite",
        }, clear=True):
            orchestrator = _default_orchestrator()
            self.assertTrue(configured_api_key())
            self.assertEqual(orchestrator.llm_reviewer.provider_id, "gemini")
            self.assertEqual(orchestrator.llm_reviewer.model, "gemini-3.5-flash-lite")
            self.assertEqual(
                orchestrator.llm_reviewer.endpoint,
                "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            )

    def test_google_environment_selects_native_gemma_adapter_without_exposing_key(self):
        from phase2.llm import GoogleNativeLLMReviewer

        with patch.dict("os.environ", {
            "LLM_PROVIDER": "google",
            "GOOGLE_API_KEY": "synthetic-google-secret",
            "GOOGLE_MODEL": "gemma-4-31b-it",
        }, clear=True):
            orchestrator = _default_orchestrator()
            from phase3_evaluation.evaluate_b3_b4 import _llm_configuration_summary
            summary = _llm_configuration_summary()
        self.assertIsInstance(orchestrator.llm_reviewer, GoogleNativeLLMReviewer)
        self.assertEqual(orchestrator.llm_reviewer.provider_id, "google_native")
        self.assertEqual(orchestrator.llm_reviewer.model, "gemma-4-31b-it")
        self.assertTrue(orchestrator.llm_reviewer.endpoint.endswith("/gemma-4-31b-it:generateContent"))
        self.assertEqual(summary, {
            "provider": "google", "model": "gemma-4-31b-it", "credential_configured": True,
        })
        self.assertNotIn("synthetic-google-secret", json.dumps(summary))

    def test_google_preflight_supports_gemini_key_fallback(self):
        with patch.dict("os.environ", {
            "LLM_PROVIDER": "google", "GOOGLE_API_KEY": "", "GEMINI_API_KEY": "fallback-secret",
        }, clear=True):
            from phase3_evaluation.evaluate_b3_b4 import _llm_configuration_summary
            summary = _llm_configuration_summary()
        self.assertEqual(summary, {
            "provider": "google", "model": "gemma-4-26b-a4b-it", "credential_configured": True,
        })
        self.assertNotIn("fallback-secret", json.dumps(summary))

    def test_gemini_preflight_reports_presence_without_key_material(self):
        with patch.dict("os.environ", {
            "LLM_PROVIDER": "gemini",
            "GEMINI_API_KEY": "synthetic-secret-not-for-output",
            "GEMINI_MODEL": "gemini-3.5-flash-lite",
        }, clear=True):
            from phase3_evaluation.evaluate_b3_b4 import _llm_configuration_summary
            summary = _llm_configuration_summary()
        self.assertEqual(summary, {
            "provider": "gemini", "model": "gemini-3.5-flash-lite", "credential_configured": True,
        })
        self.assertNotIn("synthetic-secret-not-for-output", json.dumps(summary))

    def test_b3_and_b4_score_shared_candidates_with_abstention_accounting(self):
        findings = [finding("f1", 1), finding("f2", 1, detector="bandit:B307"),
                    finding("f3", 4), finding("f4", 6)]
        decisions = {
            "f1": {"outcome": "HUMAN_REVIEW"},
            "f2": {"outcome": "ABSTAIN"},
            "f3": {"outcome": "CONFLICT_REVIEW"},
            "f4": {"outcome": "UNSUPPORTED_EVIDENCE"},
        }
        report = unit(findings, decisions,
                      conflicts=({"disagreement_id": "dis_synthetic"},),
                      validation=({"status": "SUPPORTED", "evidence_grade": "STRONG"},))
        truth = [
            {"repo_id": "synthetic-repo", "commit_sha": "synthetic-commit", "file": "src/example.py",
             "start": 1, "end": 1, "vulnerable": True, "finding_id": "gt-1"},
            {"repo_id": "synthetic-repo", "commit_sha": "synthetic-commit", "file": "src/example.py",
             "start": 4, "end": 4, "vulnerable": False, "finding_id": "trap-1"},
            {"repo_id": "synthetic-repo", "commit_sha": "synthetic-commit", "file": "src/example.py",
             "start": 6, "end": 6, "vulnerable": True, "finding_id": "gt-2"},
        ]
        result = compare_conditions([report], truth)
        self.assertEqual(result["b3"]["predictions"], 3)  # duplicate line 1 collapsed
        self.assertEqual(result["b3"]["TP"], 2)
        self.assertEqual(result["exact_location_duplicates_collapsed"], 1)
        self.assertEqual(result["b4"]["predictions"], 1)
        self.assertEqual(result["b4"]["abstentions"], 1)
        self.assertEqual(result["b4"]["rejected_locations"], 1)
        self.assertAlmostEqual(result["b4"]["coverage"], 2 / 3)
        self.assertAlmostEqual(result["b4"]["abstention_rate"], 1 / 3)
        self.assertEqual(result["b4"]["trap_hits"], 0)
        self.assertEqual(result["assessment_conflicts"], 1)
        self.assertEqual(result["validation_outcomes"]["status:SUPPORTED"], 1)
        accounting = result["b4_candidate_outcome_accounting"]
        self.assertEqual(accounting["finding_policy_outcome_counts"], {
            "ABSTAIN": 1, "CONFLICT_REVIEW": 1, "HUMAN_REVIEW": 1, "UNSUPPORTED_EVIDENCE": 1,
        })
        location_by_line = {item["line"]: item for item in accounting["candidate_locations"]}
        self.assertEqual(location_by_line[1]["location_outcome"], "REPORT")
        self.assertIn("HUMAN_REVIEW", location_by_line[1]["policy_outcomes"])
        self.assertEqual(location_by_line[4]["location_outcome"], "CONFLICT_REVIEW")
        self.assertEqual(location_by_line[6]["location_outcome"], "UNSUPPORTED_EVIDENCE")
        self.assertTrue(accounting["stage_failures_are_separate_from_candidate_abstentions"])

    def test_stage_failure_is_not_counted_as_policy_abstention_without_a_candidate(self):
        failed_unit = unit([], {}, validation=())
        failed_unit["report_metadata"]["detector_failures"] = [{
            "detector_id": "llm_review", "error_type": "LLMReviewError", "message": "synthetic failure",
        }]
        result = compare_conditions([failed_unit], [], scan_failures=[])
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["stage_failure_count"], 1)
        self.assertEqual(result["b4"]["candidate_locations"], 0)
        self.assertEqual(result["b4"]["abstentions"], 0)
        self.assertEqual(result["b4_candidate_outcome_accounting"]["finding_policy_outcome_counts"], {})

    def test_source_ledger_is_complete_deterministic_and_label_free(self):
        row = {"repo_id": "synthetic-repo", "commit_sha": "synthetic-commit",
               "file": "src/example.py", "source_path": "development/src/example.py",
               "is_vulnerable": True, "ground_truth_description": "must not enter ledger"}
        scanned_unit = {
            "source_sha256_raw": "a" * 64,
            "findings": [{"finding_id": "f1", "detector_id": "ast_context:builtin_eval",
                          "line": 4, "category": "Dynamic execution", "title": "eval"}],
            "report_metadata": {
                "detectors_succeeded": ["baseline_pattern_rules", "bandit", "ast_context"],
                "detector_failures": [{"detector_id": "llm_review", "error_type": "LLMReviewError",
                                        "message": "fixture failure"}],
                "validation_failures": [],
                "validation_results": {"f1": {"status": "INCONCLUSIVE", "evidence_grade": "PARTIAL",
                                                "recommended_decision": "ABSTAIN",
                                                "validation_reasons": ["EXCERPT_MISMATCH"],
                                                "missing_evidence": ["AST fields absent"],
                                                "supporting_observations": ["line and excerpt match"]}},
                "finding_reconciliation": {"schema_version": "1.0"},
                "decision_policy": {"decisions": {"f1": {"outcome": "ABSTAIN",
                                                               "recommended_decision": "ABSTAIN",
                                                               "reason_codes": ["EVIDENCE_INCOMPLETE_OR_AMBIGUOUS"]}}},
            },
        }
        first = _ledger_record(row, scanned_unit, checkpoint_reused=False,
                               request_attempts=2, retry_attempts=1)
        second = _ledger_record(row, scanned_unit, checkpoint_reused=False,
                                request_attempts=2, retry_attempts=1)
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "COMPLETED_WITH_STAGE_FAILURES")
        self.assertEqual(first["llm_request_attempts"], 2)
        self.assertEqual(first["llm_retry_attempts"], 1)
        self.assertEqual(first["stage_status"]["llm_review"], "FAILED")
        self.assertEqual(first["validation_outcomes"]["f1"]["status"], "INCONCLUSIVE")
        self.assertEqual(first["policy_outcomes"]["f1"]["reason_codes"],
                         ["EVIDENCE_INCOMPLETE_OR_AMBIGUOUS"])
        ledger_text = json.dumps(first, sort_keys=True, allow_nan=False)
        self.assertNotIn("ground_truth_description", ledger_text)
        self.assertNotIn("is_vulnerable", ledger_text)

    def test_repeated_comparison_is_deterministic(self):
        finding_row = finding("f1", 3)
        report = unit([finding_row], {"f1": {"outcome": "ABSTAIN"}})
        truth = [{"repo_id": "synthetic-repo", "commit_sha": "synthetic-commit", "file": "src/example.py",
                  "start": 3, "end": 3, "vulnerable": True, "finding_id": "gt-1"}]
        first = compare_conditions([report], truth)
        second = compare_conditions([report], truth)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_scanner_passes_source_only_not_extra_label_fields_to_detectors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "repo" / "src.py"
            target.parent.mkdir()
            target.write_text("value = 1\n", encoding="utf-8")
            seen = []

            class FakeOrchestrator:
                def analyze(self, source, options):
                    seen.append((source, options))
                    return AnalysisReport(source_unit=source, findings=(), metadata={})

            rows = [{"repo_id": "r", "commit_sha": "c", "split": "development", "status": "downloaded",
                     "file": "src.py", "source_path": "repo/src.py", "is_vulnerable": True,
                     "ground_truth_description": "must not be passed"}]
            result = scan_split("development", rows=rows, source_root=root,
                                orchestrator_factory=FakeOrchestrator)
            self.assertEqual(len(seen), 1)
            source, options = seen[0]
            self.assertIsInstance(source, SourceUnit)
            self.assertEqual(source.source, "value = 1\n")
            self.assertTrue(options.run_llm_review)
            self.assertTrue(options.run_evidence_validation)
            self.assertTrue(options.run_decision_policy)
            self.assertNotIn("ground_truth_description", source.source)
            self.assertFalse(result["failures"])
            self.assertEqual(len(result["ledger"]), 1)
            ledger_json = json.dumps(result["ledger"], sort_keys=True)
            self.assertNotIn("ground_truth_description", ledger_json)
            self.assertNotIn("is_vulnerable", ledger_json)
            self.assertEqual(result["ledger"][0]["llm_request_attempts"], 0)
            self.assertFalse(result["ledger"][0]["checkpoint_reused"])

    def test_ground_truth_reader_runs_only_after_source_scan_returns(self):
        order = []
        fake_scan = {"units": [], "failures": [], "skipped": []}
        with tempfile.TemporaryDirectory() as directory, \
             patch("phase3_evaluation.evaluate_b3_b4._index_rows", return_value=[]), \
             patch("phase3_evaluation.evaluate_b3_b4.scan_split", side_effect=lambda *_a, **_k: (order.append("scan") or fake_scan)), \
             patch("phase3_evaluation.evaluate_b3_b4._write_evaluation_ledger", side_effect=lambda *_a, **_k: order.append("ledger")), \
             patch("phase3_evaluation.evaluate_b3_b4._load_truth", side_effect=lambda _split: (order.append("labels") or [])):
            result = evaluate_split("development", output_dir=Path(directory))
        self.assertEqual(order, ["scan", "ledger", "labels"])
        self.assertEqual(result["status"], "COMPLETE")


if __name__ == "__main__":
    unittest.main()
