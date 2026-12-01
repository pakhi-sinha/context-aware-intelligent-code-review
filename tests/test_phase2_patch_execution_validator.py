"""Mocked tests for isolated candidate-patch checks; no submitted source executes on host."""

from __future__ import annotations

import difflib
import hashlib
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from phase2.models import SourceUnit
from phase2.remediation.docker_sandbox import DockerSandboxRunner
from phase2.remediation.execution_validator import PatchExecutionValidator
from phase2.remediation.models import PatchProposal


def patch_record(source: SourceUnit, *, replacement="2"):
    start = source.source.index("1")
    end = start + 1
    proposed = source.source[:start] + replacement + source.source[end:]
    patch_id = "patch_" + "a" * 24
    return {
        "proposal_id": "rem_" + "b" * 24,
        "patch": {
            "original_source_hash": source.source_hash,
            "proposed_source_hash": hashlib.sha256(proposed.encode("utf-8")).hexdigest(),
            "unified_diff": "".join(difflib.unified_diff(
                source.source.splitlines(keepends=True), proposed.splitlines(keepends=True),
                fromfile=source.file, tofile=source.file + ".proposed",
            )),
            "line_range": {"start": 1, "end": 1},
            "transformation_rule": "builtin_eval_literal",
            "provenance": "synthetic_test",
            "patch_id": patch_id,
            "start_offset": start,
            "end_offset": end,
            "expected_text": "1",
            "replacement_text": replacement,
            "file": source.file,
            "commit_sha": source.commit_sha,
        },
    }


class FakeSandbox:
    def __init__(self, availability=None, results=()):
        self.availability_result = availability or {"status": "PASSED", "available": True, "image": "sha256:test"}
        self.results = list(results)
        self.calls = []

    def availability(self):
        return self.availability_result

    def run_unittest(self, source, filename):
        self.calls.append((source, filename))
        if self.results:
            return self.results.pop(0)
        return {"status": "PASSED", "tests_run": 1, "failures": 0, "errors": 0}


class PatchExecutionValidatorTests(unittest.TestCase):
    def setUp(self):
        self.source = SourceUnit("value = 1\n", "test_candidate.py", "commit-test")
        self.scanned = []

        def custom(code, language, context):
            self.scanned.append(("custom", code))
            return [], []

        def bandit(code):
            self.scanned.append(("bandit", code))
            return []

        self.custom = custom
        self.bandit = bandit

    def _validator(self, sandbox):
        return PatchExecutionValidator(sandbox=sandbox, custom_scanner=self.custom, bandit_scanner=self.bandit)

    def test_success_requires_syntax_static_scans_and_isolated_tests(self):
        sandbox = FakeSandbox()
        result = self._validator(sandbox).validate(self.source, patch_record(self.source))
        self.assertEqual(result.status, "PASSED")
        self.assertTrue(result.source_identity_verified)
        self.assertEqual(result.original_checks["syntax"], "PASSED")
        self.assertEqual(result.patched_checks["syntax"], "PASSED")
        self.assertEqual(result.original_checks["bandit"]["status"], "PASSED")
        self.assertEqual(result.patched_checks["custom_rules"]["status"], "PASSED")
        self.assertEqual(result.dynamic_tests["original"]["status"], "PASSED")
        self.assertEqual(result.dynamic_tests["patched"]["status"], "PASSED")
        self.assertEqual(len(sandbox.calls), 2)
        self.assertEqual({code for _scanner, code in self.scanned}, {"value = 1\n", "value = 2\n"})

    def test_failing_patched_tests_fail_validation(self):
        sandbox = FakeSandbox(results=[
            {"status": "PASSED", "tests_run": 2},
            {"status": "FAILED", "tests_run": 2, "failures": 1, "errors": 0},
        ])
        result = self._validator(sandbox).validate(self.source, patch_record(self.source))
        self.assertEqual(result.status, "FAILED")
        self.assertIn("PATCHED_TESTS_FAILED_OR_TIMED_OUT", result.reasons)

    def test_security_regression_in_patched_scan_fails_validation(self):
        def bandit(code):
            self.scanned.append(("bandit", code))
            if "value = 2" in code:
                return [SimpleNamespace(line=1, category="Security", title="new issue", severity="High", test_id="B999")]
            return []

        result = PatchExecutionValidator(sandbox=FakeSandbox(), custom_scanner=self.custom,
                                         bandit_scanner=bandit).validate(self.source, patch_record(self.source))
        self.assertEqual(result.status, "FAILED")
        self.assertEqual(len(result.security_regressions), 1)
        self.assertIn("NEW_BANDIT_FINDING", result.security_regressions[0])

    def test_timeout_is_a_failed_dynamic_check_and_is_reported(self):
        sandbox = FakeSandbox(results=[
            {"status": "PASSED", "tests_run": 1},
            {"status": "FAILED", "tests_run": 0, "reason": "SANDBOX_TIMEOUT", "sandbox_timeout": True},
        ])
        result = self._validator(sandbox).validate(self.source, patch_record(self.source))
        self.assertEqual(result.status, "FAILED")
        self.assertIn("SANDBOX_TIMEOUT", result.dynamic_tests["patched"]["reason"])

    def test_missing_sandbox_marks_dynamic_tests_skipped_without_host_fallback(self):
        sandbox = FakeSandbox({"status": "SKIPPED", "available": False, "reason": "DOCKER_CLI_UNAVAILABLE"})
        result = self._validator(sandbox).validate(self.source, patch_record(self.source))
        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.dynamic_tests["original"]["status"], "SKIPPED")
        self.assertEqual(result.dynamic_tests["patched"]["status"], "SKIPPED")
        self.assertFalse(sandbox.calls)

    def test_security_scanner_unavailable_is_skipped_not_success(self):
        def missing_bandit(_code):
            from bandit_runner import BanditScannerError
            raise BanditScannerError("Could not start Bandit: not installed")

        result = PatchExecutionValidator(sandbox=FakeSandbox(), custom_scanner=self.custom,
                                         bandit_scanner=missing_bandit).validate(
                                             self.source, patch_record(self.source))
        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.patched_checks["bandit"]["status"], "SKIPPED")

    def test_stale_patch_is_rejected_before_scanners_or_sandbox(self):
        stale = SourceUnit("value = 9\n", self.source.file, self.source.commit_sha)
        sandbox = FakeSandbox()
        result = self._validator(sandbox).validate(stale, patch_record(self.source))
        self.assertEqual(result.status, "FAILED")
        self.assertFalse(result.source_identity_verified)
        self.assertFalse(sandbox.calls)

    def test_non_test_source_is_dynamic_skipped_even_when_sandbox_exists(self):
        source = SourceUnit("value = 1\n", "src/application.py", "commit-app")
        sandbox = FakeSandbox()
        result = self._validator(sandbox).validate(source, patch_record(source))
        self.assertEqual(result.status, "SKIPPED")
        self.assertEqual(result.dynamic_tests["patched"]["reason"], "NO_TEST_MODULE_IN_SOURCE_UNIT")
        self.assertFalse(sandbox.calls)


class DockerSandboxRunnerTests(unittest.TestCase):
    image = "python@sha256:" + "a" * 64

    def test_missing_cli_or_image_is_reported_without_execution(self):
        runner = DockerSandboxRunner(image=self.image)
        runner._docker = None
        self.assertEqual(runner.availability()["reason"], "DOCKER_CLI_UNAVAILABLE")
        no_image = DockerSandboxRunner(image="")
        no_image._docker = "docker"
        self.assertEqual(no_image.availability()["reason"], "DIGEST_PINNED_SANDBOX_IMAGE_NOT_CONFIGURED")

    def test_container_command_has_isolation_flags_and_temp_copy_is_cleaned(self):
        runner = DockerSandboxRunner(image=self.image)
        runner._docker = "docker"
        observed = {}

        def execute(command, _timeout):
            observed["command"] = list(command)
            mount_index = command.index("--mount")
            mount = command[mount_index + 1]
            host = mount.split("source=", 1)[1].split(",target=", 1)[0]
            observed["host_copy"] = Path(host)
            return 0, 'PHASE2_TEST_RESULT={"status":"PASSED","tests_run":1}\n', False, False

        with patch.object(runner, "availability", return_value={"status": "PASSED", "available": True}), \
             patch.object(runner, "_run_bounded", side_effect=execute):
            result = runner.run_unittest("def test_ok():\n    pass\n", "test_candidate.py")
        self.assertEqual(result["status"], "PASSED")
        command = observed["command"]
        for flag in ("--network", "none", "--read-only", "--user", "65534:65534", "--memory",
                     "--pids-limit", "64", "--cap-drop", "ALL", "no-new-privileges"):
            self.assertIn(flag, command)
        self.assertFalse(observed["host_copy"].exists())
        self.assertEqual(result["temporary_copy_cleanup"], "PASSED")

    def test_timeout_triggers_container_cleanup(self):
        runner = DockerSandboxRunner(image=self.image)
        runner._docker = "docker"
        observed = {}

        def execute(command, _timeout):
            cid_path = Path(command[command.index("--cidfile") + 1])
            cid_path.write_text("0123456789ab", encoding="ascii")
            observed["cid"] = cid_path
            return -9, "", True, False

        with patch.object(runner, "availability", return_value={"status": "PASSED", "available": True}), \
             patch.object(runner, "_run_bounded", side_effect=execute), \
             patch.object(runner, "_stop_container", return_value=True) as stop:
            result = runner.run_unittest("def test_ok():\n    pass\n", "test_candidate.py")
        stop.assert_called_once_with(observed["cid"])
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["reason"], "SANDBOX_TIMEOUT")
        self.assertFalse(observed["cid"].exists())


if __name__ == "__main__":
    unittest.main()
