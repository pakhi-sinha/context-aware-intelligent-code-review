"""Mocked GitHub PR API, diff matching and language-separated analysis tests."""

from __future__ import annotations

import base64
import json
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

from phase2.github import (
    GitHubAPIError, GitHubClient, GitHubPRAnalyzer, GitHubResponse,
    parse_pull_request_url, parse_unified_diff,
)
from phase2.orchestrator import AnalysisOptions


BASE_SHA = "a" * 40
HEAD_SHA = "b" * 40
PR_URL = "https://github.com/acme/widgets/pull/42"


def file_record(filename, patch, *, status="modified", **extra):
    return {
        "filename": filename, "status": status, "patch": patch,
        "additions": 1, "deletions": 1, "changes": 2, **extra,
    }


class StubGitHubClient:
    def __init__(self, files, sources=None, errors=None):
        self.files = files
        self.sources = sources or {}
        self.errors = errors or {}
        self.calls = []

    def get_json(self, path, *, query=None):
        self.calls.append((path, query))
        if "/pulls/42/files" in path:
            page = int((query or {}).get("page", 1))
            if isinstance(self.files, dict):
                return self.files.get(page, [])
            return self.files if page == 1 else []
        return {
            "number": 42, "title": "Improve input handling",
            "base": {"sha": BASE_SHA}, "head": {"sha": HEAD_SHA},
        }

    def get_content_json(self, owner, repository, path, ref):
        self.calls.append(("content", owner, repository, path, ref))
        if path in self.errors:
            raise self.errors[path]
        content = self.sources[path]
        return {
            "type": "file", "encoding": "base64",
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
        }


class FailedJobLogClient(StubGitHubClient):
    def __init__(self, files, sources, log_text):
        super().__init__(files, sources)
        self.log_text = log_text
        self.requested_job_ids = []

    def get_check_runs(self, owner, repository, head_sha):
        return {"check_runs": [{"name": "Development Versions", "status": "completed", "conclusion": "failure"}]}

    def get_workflow_runs(self, owner, repository, head_sha):
        return {"workflow_runs": [{"id": 37631414474, "name": "Development Versions",
                                   "head_sha": head_sha, "status": "completed", "conclusion": "failure"}]}

    def get_json(self, path, *, query=None):
        if "/actions/runs/37631414474/jobs" in path:
            self.calls.append((path, query))
            return {"jobs": [{"id": 112826354929, "name": "pytest", "status": "completed",
                               "conclusion": "failure"}]}
        return super().get_json(path, query=query)

    def get_job_log(self, owner, repository, job_id):
        self.requested_job_ids.append(job_id)
        return self.log_text, "AVAILABLE"


class GitHubPRTests(unittest.TestCase):
    def test_completed_failed_action_job_log_is_retrieved_and_import_failure_is_unlinked(self):
        log = '''============================= test session starts =============================
Traceback (most recent call last):
  File "/home/runner/work/flask/flask/tests/conftest.py", line 21, in <module>
    from werkzeug.datastructures import ImmutableDict
DeprecationWarning: ImmutableDict is deprecated in Werkzeug
ImportError: cannot import name 'ImmutableDict' from 'werkzeug.datastructures'
'''
        client = FailedJobLogClient(
            [file_record("src/app.py", "@@ -1 +1 @@\n-old\n+new\n")],
            {"src/app.py": "new = True\n"}, log,
        )
        report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False,
        ))
        ci = report["ci_investigation"]
        self.assertEqual(client.requested_job_ids, [112826354929])
        self.assertTrue(any("/actions/runs/37631414474/jobs" in call[0] for call in client.calls))
        self.assertEqual(ci["status"], "COMPLETE")  # retrieval completeness, not CI success
        self.assertIn({"source": "actions-job:112826354929", "status": "AVAILABLE", "reason": None},
                      ci["log_sources"])
        import_failure = next(item for item in ci["observations"] if item["error_type"] == "IMPORT_ERROR")
        self.assertIn("ImportError: cannot import name 'ImmutableDict'", import_failure["excerpt"])
        self.assertEqual(import_failure["affected_file"], None)
        self.assertEqual(import_failure["correlation"], "UNCONFIRMED")
        self.assertEqual(import_failure["failure_domain"], "IMPORT_OR_DEPENDENCY_FAILURE")
        warning = next(item for item in ci["observations"] if item["error_type"] == "DEPRECATION_WARNING")
        self.assertIn("ImmutableDict is deprecated", warning["excerpt"])

    def test_inaccessible_completed_failed_job_remains_explicitly_partial(self):
        class UnavailableLogClient(FailedJobLogClient):
            def get_job_log(self, owner, repository, job_id):
                self.requested_job_ids.append(job_id)
                raise GitHubAPIError("ACCESS_DENIED", "log unavailable")

        client = UnavailableLogClient([], {}, "")
        report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False,
        ))
        ci = report["ci_investigation"]
        self.assertEqual(client.requested_job_ids, [112826354929])
        self.assertEqual(ci["status"], "PARTIAL_OR_UNAVAILABLE")
        self.assertIn({"source": "actions-job:112826354929", "status": "UNAVAILABLE", "reason": "ACCESS_DENIED"},
                      ci["log_sources"])

    def test_job_log_client_decodes_bounded_plain_utf8_response(self):
        log = "ImportError: fehlendes Modul — café\n"
        seen = []

        def transport(request, timeout, maximum):
            seen.append((request, timeout, maximum))
            return GitHubResponse(200, {"Content-Type": "text/plain; charset=utf-8"}, log.encode("utf-8"))

        client = GitHubClient(transport=transport)
        text, status = client.get_job_log("pallets", "flask", 112826354929)
        self.assertEqual(status, "AVAILABLE")
        self.assertEqual(text, log)
        self.assertIn("/actions/jobs/112826354929/logs", seen[0][0].full_url)
    def test_pull_url_validation_is_strict(self):
        self.assertEqual(parse_pull_request_url(PR_URL).number, 42)
        for value in (
            "http://github.com/acme/widgets/pull/42",
            "https://github.com.evil.test/acme/widgets/pull/42",
            "https://user@github.com/acme/widgets/pull/42",
            "https://github.com/acme/widgets/pull/0",
            "https://github.com/acme/widgets/pull/42?x=1",
            "https://github.com/acme/widgets/pull/42/files",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_pull_request_url(value)

    def test_diff_parser_collects_added_modified_lines_and_rejects_truncation(self):
        patch = "@@ -1,3 +1,4 @@ function\n+added\n context\n-removed\n+modified\n tail\n"
        parsed = parse_unified_diff(patch)
        self.assertEqual(parsed.status, "COMPLETE")
        self.assertEqual(parsed.added_line_ranges, ((1, 1), (3, 3)))
        truncated = parse_unified_diff("@@ -1,2 +1,2 @@\n-old\n+new\n")
        self.assertEqual(truncated.status, "TRUNCATED")
        malformed = parse_unified_diff("@@ nope @@\n+bad\n")
        self.assertEqual(malformed.status, "MALFORMED")
        self.assertEqual(parse_unified_diff(None).status, "UNAVAILABLE")

    def test_python_pr_findings_are_filtered_to_changed_lines(self):
        source = "value = input()\neval(value)\nother = input()\nos.system(other)\n"
        patch = "@@ -1,4 +1,4 @@\n value = input()\n-eval(value)\n+eval(value)\n other = input()\n os.system(other)\n"
        client = StubGitHubClient([file_record("src/app.py", patch)], {"src/app.py": source})
        report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False, run_ast_context=True,
            run_evidence_validation=True,
        ))
        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["pull_request"]["head_sha"], HEAD_SHA)
        record = report["files"][0]
        self.assertEqual(record["language"], "Python")
        self.assertEqual(record["changed_line_ranges"], [[2, 2]])
        self.assertEqual(len(record["findings"]), 1)
        self.assertEqual(record["findings"][0]["finding"]["line_range"], {"start": 2, "end": 2})
        self.assertEqual(record["findings"][0]["changed_line_matches"], [[2, 2]])
        self.assertGreaterEqual(record["context_finding_count"], 1)
        content_calls = [call for call in client.calls if call[0] == "content"]
        self.assertEqual(content_calls[0][-1], HEAD_SHA)
        self.assertEqual(record["patch_execution_validation"]["status"], "SKIPPED")

    def test_java_file_uses_java_detector_and_never_python_detectors(self):
        java = "class Demo {\n  void run(String cmd) { Runtime.getRuntime().exec(cmd); }\n}\n"
        patch = "@@ -1,3 +1,3 @@\n class Demo {\n-  void run(String cmd) { }\n+  void run(String cmd) { Runtime.getRuntime().exec(cmd); }\n }\n"
        client = StubGitHubClient([file_record("src/Demo.java", patch)], {"src/Demo.java": java})
        report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
            run_custom_analyzer=True, run_bandit=True, run_java_context=True,
            run_evidence_validation=True, run_finding_reconciliation=True,
            run_decision_policy=True, run_remediation=True,
            run_isolated_patch_validation=True,
        ))
        record = report["files"][0]
        self.assertEqual(record["language"], "Java")
        self.assertEqual(len(record["findings"]), 1)
        finding = record["findings"][0]["finding"]
        self.assertEqual(finding["detector_provenance"]["detector_id"], "java_context:java_runtime_exec")
        stages = record["language_stage_support"]["stages"]
        self.assertEqual(stages["baseline_pattern_rules"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["bandit"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(stages["python_ast_context"], "UNSUPPORTED_LANGUAGE")
        self.assertEqual(record["detectors_requested"], ["java_context"])
        self.assertEqual(record["patch_execution_validation"]["reason"], "PR_ANALYSIS_NEVER_EXECUTES_SOURCE")
        self.assertFalse(any(call[0] == "python-analyzer" for call in client.calls))

    def test_unavailable_and_malformed_patches_never_claim_changed_line_coverage(self):
        source = "class A { void f(String x) { Runtime.getRuntime().exec(x); } }\n"
        for patch_value in (None, "@@ invalid @@\n+one\n"):
            with self.subTest(patch=patch_value):
                client = StubGitHubClient([file_record("A.java", patch_value)], {"A.java": source})
                report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
                    run_custom_analyzer=False, run_bandit=False, run_java_context=True,
                ))
                self.assertEqual(report["status"], "PARTIAL")
                self.assertIn(report["files"][0]["patch_status"], {"UNAVAILABLE", "MALFORMED"})
                self.assertEqual(report["files"][0]["findings"], [])
                self.assertEqual(report["files"][0]["analysis_status"], "ANALYZED_DIFF_UNAVAILABLE")

    def test_missing_source_unsupported_extensions_renames_and_deletions_are_explicit(self):
        client = StubGitHubClient([
            file_record("missing.py", "@@ -0,0 +1 @@\n+x\n", status="added"),
            file_record("image.png", None, status="added"),
            file_record("new.java", "@@ -1 +1 @@\n-old\n+new\n", status="renamed", previous_filename="old.java"),
            file_record("gone.py", "@@ -1 +0,0 @@\n-old\n", status="removed"),
        ], {"new.java": "class New {}\n"}, {
            "missing.py": GitHubAPIError("NOT_FOUND_OR_PRIVATE", "source unavailable"),
        })
        report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False, run_java_context=True,
        ))
        self.assertEqual(report["status"], "PARTIAL")
        records = {item["filename"]: item for item in report["files"]}
        self.assertEqual(records["missing.py"]["analysis_status"], "SOURCE_UNAVAILABLE")
        self.assertEqual(records["image.png"]["analysis_status"], "SKIPPED_BINARY")
        self.assertEqual(records["new.java"]["previous_filename"], "old.java")
        self.assertEqual(records["gone.py"]["analysis_status"], "SKIPPED_DELETED")

    def test_pagination_limit_is_reported(self):
        files = {
            1: [file_record(f"unsupported-{index}.txt", None) for index in range(100)],
            2: [file_record("tail.txt", None)],
        }
        client = StubGitHubClient(files)
        report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False,
        ))
        self.assertEqual(report["changed_file_count"], 101)
        self.assertFalse(report["file_list_limited"])
        self.assertEqual([query["page"] for path, query in client.calls if "/files" in path], [1, 2])

    def test_file_and_page_limits_make_review_partial(self):
        files = {page: [file_record(f"unsupported-{page}-{index}.txt", None) for index in range(100)]
                 for page in range(1, 11)}
        client = StubGitHubClient(files)
        report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False,
        ))
        self.assertEqual(report["status"], "PARTIAL")
        self.assertTrue(report["file_list_limited"])
        self.assertEqual(report["changed_file_count"], 500)

    def test_public_client_omits_authorization_header(self):
        requests = []

        def transport(request, _timeout, _maximum):
            requests.append(request)
            return GitHubResponse(200, {}, b'{"ok":true}')

        GitHubClient(transport=transport).get_json("/repos/public/project/pulls/1")
        self.assertNotIn("Authorization", requests[0].unredirected_hdrs)
        self.assertNotIn("Authorization", requests[0].headers)

    def test_private_token_is_optional_never_emitted_and_rate_limits_are_explicit(self):
        seen = []

        def transport(request, timeout, maximum):
            seen.append((request, timeout, maximum))
            return GitHubResponse(200, {}, b'{"ok":true}')

        token = "ghp-never-serialize-this"
        client = GitHubClient(token=token, transport=transport)
        self.assertEqual(client.get_json("/repos/acme/widgets/pulls/42"), {"ok": True})
        request, timeout, _ = seen[0]
        self.assertEqual(request.method, "GET")
        self.assertEqual(timeout, 12)
        self.assertEqual(request.unredirected_hdrs.get("Authorization"), f"Bearer {token}")
        self.assertNotIn(token, json.dumps({"result": "ok"}))

        limited = GitHubClient(transport=lambda *_: GitHubResponse(
            403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "999"}, b"private response body",
        ))
        with self.assertRaisesRegex(GitHubAPIError, "rate limit") as caught:
            limited.get_json("/repos/acme/widgets/pulls/42")
        self.assertEqual(caught.exception.code, "RATE_LIMITED")
        self.assertNotIn("private response body", str(caught.exception))

        api_seen = []
        source_bytes = b"value = 1\n"

        def pr_transport(request, _timeout, _maximum):
            api_seen.append(request)
            path = urlparse(request.full_url).path
            if path.endswith("/pulls/42"):
                body = json.dumps({
                    "number": 42, "title": "Private PR", "base": {"sha": BASE_SHA},
                    "head": {"sha": HEAD_SHA},
                }).encode()
            elif path.endswith("/pulls/42/files"):
                body = json.dumps([file_record("src/private.py", "@@ -0,0 +1 @@\n+value = 1\n", status="added")]).encode()
            else:
                body = json.dumps({
                    "type": "file", "encoding": "base64",
                    "content": base64.b64encode(source_bytes).decode(),
                }).encode()
            return GitHubResponse(200, {}, body)

        private_report = GitHubPRAnalyzer(GitHubClient(token=token, transport=pr_transport)).analyze(
            PR_URL, AnalysisOptions(run_custom_analyzer=False, run_bandit=False),
        )
        serialized = json.dumps(private_report)
        self.assertNotIn(token, serialized)
        self.assertTrue(api_seen)
        self.assertTrue(all(request.method == "GET" for request in api_seen))
        self.assertTrue(all(request.unredirected_hdrs.get("Authorization") == f"Bearer {token}"
                            for request in api_seen))

    def test_timeout_and_malformed_source_content_are_handled(self):
        timeout_client = GitHubClient(transport=lambda *_: (_ for _ in ()).throw(
            GitHubAPIError("TIMEOUT", "safe timeout")))
        with self.assertRaisesRegex(GitHubAPIError, "safe timeout"):
            timeout_client.get_json("/repos/acme/widgets/pulls/42")

        with patch("phase2.github.api.urlopen", side_effect=TimeoutError()):
            with self.assertRaises(GitHubAPIError) as caught:
                GitHubClient().get_json("/repos/acme/widgets/pulls/42")
        self.assertEqual(caught.exception.code, "TIMEOUT")

        client = StubGitHubClient(
            [file_record("a.py", "@@ -0,0 +1 @@\n+x\n", status="added")], {"a.py": "x=1"},
        )
        client.get_content_json = lambda *_: {
            "type": "file", "encoding": "base64", "content": "not base64!",
        }
        report = GitHubPRAnalyzer(client).analyze(PR_URL, AnalysisOptions(
            run_custom_analyzer=False, run_bandit=False,
        ))
        self.assertEqual(report["status"], "PARTIAL")
        self.assertEqual(report["files"][0]["analysis_status"], "SOURCE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
