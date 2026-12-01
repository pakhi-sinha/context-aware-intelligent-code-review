"""Docker-only dynamic test runner for disposable candidate source copies.

No source is executed by this host process. The container runs only when a local
Docker engine and an already-present, digest-pinned Python image are available.
The application never pulls images or mounts workspace/project directories.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
from typing import Any, Sequence

_IMAGE_REF = re.compile(r"[A-Za-z0-9._/:+-]+@sha256:[0-9a-f]{64}\Z")
_MAX_OUTPUT_BYTES = 64 * 1024
_BOOTSTRAP = r'''import json, os, shutil, sys, unittest
name = sys.argv[1]
work = "/tmp/workspace"
os.makedirs(work, exist_ok=True)
shutil.copyfile("/input/" + name, os.path.join(work, name))
os.chdir(work)
suite = unittest.defaultTestLoader.discover(work, pattern="test*.py")
count = suite.countTestCases()
if count == 0:
    print("PHASE2_TEST_RESULT=" + json.dumps({"status": "SKIPPED", "tests_run": 0}))
    sys.exit(0)
runner = unittest.TextTestRunner(verbosity=1)
result = runner.run(suite)
record = {"status": "PASSED" if result.wasSuccessful() else "FAILED",
          "tests_run": result.testsRun, "failures": len(result.failures),
          "errors": len(result.errors),
          "failed_test_ids": [case.id() for case, _ in result.failures],
          "error_test_ids": [case.id() for case, _ in result.errors]}
print("PHASE2_TEST_RESULT=" + json.dumps(record, sort_keys=True))
sys.exit(0 if result.wasSuccessful() else 1)
'''


class DockerSandboxRunner:
    """Run test*.py modules in a local, networkless, non-root Docker container."""

    runner_id = "docker_networkless_unittest"

    def __init__(self, *, image: str | None = None, timeout_seconds: int = 20) -> None:
        self.image = image or os.getenv("PHASE2_SANDBOX_IMAGE", "")
        if self.image and not _IMAGE_REF.fullmatch(self.image):
            raise ValueError("sandbox image must be pinned by sha256 digest")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
            raise TypeError("timeout_seconds must be an integer")
        if not 1 <= timeout_seconds <= 60:
            raise ValueError("timeout_seconds must be between 1 and 60")
        self.timeout_seconds = timeout_seconds
        self._docker = shutil.which("docker")

    def availability(self) -> dict[str, Any]:
        if not self._docker:
            return {"status": "SKIPPED", "available": False, "reason": "DOCKER_CLI_UNAVAILABLE"}
        if not self.image:
            return {"status": "SKIPPED", "available": False, "reason": "DIGEST_PINNED_SANDBOX_IMAGE_NOT_CONFIGURED"}
        host = os.getenv("DOCKER_HOST", "")
        if host and not host.startswith(("npipe://", "unix://")):
            return {"status": "SKIPPED", "available": False, "reason": "REMOTE_DOCKER_ENGINE_REFUSED"}
        try:
            context_name = os.getenv("DOCKER_CONTEXT", "").strip()
            context_args = [context_name] if context_name else []
            context = subprocess.run(
                [self._docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}", *context_args],
                capture_output=True, text=True, encoding="utf-8", timeout=3, check=False,
            )
            endpoint = (host or context.stdout.strip()) if context.returncode == 0 else host
            if not endpoint.startswith(("npipe://", "unix://")):
                return {"status": "SKIPPED", "available": False, "reason": "LOCAL_DOCKER_CONTEXT_NOT_VERIFIED"}
            info = subprocess.run(
                [self._docker, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True, text=True, encoding="utf-8", timeout=4, check=False,
            )
            if info.returncode != 0:
                return {"status": "SKIPPED", "available": False, "reason": "DOCKER_ENGINE_UNAVAILABLE"}
            image = subprocess.run(
                [self._docker, "image", "inspect", "--format", "{{.Id}}", self.image],
                capture_output=True, text=True, encoding="utf-8", timeout=4, check=False,
            )
            if image.returncode != 0:
                return {"status": "SKIPPED", "available": False, "reason": "PINNED_SANDBOX_IMAGE_NOT_PRESENT_LOCALLY"}
        except (OSError, subprocess.TimeoutExpired):
            return {"status": "SKIPPED", "available": False, "reason": "DOCKER_PREFLIGHT_FAILED"}
        return {"status": "PASSED", "available": True, "image": self.image,
                "engine_endpoint_type": "local", "image_id": image.stdout.strip()}

    def run_unittest(self, source: str, filename: str) -> dict[str, Any]:
        name = Path(filename.replace("\\", "/")).name
        if not name.casefold().startswith("test") or not name.casefold().endswith(".py"):
            return {"status": "SKIPPED", "tests_run": 0, "reason": "NO_TEST_MODULE_IN_SOURCE_UNIT"}
        availability = self.availability()
        if not availability["available"]:
            return {"status": "SKIPPED", "tests_run": 0, "reason": availability["reason"]}

        temp = tempfile.TemporaryDirectory(prefix="phase2-candidate-test-")
        temporary_path = Path(temp.name)
        input_dir = temporary_path / "input"
        input_dir.mkdir()
        (input_dir / name).write_text(source, encoding="utf-8", newline="")
        cid_file = temporary_path / "container.cid"
        command = [
            self._docker or "docker", "run", "--rm", "--cidfile", str(cid_file),
            "--network", "none", "--read-only", "--user", "65534:65534",
            "--memory", "256m", "--memory-swap", "256m", "--cpus", "1",
            "--pids-limit", "64", "--ulimit", "cpu=10:10", "--ulimit", "nofile=64:64",
            "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m,uid=65534,gid=65534",
            "--mount", f"type=bind,source={input_dir.resolve()},target=/input,readonly",
            "--workdir", "/tmp", self.image, "python", "-I", "-c", _BOOTSTRAP, name,
        ]
        timed_out = False
        overflow = False
        cleanup_ok = True
        try:
            return_code, output, timed_out, overflow = self._run_bounded(command, self.timeout_seconds)
            record = _parse_test_marker(output)
            if timed_out:
                status, reason = "FAILED", "SANDBOX_TIMEOUT"
            elif overflow:
                status, reason = "ERROR", "SANDBOX_OUTPUT_LIMIT_EXCEEDED"
            elif record is None:
                status, reason = "ERROR", "SANDBOX_RESULT_MISSING_OR_MALFORMED"
            else:
                status, reason = record["status"], record.get("reason", "")
                if status == "PASSED" and return_code != 0:
                    status, reason = "ERROR", "SANDBOX_EXIT_STATUS_MISMATCH"
                elif status == "FAILED" and return_code == 0:
                    status, reason = "ERROR", "SANDBOX_EXIT_STATUS_MISMATCH"
            if timed_out or overflow:
                cleanup_ok = self._stop_container(cid_file)
            if not cleanup_ok:
                status, reason = "ERROR", "SANDBOX_CONTAINER_CLEANUP_FAILED"
            return {**(record or {}), "status": status, "reason": reason,
                    "sandbox_timeout": timed_out, "output_limited": overflow,
                    "container_cleanup": "PASSED" if cleanup_ok else "ERROR",
                    "temporary_copy_cleanup": "PASSED"}
        except (OSError, subprocess.SubprocessError):
            cleanup_ok = self._stop_container(cid_file)
            return {"status": "ERROR", "tests_run": 0, "reason": "SANDBOX_EXECUTION_ERROR",
                    "container_cleanup": "PASSED" if cleanup_ok else "ERROR",
                    "temporary_copy_cleanup": "PASSED"}
        finally:
            temp.cleanup()

    @staticmethod
    def _run_bounded(command: Sequence[str], timeout_seconds: int) -> tuple[int, str, bool, bool]:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, shell=False)
        output = bytearray()
        output_overflow = threading.Event()

        def drain() -> None:
            assert process.stdout is not None
            while True:
                chunk = process.stdout.read(4096)
                if not chunk:
                    return
                remaining = _MAX_OUTPUT_BYTES - len(output)
                if remaining > 0:
                    output.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    output_overflow.set()
                    try:
                        process.kill()
                    except OSError:
                        pass
                    return

        reader = threading.Thread(target=drain, name="sandbox-output-drain", daemon=True)
        reader.start()
        timed_out = False
        try:
            return_code = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            return_code = process.wait(timeout=3)
        reader.join(timeout=3)
        if reader.is_alive() and process.stdout:
            process.stdout.close()
        return return_code, output.decode("utf-8", errors="replace"), timed_out, output_overflow.is_set()

    def _stop_container(self, cid_file: Path) -> bool:
        try:
            container_id = cid_file.read_text(encoding="ascii").strip()
        except OSError:
            return True  # docker may have exited before creating a container
        if not re.fullmatch(r"[0-9a-f]{12,64}", container_id):
            return False
        try:
            removed = subprocess.run([self._docker or "docker", "rm", "--force", container_id],
                                     capture_output=True, timeout=5, check=False)
            return removed.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False


def _parse_test_marker(output: str) -> dict[str, Any] | None:
    prefix = "PHASE2_TEST_RESULT="
    for line in reversed(output.splitlines()):
        if line.startswith(prefix):
            try:
                value = json.loads(line[len(prefix):])
            except json.JSONDecodeError:
                return None
            if (isinstance(value, dict) and value.get("status") in {"PASSED", "FAILED", "SKIPPED"}
                    and isinstance(value.get("tests_run"), int) and not isinstance(value.get("tests_run"), bool)):
                return value
            return None
    return None
