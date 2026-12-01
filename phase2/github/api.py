"""Small bounded GET-only GitHub REST client for pull-request analysis."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen


MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_CONTENT_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_LOG_BYTES = 2 * 1024 * 1024
_OWNER_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
_PR_SHA = re.compile(r"[0-9a-fA-F]{40}\Z")


class GitHubAPIError(RuntimeError):
    """Safe-to-display GitHub API failure with no response body or secret data."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.user_message = message


@dataclass(frozen=True)
class GitHubResponse:
    status: int
    headers: dict[str, str]
    body: bytes


Transport = Callable[[Request, int, int], GitHubResponse]


def _urlopen_transport(request: Request, timeout_seconds: int, maximum_bytes: int) -> GitHubResponse:
    try:
        with urlopen(request, timeout=timeout_seconds) as response:  # nosec - fixed GitHub API origin, GET only
            body = response.read(maximum_bytes + 1)
            return GitHubResponse(response.status, dict(response.headers.items()), body)
    except HTTPError as exc:
        # Keep only the status and headers. Error bodies can echo private details.
        return GitHubResponse(exc.code, dict(exc.headers.items()) if exc.headers else {}, b"")
    except (URLError, TimeoutError, OSError) as exc:
        if isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError):
            raise GitHubAPIError("TIMEOUT", "GitHub did not respond before the request timed out.") from None
        raise GitHubAPIError("NETWORK_ERROR", "GitHub could not be reached. Check connectivity and try again.") from None


@dataclass(frozen=True)
class PullRequestRef:
    owner: str
    repository: str
    number: int


def parse_pull_request_url(value: str) -> PullRequestRef:
    """Accept only canonical HTTPS github.com owner/repo/pull/N URLs."""
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError("Enter a valid GitHub pull request URL.")
    parsed = urlparse(value.strip())
    try:
        port = parsed.port
    except ValueError:
        port = -1
    if (parsed.scheme != "https" or parsed.hostname != "github.com" or port is not None
            or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment):
        raise ValueError("Use a canonical https://github.com/owner/repository/pull/number URL.")
    parts = [item for item in parsed.path.split("/") if item]
    if len(parts) != 4:
        raise ValueError("Use a canonical https://github.com/owner/repository/pull/number URL.")
    owner, repository, pull_word, number_text = parts[:4]
    if (not _OWNER_REPO.fullmatch(owner) or owner in {".", ".."}
            or not _OWNER_REPO.fullmatch(repository) or repository in {".", ".."}
            or pull_word.casefold() != "pull" or not number_text.isascii()
            or not number_text.isdigit() or int(number_text) < 1):
        raise ValueError("The GitHub pull request URL has an invalid owner, repository or pull request number.")
    return PullRequestRef(owner, repository, int(number_text))


class GitHubClient:
    """GET-only REST client. It never writes comments, statuses, refs or files."""

    api_root = "https://api.github.com"

    def __init__(
        self,
        *,
        token: str | None = None,
        timeout_seconds: int = 12,
        transport: Transport | None = None,
    ) -> None:
        if token is not None and not isinstance(token, str):
            raise TypeError("GitHub token must be a string or None")
        if token is not None and ("\r" in token or "\n" in token):
            raise ValueError("GitHub token configuration is invalid")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 30:
            raise ValueError("GitHub request timeout must be between 1 and 30 seconds")
        self._token = token.strip() if token else None
        self.timeout_seconds = timeout_seconds
        self._transport = transport or _urlopen_transport

    @classmethod
    def from_environment(cls, *, token: str | None = None, timeout_seconds: int = 12) -> "GitHubClient":
        import os

        return cls(token=token if token is not None else os.getenv("GITHUB_TOKEN"),
                   timeout_seconds=timeout_seconds)

    def get_json(self, path: str, *, query: dict[str, str | int] | None = None) -> object:
        if not path.startswith("/repos/") or ".." in path.split("/"):
            raise ValueError("GitHub API path is invalid")
        url = self.api_root + path
        if query:
            url += "?" + urlencode(query)
        response = self._get(url, MAX_JSON_BYTES)
        if len(response.body) > MAX_JSON_BYTES:
            raise GitHubAPIError("RESPONSE_TOO_LARGE", "GitHub returned data above the response size limit.")
        try:
            return json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            raise GitHubAPIError("MALFORMED_RESPONSE", "GitHub returned malformed JSON.") from None

    def get_content_json(self, owner: str, repository: str, path: str, ref: str) -> object:
        safe_path = "/".join(quote(part, safe="") for part in path.split("/"))
        query = urlencode({"ref": ref})
        response = self._get(
            f"{self.api_root}/repos/{quote(owner, safe='')}/{quote(repository, safe='')}/contents/{safe_path}?{query}",
            MAX_CONTENT_RESPONSE_BYTES,
        )
        if len(response.body) > MAX_CONTENT_RESPONSE_BYTES:
            raise GitHubAPIError("CONTENT_TOO_LARGE", "A changed source file exceeds the retrieval size limit.")
        try:
            return json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            raise GitHubAPIError("MALFORMED_RESPONSE", "GitHub returned malformed source metadata.") from None

    def get_check_runs(self, owner: str, repository: str, head_sha: str) -> object:
        return self.get_json(f"/repos/{quote(owner,safe='')}/{quote(repository,safe='')}/commits/{validate_pull_sha(head_sha)}/check-runs", query={"per_page":100})

    def get_workflow_runs(self, owner: str, repository: str, head_sha: str) -> object:
        return self.get_json(f"/repos/{quote(owner,safe='')}/{quote(repository,safe='')}/actions/runs", query={"head_sha":validate_pull_sha(head_sha),"per_page":100})

    def get_job_log(self, owner: str, repository: str, job_id: int) -> tuple[str, str]:
        """Fetch a bounded Actions job log; redirect destinations remain HTTPS only."""
        url=f"{self.api_root}/repos/{quote(owner,safe='')}/{quote(repository,safe='')}/actions/jobs/{int(job_id)}/logs"
        response=self._get(url, MAX_LOG_BYTES)
        if len(response.body)>MAX_LOG_BYTES:
            return response.body[:MAX_LOG_BYTES].decode('utf-8',errors='replace'), 'TRUNCATED'
        return response.body.decode('utf-8',errors='replace'), 'AVAILABLE'

    def get_url_text(self, url: str, maximum_bytes: int = MAX_LOG_BYTES) -> tuple[str, str]:
        parsed=urlparse(url)
        if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password:
            raise GitHubAPIError('INVALID_LOG_URL','GitHub returned an unsafe log download URL.')
        request=Request(url,method='GET',headers={'User-Agent':'phase2-read-only-review'})
        response=self._transport(request,self.timeout_seconds,maximum_bytes)
        if not isinstance(response,GitHubResponse) or response.status<200 or response.status>=300:
            raise GitHubAPIError('LOG_UNAVAILABLE','The CI log download was inaccessible.')
        return response.body[:maximum_bytes].decode('utf-8',errors='replace'), ('TRUNCATED' if len(response.body)>maximum_bytes else 'AVAILABLE')

    def _get(self, url: str, maximum_bytes: int) -> GitHubResponse:
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.hostname != "api.github.com":
            raise ValueError("GitHub requests must use the fixed HTTPS API origin")
        request = Request(url, method="GET", headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "phase2-read-only-review",
        })
        if self._token:
            request.add_unredirected_header("Authorization", f"Bearer {self._token}")
        response = self._transport(request, self.timeout_seconds, maximum_bytes)
        if not isinstance(response, GitHubResponse):
            raise GitHubAPIError("INVALID_TRANSPORT", "GitHub transport returned an invalid response.")
        if response.status < 200 or response.status >= 300:
            self._raise_http(response)
        return response

    @staticmethod
    def _raise_http(response: GitHubResponse) -> None:
        headers = {str(key).casefold(): str(value) for key, value in response.headers.items()}
        if response.status == 401:
            raise GitHubAPIError("AUTHENTICATION_FAILED", "GitHub rejected the configured read-only token.")
        if response.status in {403, 429}:
            remaining = headers.get("x-ratelimit-remaining")
            if response.status == 429 or remaining == "0" or "retry-after" in headers:
                raise GitHubAPIError("RATE_LIMITED", "GitHub rate limit reached. Wait before retrying.")
            raise GitHubAPIError("ACCESS_DENIED", "GitHub denied access to this repository or pull request.")
        if response.status == 404:
            raise GitHubAPIError("NOT_FOUND_OR_PRIVATE", "The pull request or source file was not found or is not accessible.")
        if response.status == 422:
            raise GitHubAPIError("INVALID_REQUEST", "GitHub could not process the pull request request.")
        if response.status >= 500:
            raise GitHubAPIError("GITHUB_UNAVAILABLE", "GitHub is temporarily unavailable. Try again later.")
        raise GitHubAPIError("HTTP_ERROR", f"GitHub returned HTTP status {response.status}.")


def validate_pull_sha(value: object) -> str:
    if not isinstance(value, str) or not _PR_SHA.fullmatch(value):
        raise GitHubAPIError("MALFORMED_PULL_METADATA", "GitHub returned an invalid base or head commit SHA.")
    return value.lower()
