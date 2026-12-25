"""Typed, restricted httpx GitHub REST & Git Database API client (D1, D2, D3).

Security invariants:
- Uses ``GITHUB_API_BASE_URL`` (defaults to https://api.github.com; tests point
  to the local fake GitHub server and NEVER contact github.com).
- Exposes ONLY read endpoints, Git Database API object/ref creation
  (POST /git/blobs, /git/trees, /git/commits, /git/refs), and PR creation/read.
- Contains NO merge, PR approval, branch-protection, force-push, or PATCH ref
  methods anywhere.
- Never logs Authorization headers, tokens, private keys, or raw secrets.
- Classifies errors strictly: retries transient 5xx/transport errors with
  jittered backoff and rate-limits respecting Retry-After; NEVER retries
  permanent 401/403/404/422 errors blindly.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
import logging
import random
import time
from typing import Any

import httpx

from app.core.config import Settings, get_settings
from app.github.auth import GitHubAppAuthService

logger = logging.getLogger(__name__)

SleepFn = Callable[[float], None]

_MAX_RETRY_AFTER_SECONDS = 60.0


class GitHubError(RuntimeError):
    """Base error for GitHub API client failures."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class GitHubTransientError(GitHubError):
    """Retryable transient error (5xx, timeout, connection failure)."""


class GitHubRateLimitError(GitHubTransientError):
    """Retryable rate-limit response carrying bounded Retry-After seconds."""

    def __init__(self, message: str, *, status_code: int, retry_after_seconds: float) -> None:
        super().__init__(message, status_code=status_code)
        self.retry_after_seconds = retry_after_seconds


class GitHubPermanentError(GitHubError):
    """Non-retryable client/auth/validation error (401, 403, 404, 422)."""


@dataclass(frozen=True)
class GitHubRepoInfo:
    github_repo_id: int
    owner: str
    name: str
    full_name: str
    default_branch: str
    is_private: bool
    archived: bool = False


@dataclass(frozen=True)
class GitHubFileEntry:
    path: str
    entry_type: str  # "file", "symlink", "dir", "submodule"
    sha: str
    content: bytes | None = None
    target: str | None = None


class GitHubClient:
    """Small, strictly typed httpx client for Phase 7 GitHub App operations."""

    def __init__(
        self,
        *,
        cfg: Settings | None = None,
        auth_service: GitHubAppAuthService | None = None,
        http_client: httpx.Client | None = None,
        sleep_fn: SleepFn | None = None,
    ) -> None:
        self._cfg = cfg or get_settings()
        self._auth = auth_service or GitHubAppAuthService(cfg=self._cfg)
        self._own_client = http_client is None
        self._client = http_client or httpx.Client(timeout=self._cfg.github_http_timeout_seconds)
        self._sleep = sleep_fn or time.sleep

    def close(self) -> None:
        if self._own_client:
            self._client.close()

    def _parse_retry_after(self, headers: httpx.Headers) -> float:
        raw = headers.get("Retry-After")
        if raw:
            try:
                return min(_MAX_RETRY_AFTER_SECONDS, max(0.0, float(raw.strip())))
            except ValueError:
                pass
        reset_raw = headers.get("X-RateLimit-Reset")
        if reset_raw:
            try:
                delta = float(reset_raw.strip()) - time.time()
                return min(_MAX_RETRY_AFTER_SECONDS, max(1.0, delta))
            except ValueError:
                pass
        return 1.0

    def _classify_error(self, resp: httpx.Response, *, installation_id: int | None = None) -> GitHubError:
        code = resp.status_code
        is_rate_limited = code == 429 or (
            code == 403
            and (
                "Retry-After" in resp.headers
                or resp.headers.get("X-RateLimit-Remaining") == "0"
            )
        )
        if is_rate_limited:
            retry_after = self._parse_retry_after(resp.headers)
            return GitHubRateLimitError(
                f"GitHub rate limit exceeded (HTTP {code})",
                status_code=code,
                retry_after_seconds=retry_after,
            )
        if 500 <= code < 600:
            return GitHubTransientError(f"GitHub server error (HTTP {code})", status_code=code)
        if code == 401 and installation_id is not None:
            self._auth.invalidate_installation_token(installation_id)
        return GitHubPermanentError(f"GitHub permanent error (HTTP {code})", status_code=code)

    def _request(
        self,
        method: str,
        path: str,
        *,
        installation_id: int | None = None,
        use_app_jwt: bool = False,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        allow_404: bool = False,
        retry_transient: bool = True,
    ) -> dict[str, Any] | list[Any] | None:
        url = f"{self._cfg.github_api_base_url}{path}"
        max_attempts = max(1, int(self._cfg.github_max_retries) + 1)

        for attempt in range(1, max_attempts + 1):
            if use_app_jwt:
                bearer = self._auth.create_app_jwt()
            elif installation_id is not None:
                bearer = self._auth.get_installation_token(
                    installation_id,
                    http_client=self._client,
                )
            else:
                raise ValueError("Either installation_id or use_app_jwt=True is required")

            headers = {
                "Authorization": f"Bearer {bearer}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            t0 = time.monotonic()
            try:
                resp = self._client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                    params=params,
                )
            except httpx.HTTPError as exc:
                err_cls = type(exc).__name__
                logger.warning(
                    "github_http_transport_error",
                    extra={"method": method, "path": path, "attempt": attempt, "error_class": err_cls},
                )
                if not retry_transient or attempt >= max_attempts:
                    raise GitHubTransientError(f"GitHub transport error: {err_cls}") from exc
                delay = min(10.0, (0.5 * (2 ** (attempt - 1))) * random.uniform(0.8, 1.2))
                self._sleep(delay)
                continue

            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
            logger.info(
                "github_api_call",
                extra={
                    "method": method,
                    "path": path,
                    "status_code": resp.status_code,
                    "attempt": attempt,
                    "latency_ms": latency_ms,
                },
            )

            if allow_404 and resp.status_code == 404:
                return None
            if 200 <= resp.status_code < 300:
                if resp.status_code == 204 or not resp.content:
                    return {}
                return resp.json()

            classified = self._classify_error(resp, installation_id=installation_id)
            if isinstance(classified, GitHubPermanentError):
                # Never retry 401/403/404/422 blindly
                raise classified
            if isinstance(classified, GitHubRateLimitError):
                if attempt >= max_attempts:
                    raise classified
                self._sleep(classified.retry_after_seconds)
                continue
            if not retry_transient or attempt >= max_attempts:
                raise classified
            delay = min(10.0, (0.5 * (2 ** (attempt - 1))) * random.uniform(0.8, 1.2))
            self._sleep(delay)

        raise GitHubTransientError("GitHub request exhausted retries")

    # --- App & Installation Read Endpoints ---

    def list_installations(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/app/installations", use_app_jwt=True)
        return list(data) if isinstance(data, list) else []

    def list_installation_repositories(self, installation_id: int) -> list[GitHubRepoInfo]:
        data = self._request(
            "GET",
            "/installation/repositories",
            installation_id=installation_id,
        )
        raw_repos = data.get("repositories", []) if isinstance(data, dict) else []
        out: list[GitHubRepoInfo] = []
        for item in raw_repos:
            owner_obj = item.get("owner") or {}
            out.append(
                GitHubRepoInfo(
                    github_repo_id=int(item["id"]),
                    owner=str(owner_obj.get("login") or ""),
                    name=str(item["name"]),
                    full_name=str(item["full_name"]),
                    default_branch=str(item.get("default_branch") or "main"),
                    is_private=bool(item.get("private", True)),
                    archived=bool(item.get("archived", False)),
                )
            )
        return out

    def get_repository(self, installation_id: int, owner: str, repo: str) -> GitHubRepoInfo:
        data = self._request("GET", f"/repos/{owner}/{repo}", installation_id=installation_id)
        assert isinstance(data, dict)
        owner_obj = data.get("owner") or {}
        return GitHubRepoInfo(
            github_repo_id=int(data["id"]),
            owner=str(owner_obj.get("login") or owner),
            name=str(data["name"]),
            full_name=str(data["full_name"]),
            default_branch=str(data.get("default_branch") or "main"),
            is_private=bool(data.get("private", True)),
            archived=bool(data.get("archived", False)),
        )

    # --- Git Database API (Read + Non-Destructive Object/Branch Creation Only) ---

    def get_ref(self, installation_id: int, owner: str, repo: str, ref: str) -> dict[str, Any] | None:
        cleaned = ref.removeprefix("refs/")
        data = self._request(
            "GET",
            f"/repos/{owner}/{repo}/git/ref/{cleaned}",
            installation_id=installation_id,
            allow_404=True,
        )
        return data if isinstance(data, dict) else None

    def get_commit(self, installation_id: int, owner: str, repo: str, commit_sha: str) -> dict[str, Any]:
        data = self._request(
            "GET",
            f"/repos/{owner}/{repo}/git/commits/{commit_sha}",
            installation_id=installation_id,
        )
        assert isinstance(data, dict)
        return data

    def get_file_entry(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        file_path: str,
        *,
        ref: str,
    ) -> GitHubFileEntry | None:
        """Fetch file metadata & content at an exact ref (exposes entry_type so symlinks are rejected)."""
        data = self._request(
            "GET",
            f"/repos/{owner}/{repo}/contents/{file_path.lstrip('/')}",
            installation_id=installation_id,
            params={"ref": ref},
            allow_404=True,
        )
        if not isinstance(data, dict):
            return None
        entry_type = str(data.get("type") or "file")
        sha = str(data.get("sha") or "")
        target = str(data.get("target")) if data.get("target") is not None else None
        raw: bytes | None = None
        if entry_type == "file":
            if data.get("encoding") == "base64" and isinstance(data.get("content"), str):
                raw = base64.b64decode(data["content"])
            elif isinstance(data.get("content"), str):
                raw = data["content"].encode("utf-8")
        return GitHubFileEntry(
            path=str(data.get("path") or file_path),
            entry_type=entry_type,
            sha=sha,
            content=raw,
            target=target,
        )

    def get_file_content(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        file_path: str,
        *,
        ref: str,
    ) -> bytes | None:
        entry = self.get_file_entry(installation_id, owner, repo, file_path, ref=ref)
        return entry.content if entry is not None and entry.entry_type == "file" else None

    def create_blob(self, installation_id: int, owner: str, repo: str, content: bytes) -> str:
        encoded = base64.b64encode(content).decode("ascii")
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/git/blobs",
            installation_id=installation_id,
            json_body={"content": encoded, "encoding": "base64"},
        )
        assert isinstance(data, dict) and isinstance(data.get("sha"), str)
        return data["sha"]

    def create_tree(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        *,
        base_tree_sha: str,
        tree_entries: list[dict[str, str]],
    ) -> str:
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/git/trees",
            installation_id=installation_id,
            json_body={"base_tree": base_tree_sha, "tree": tree_entries},
        )
        assert isinstance(data, dict) and isinstance(data.get("sha"), str)
        return data["sha"]

    def create_commit(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        *,
        message: str,
        tree_sha: str,
        parent_sha: str,
        author_name: str | None = None,
        author_email: str | None = None,
    ) -> str:
        identity = {
            "name": author_name or self._cfg.github_bot_name,
            "email": author_email or self._cfg.github_bot_email,
        }
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/git/commits",
            installation_id=installation_id,
            json_body={
                "message": message,
                "tree": tree_sha,
                "parents": [parent_sha],
                "author": identity,
                "committer": identity,
            },
        )
        assert isinstance(data, dict) and isinstance(data.get("sha"), str)
        return data["sha"]

    def create_ref(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        *,
        branch_name: str,
        sha: str,
    ) -> dict[str, Any]:
        """Create a brand-new branch ref via POST /git/refs (never PATCH, never force)."""
        full_ref = branch_name if branch_name.startswith("refs/heads/") else f"refs/heads/{branch_name}"
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/git/refs",
            installation_id=installation_id,
            json_body={"ref": full_ref, "sha": sha},
            retry_transient=False,
        )
        assert isinstance(data, dict)
        return data

    # --- Pull Requests & Read-Only Observation Endpoints (NO merge, NO approve) ---

    def create_pull_request(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        *,
        title: str,
        head: str,
        base: str,
        body: str,
        draft: bool = True,
    ) -> dict[str, Any]:
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/pulls",
            installation_id=installation_id,
            json_body={
                "title": title,
                "head": head,
                "base": base,
                "body": body,
                "draft": bool(draft),
            },
            retry_transient=False,
        )
        assert isinstance(data, dict)
        return data

    def list_pull_requests(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        *,
        head: str | None = None,
        state: str = "all",
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"state": state}
        if head:
            params["head"] = head
        data = self._request(
            "GET",
            f"/repos/{owner}/{repo}/pulls",
            installation_id=installation_id,
            params=params,
        )
        return list(data) if isinstance(data, list) else []

    def get_pull_request(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        pr_number: int,
    ) -> dict[str, Any]:
        data = self._request(
            "GET",
            f"/repos/{owner}/{repo}/pulls/{int(pr_number)}",
            installation_id=installation_id,
        )
        assert isinstance(data, dict)
        return data

    def list_pull_request_reviews(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        pr_number: int,
    ) -> list[dict[str, Any]]:
        data = self._request(
            "GET",
            f"/repos/{owner}/{repo}/pulls/{int(pr_number)}/reviews",
            installation_id=installation_id,
        )
        return list(data) if isinstance(data, list) else []

    def list_check_runs_for_ref(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        ref: str,
    ) -> list[dict[str, Any]]:
        data = self._request(
            "GET",
            f"/repos/{owner}/{repo}/commits/{ref}/check-runs",
            installation_id=installation_id,
        )
        if isinstance(data, dict):
            return list(data.get("check_runs") or [])
        return []
