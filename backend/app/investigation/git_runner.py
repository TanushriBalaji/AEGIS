"""D5 restricted read-only Git runner.

Only allowlisted read-only subcommands are permitted. No write operations exist
in this module. Hooks, external diff drivers, textconv filters, system/global
configs, interactive prompts, and network protocols are disabled on every call.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess

from app.code_intelligence.provider import LocalGitProvider
from app.core.config import get_settings

ALLOWLISTED_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "rev-parse",
        "log",
        "show",
        "diff",
        "cat-file",
        "ls-tree",
        "blame",
    }
)

ARCHIVE_ALLOWLISTED_SUBCOMMANDS: frozenset[str] = ALLOWLISTED_SUBCOMMANDS | frozenset({"archive"})

_DIFF_LIKE_SUBCOMMANDS: frozenset[str] = frozenset({"diff", "show", "log"})
_COMMIT_HASH_RE = re.compile(r"^[0-9a-f]{7,40}$")
_COMMIT_RANGE_RE = re.compile(r"^[0-9a-f]{7,40}\.\.[0-9a-f]{7,40}$")

_FORBIDDEN_ARG_PREFIXES = (
    "--upload-pack",
    "--exec",
    "--remote",
    "--ext-diff",
    "--textconv",
    "--output=",
    "-c",
    "--config-env",
    "--git-dir",
    "--work-tree",
    "http://",
    "https://",
    "ssh://",
    "git://",
    "file://",
    "ftp://",
)

_FORBIDDEN_EXACT_ARGS = frozenset(
    {
        "--output",
        "-o",
        "--remote",
        "--ext-diff",
        "--textconv",
        "-c",
        "--config-env",
    }
)


class GitSecurityError(ValueError):
    """Raised when a Git command, argument, hash, or path violates D5 safety rules."""


class GitRunnerError(RuntimeError):
    """Raised when an allowlisted read-only Git command fails or exceeds limits."""


@dataclass(frozen=True)
class GitCommandResult:
    subcommand: str
    stdout: str
    truncated: bool
    output_bytes: int


def validate_commit_hash(commit_hash: str) -> str:
    if not isinstance(commit_hash, str):
        raise GitSecurityError("Commit hash must be a string")
    cleaned = commit_hash.strip().lower()
    if not _COMMIT_HASH_RE.fullmatch(cleaned):
        raise GitSecurityError("Invalid commit hash format")
    return cleaned


def validate_commit_range(commit_range: str) -> str:
    if not isinstance(commit_range, str):
        raise GitSecurityError("Commit range must be a string")
    cleaned = commit_range.strip().lower()
    if not _COMMIT_RANGE_RE.fullmatch(cleaned):
        raise GitSecurityError("Invalid commit range format")
    return cleaned


def validate_repo_relative_path(repo_root: Path, rel_path: str) -> str:
    if not isinstance(rel_path, str):
        raise GitSecurityError("Repository path must be a string")
    cleaned = rel_path.strip().replace("\\", "/")
    if (
        not cleaned
        or "\x00" in cleaned
        or cleaned.startswith("/")
        or cleaned.startswith("-")
        or ":" in cleaned.split("/")[0]
    ):
        raise GitSecurityError("Invalid repository-relative path")
    parts = cleaned.split("/")
    if any(part in ("..", "") for part in parts):
        raise GitSecurityError("Path traversal is not permitted")
    resolved_root = repo_root.resolve()
    resolved_target = (resolved_root / cleaned).resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise GitSecurityError("Path escapes repository root")
    return cleaned


def _null_device() -> str:
    return "NUL" if os.name == "nt" else "/dev/null"


class RestrictedGitRunner:
    """Executes strictly allowlisted read-only git subcommands against allowlisted local repos."""

    def __init__(
        self,
        *,
        provider: LocalGitProvider | None = None,
        timeout_seconds: int | None = None,
        max_output_bytes: int | None = None,
    ) -> None:
        cfg = get_settings()
        self._provider = provider or LocalGitProvider()
        self._timeout_seconds = (
            timeout_seconds if timeout_seconds is not None else cfg.investigation_git_timeout_seconds
        )
        self._max_output_bytes = (
            max_output_bytes if max_output_bytes is not None else cfg.investigation_git_max_output_bytes
        )

    def _validate_args(
        self,
        subcommand: str,
        args: Sequence[str],
        repo_path: Path,
        *,
        allow_archive: bool = False,
    ) -> list[str]:
        allowed = ARCHIVE_ALLOWLISTED_SUBCOMMANDS if allow_archive else ALLOWLISTED_SUBCOMMANDS
        if subcommand not in allowed:
            raise GitSecurityError(f"Git subcommand '{subcommand}' is not in the read-only allowlist")

        validated: list[str] = []
        after_double_dash = False
        for arg in args:
            if not isinstance(arg, str) or "\x00" in arg:
                raise GitSecurityError("Git argument must be a NUL-free string")
            if arg == "--":
                after_double_dash = True
                validated.append(arg)
                continue
            if after_double_dash:
                validated.append(validate_repo_relative_path(repo_path, arg))
                continue
            lower = arg.lower()
            if arg in _FORBIDDEN_EXACT_ARGS or any(lower.startswith(p) for p in _FORBIDDEN_ARG_PREFIXES):
                raise GitSecurityError(f"Git argument '{arg}' is forbidden")
            if ".." in arg and not _COMMIT_RANGE_RE.fullmatch(lower):
                raise GitSecurityError("Path traversal or invalid range in git argument")
            validated.append(arg)
        return validated

    def run(
        self,
        repo_name: str,
        subcommand: str,
        args: Sequence[str] = (),
        *,
        reject_oversized: bool = False,
    ) -> GitCommandResult:
        """Run one allowlisted read-only git command with hooks/network disabled and output cap."""
        repo_path = self._provider.resolve_repo_path(repo_name)
        safe_args = self._validate_args(subcommand, args, repo_path)

        null_dev = _null_device()
        cmd: list[str] = [
            "git",
            "-C",
            str(repo_path),
            "-c",
            f"core.hooksPath={null_dev}",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.file.allow=never",
            "--no-pager",
            subcommand,
        ]
        if subcommand in _DIFF_LIKE_SUBCOMMANDS:
            cmd.extend(["--no-ext-diff", "--no-textconv"])
        cmd.extend(safe_args)

        env = {
            **{k: v for k, v in os.environ.items() if k in ("PATH", "SystemRoot", "SYSTEMROOT", "WINDIR")},
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": null_dev,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "",
        }

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=self._timeout_seconds,
                shell=False,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitRunnerError(f"Git '{subcommand}' timed out after {self._timeout_seconds}s") from exc

        if proc.returncode != 0:
            raise GitRunnerError(f"Git '{subcommand}' exited with code {proc.returncode}")

        raw_out = proc.stdout or b""
        truncated = False
        if len(raw_out) > self._max_output_bytes:
            if reject_oversized:
                raise GitRunnerError(
                    f"Git '{subcommand}' output exceeded {self._max_output_bytes} byte cap"
                )
            raw_out = raw_out[: self._max_output_bytes]
            truncated = True

        decoded = raw_out.decode("utf-8", errors="replace")
        return GitCommandResult(
            subcommand=subcommand,
            stdout=decoded,
            truncated=truncated,
            output_bytes=len(raw_out),
        )

    def rev_parse_head(self, repo_name: str) -> str:
        res = self.run(repo_name, "rev-parse", ["HEAD"])
        return validate_commit_hash(res.stdout)

    def commit_exists(self, repo_name: str, commit_hash: str) -> bool:
        try:
            safe_sha = validate_commit_hash(commit_hash)
            res = self.run(repo_name, "cat-file", ["-t", safe_sha])
            return res.stdout.strip() == "commit"
        except (GitSecurityError, GitRunnerError):
            return False

    def archive_commit_tar(
        self,
        repo_name: str,
        commit_hash: str,
        *,
        max_bytes: int | None = None,
        timeout_seconds: int | None = None,
    ) -> bytes:
        """Export a commit tree as an in-memory tar stream via read-only ``git archive`` (no .git/hooks)."""
        safe_sha = validate_commit_hash(commit_hash)
        repo_path = self._provider.resolve_repo_path(repo_name)
        safe_args = self._validate_args("archive", ["--format=tar", safe_sha], repo_path, allow_archive=True)

        null_dev = _null_device()
        cmd: list[str] = [
            "git",
            "-C",
            str(repo_path),
            "-c",
            f"core.hooksPath={null_dev}",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.file.allow=never",
            "--no-pager",
            "archive",
            *safe_args,
        ]
        env = {
            **{k: v for k, v in os.environ.items() if k in ("PATH", "SystemRoot", "SYSTEMROOT", "WINDIR")},
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": null_dev,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "",
        }
        timeout = timeout_seconds if timeout_seconds is not None else self._timeout_seconds
        cap = max_bytes if max_bytes is not None else get_settings().sandbox_max_archive_bytes

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=timeout,
                shell=False,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise GitRunnerError(f"Git 'archive' timed out after {timeout}s") from exc

        if proc.returncode != 0:
            raise GitRunnerError(f"Git 'archive' exited with code {proc.returncode}")

        raw_out = proc.stdout or b""
        if len(raw_out) > cap:
            raise GitRunnerError(f"Git 'archive' output ({len(raw_out)} bytes) exceeded {cap} byte cap")
        return raw_out
