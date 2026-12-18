"""Allowlisted, read-only repository provider with traversal, symlink, binary, and secret guards (D6)."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import subprocess
from typing import Protocol, runtime_checkable

from app.core.config import get_settings
from app.processing.redaction import RegexRedactor

_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_COMMIT_HASH_RE = re.compile(r"^[0-9a-f]{7,40}$")

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "dist",
        "build",
        "vendor",
        "third_party",
        ".next",
        "out",
        "coverage",
        ".idea",
        ".vscode",
        ".eggs",
    }
)

EXCLUDED_FILENAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "cargo.lock",
    }
)

EXCLUDED_EXTENSIONS = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".crt",
        ".cer",
        ".der",
        ".jks",
        ".keystore",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dll",
        ".exe",
        ".bin",
        ".whl",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".zip",
        ".7z",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".pdf",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp3",
        ".mp4",
        ".onnx",
    }
)

SUPPORTED_LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".md": "markdown",
    ".rst": "rst",
    ".txt": "text",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".json": "json",
}

_SECRET_FILENAME_SUBSTRINGS = ("secret", "credential", "private_key", "privkey")


class RepositorySecurityError(ValueError):
    """Raised when a repository path or name violates D6 containment or safety rules."""


@dataclass(frozen=True)
class RepoFile:
    rel_path: str
    size_bytes: int
    language: str
    content_hash: str
    content: str


@dataclass(frozen=True)
class ScanResult:
    repo_name: str
    commit_hash: str
    files: tuple[RepoFile, ...]
    files_scanned: int
    skipped_counts: dict[str, int] = field(default_factory=dict)


@runtime_checkable
class RepositoryProvider(Protocol):
    """Read-only repository access abstraction (D6)."""

    def resolve_repo_path(self, repo_name: str) -> Path: ...

    def get_head_commit(self, repo_name: str) -> str: ...

    def scan_files(self, repo_name: str) -> ScanResult: ...


def validate_repo_name(repo_name: str) -> str:
    if not isinstance(repo_name, str):
        raise RepositorySecurityError("Repository name must be a string")
    cleaned = repo_name.strip()
    if (
        not cleaned
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
        or not _REPO_NAME_RE.fullmatch(cleaned)
    ):
        raise RepositorySecurityError("Repository name contains disallowed characters or traversal")
    return cleaned


def _is_excluded_filename(filename: str) -> str | None:
    lower = filename.lower()
    if lower == ".env" or lower.startswith(".env."):
        return "env_file"
    if lower in EXCLUDED_FILENAMES:
        return "excluded_file"
    if lower.endswith(".min.js") or lower.endswith(".min.css"):
        return "generated_file"
    ext = Path(lower).suffix
    if ext in EXCLUDED_EXTENSIONS:
        return "excluded_extension"
    if any(token in lower for token in _SECRET_FILENAME_SUBSTRINGS):
        return "secret_filename"
    return None


def _is_binary_bytes(raw: bytes) -> bool:
    sample = raw[:8192]
    return b"\x00" in sample


def _null_hooks_path() -> str:
    return "NUL" if os.name == "nt" else "/dev/null"


class LocalGitProvider:
    """Read-only local git repository provider bounded to an allowlisted root directory (D6)."""

    def __init__(
        self,
        *,
        repo_root: str | Path | None = None,
        max_repo_size_mb: int | None = None,
        max_file_bytes: int | None = None,
        git_timeout_seconds: int | None = None,
    ) -> None:
        cfg = get_settings()
        self._root = Path(repo_root if repo_root is not None else cfg.investigation_repo_root).resolve()
        self._max_repo_bytes = (
            max_repo_size_mb if max_repo_size_mb is not None else cfg.investigation_max_repo_size_mb
        ) * 1024 * 1024
        self._max_file_bytes = (
            max_file_bytes if max_file_bytes is not None else cfg.investigation_max_file_bytes
        )
        self._git_timeout = (
            git_timeout_seconds if git_timeout_seconds is not None else cfg.investigation_git_timeout_seconds
        )
        # High-confidence secret detector for source files: excludes unquoted_secret_kv
        # so Python keyword arguments (e.g. api_key=cfg.key) are not false positives,
        # while quoted literals, private keys, JWTs, API keys, and credential URLs skip the file.
        code_redactor = RegexRedactor(redact_pii=False)
        code_redactor.set_rule_enabled("unquoted_secret_kv", False)
        self._secret_redactor = code_redactor

    @property
    def repo_root(self) -> Path:
        return self._root

    def resolve_repo_path(self, repo_name: str) -> Path:
        safe_name = validate_repo_name(repo_name)
        if not self._root.exists() or not self._root.is_dir():
            raise RepositorySecurityError("Configured repository root does not exist")

        raw_candidate = self._root / safe_name
        if raw_candidate.is_symlink():
            resolved = raw_candidate.resolve()
            if not resolved.is_relative_to(self._root) or resolved == self._root:
                raise RepositorySecurityError("Repository symlink escapes allowlisted root")
        else:
            resolved = raw_candidate.resolve()

        if not resolved.is_relative_to(self._root) or resolved == self._root:
            raise RepositorySecurityError("Repository path escapes allowlisted root")
        if not resolved.exists() or not resolved.is_dir():
            raise RepositorySecurityError("Repository directory not found under allowlisted root")
        if not (resolved / ".git").exists():
            raise RepositorySecurityError("Directory is not a git repository")
        return resolved

    def get_head_commit(self, repo_name: str) -> str:
        repo_path = self.resolve_repo_path(repo_name)
        env = {
            **{k: v for k, v in os.environ.items() if k in ("PATH", "SystemRoot", "SYSTEMROOT", "WINDIR")},
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_path),
                "-c",
                f"core.hooksPath={_null_hooks_path()}",
                "--no-pager",
                "rev-parse",
                "HEAD",
            ],
            capture_output=True,
            text=True,
            timeout=self._git_timeout,
            shell=False,
            env=env,
            check=False,
        )
        if proc.returncode != 0:
            raise RepositorySecurityError("Failed to resolve repository HEAD commit")
        commit = proc.stdout.strip().lower()
        if not _COMMIT_HASH_RE.fullmatch(commit):
            raise RepositorySecurityError("Repository HEAD commit hash is invalid")
        return commit

    def scan_files(self, repo_name: str) -> ScanResult:
        repo_path = self.resolve_repo_path(repo_name)
        commit_hash = self.get_head_commit(repo_name)

        files: list[RepoFile] = []
        skipped: dict[str, int] = {}
        files_scanned = 0
        total_bytes = 0

        def _skip(reason: str) -> None:
            skipped[reason] = skipped.get(reason, 0) + 1

        for dirpath, dirnames, filenames in os.walk(repo_path, followlinks=False):
            current_dir = Path(dirpath)
            # Prune excluded directories and symlink directories in place.
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                dpath = current_dir / dname
                if dname in EXCLUDED_DIRS or dname.endswith(".egg-info"):
                    _skip("excluded_dir")
                    continue
                if dpath.is_symlink():
                    _skip("symlink")
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                files_scanned += 1
                fpath = current_dir / fname

                if fpath.is_symlink():
                    _skip("symlink")
                    continue

                resolved_file = fpath.resolve()
                if not resolved_file.is_relative_to(repo_path):
                    _skip("symlink_escape")
                    continue

                excluded_reason = _is_excluded_filename(fname)
                if excluded_reason is not None:
                    _skip(excluded_reason)
                    continue

                ext = fpath.suffix.lower()
                language = SUPPORTED_LANGUAGE_BY_EXT.get(ext)
                if language is None:
                    _skip("unsupported_extension")
                    continue

                try:
                    stat_size = fpath.stat().st_size
                except OSError:
                    _skip("unreadable")
                    continue

                if stat_size > self._max_file_bytes:
                    _skip("oversized_file")
                    continue

                total_bytes += stat_size
                if total_bytes > self._max_repo_bytes:
                    raise RepositorySecurityError("Repository exceeds configured maximum size limit")

                try:
                    raw = fpath.read_bytes()
                except OSError:
                    _skip("unreadable")
                    continue

                if len(raw) > self._max_file_bytes:
                    _skip("oversized_file")
                    continue
                if _is_binary_bytes(raw):
                    _skip("binary_file")
                    continue

                try:
                    text_content = raw.decode("utf-8")
                except UnicodeDecodeError:
                    _skip("binary_file")
                    continue

                # D6: Run Phase 2 redactor over file content; skip files with detected secrets.
                redaction_res = self._secret_redactor.redact_text(text_content)
                if redaction_res.redaction_applied:
                    _skip("detected_secret")
                    continue

                rel_path = fpath.relative_to(repo_path).as_posix()
                content_hash = hashlib.sha256(raw).hexdigest()
                files.append(
                    RepoFile(
                        rel_path=rel_path,
                        size_bytes=len(raw),
                        language=language,
                        content_hash=content_hash,
                        content=text_content,
                    )
                )

        return ScanResult(
            repo_name=validate_repo_name(repo_name),
            commit_hash=commit_hash,
            files=tuple(files),
            files_scanned=files_scanned,
            skipped_counts=skipped,
        )


class GitHubAppProvider:
    """Unimplemented stub (D6: not reachable from any API endpoint)."""

    def resolve_repo_path(self, repo_name: str) -> Path:
        raise NotImplementedError("GitHubAppProvider is not implemented in Phase 4")

    def get_head_commit(self, repo_name: str) -> str:
        raise NotImplementedError("GitHubAppProvider is not implemented in Phase 4")

    def scan_files(self, repo_name: str) -> ScanResult:
        raise NotImplementedError("GitHubAppProvider is not implemented in Phase 4")
