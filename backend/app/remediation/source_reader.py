"""Safe read-only base-commit source reader and version verifier (D2/D3).

Reads source exclusively from Git commit objects via ``RestrictedGitRunner``.
Never reads or writes the working tree, never executes repository code, and
never runs Git hooks or write commands.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

from app.core.config import get_settings
from app.investigation.git_runner import (
    GitRunnerError,
    GitSecurityError,
    RestrictedGitRunner,
    validate_commit_hash,
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_ANCESTOR_SEARCH_LIMIT = 500


class SourceReadSecurityError(ValueError):
    """Raised when a requested path or object violates D2/D3 safety rules."""


class SourceReadError(RuntimeError):
    """Raised when a file cannot be read safely from the base commit."""


@dataclass(frozen=True)
class BaseCommitFile:
    """Immutable snapshot of a single UTF-8 text file read from a Git commit object."""

    repo_name: str
    commit_hash: str
    path: str
    content: str
    byte_size: int
    sha256: str


@dataclass(frozen=True)
class VersionVerificationResult:
    """Outcome of verifying base_commit against repository.indexed_commit."""

    verified: bool
    reason: str
    base_commit: str
    indexed_commit: str
    is_exact_match: bool
    is_verified_ancestor: bool
    modified_cited_files: tuple[str, ...] = ()
    missing_files: tuple[str, ...] = ()
    missing_symbols: tuple[str, ...] = ()


def validate_safe_repo_path(rel_path: str) -> str:
    """Pure path validation for base-commit object reads (no working-tree access)."""
    if not isinstance(rel_path, str):
        raise SourceReadSecurityError("Path must be a string")
    if "\x00" in rel_path:
        raise SourceReadSecurityError("Path must not contain NUL bytes")
    cleaned = rel_path.strip().replace("\\", "/")
    if not cleaned:
        raise SourceReadSecurityError("Path must not be empty")
    if cleaned.startswith("/") or cleaned.startswith("-"):
        raise SourceReadSecurityError("Absolute or flag-like paths are not permitted")
    if _WINDOWS_DRIVE_RE.match(cleaned):
        raise SourceReadSecurityError("Drive-letter paths are not permitted")
    parts = cleaned.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SourceReadSecurityError("Path traversal or non-canonical segments are not permitted")
    if parts[0].lower() == ".git" or ".git" in [p.lower() for p in parts]:
        raise SourceReadSecurityError(".git internals are not accessible")
    return cleaned


def extract_python_symbols(source_code: str) -> set[str]:
    """Extract defined top-level/nested class, function, and method names via ast.parse (no execution)."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return set()

    symbols: set[str] = set()

    def _visit(node: ast.AST, prefix: str = "") -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                symbols.add(child.name)
                qualified = f"{prefix}.{child.name}" if prefix else child.name
                symbols.add(qualified)
                _visit(child, qualified)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbols.add(child.name)
                qualified = f"{prefix}.{child.name}" if prefix else child.name
                symbols.add(qualified)
                _visit(child, qualified)

    _visit(tree)
    return symbols


class BaseCommitSourceReader:
    """Reads files and verifies commit/symbol state strictly from Git commit objects."""

    def __init__(
        self,
        *,
        git_runner: RestrictedGitRunner | None = None,
        max_file_bytes: int | None = None,
    ) -> None:
        cfg = get_settings()
        self._git = git_runner or RestrictedGitRunner()
        self._max_file_bytes = (
            max_file_bytes if max_file_bytes is not None else cfg.remediation_max_source_file_bytes
        )

    def commit_exists(self, repo_name: str, commit_hash: str) -> bool:
        return self._git.commit_exists(repo_name, commit_hash)

    def _ls_tree_entry(self, repo_name: str, commit_hash: str, safe_path: str) -> tuple[str, str] | None:
        """Return (mode, blob_oid) from ``git ls-tree <commit> -- <path>``, or None if absent."""
        safe_sha = validate_commit_hash(commit_hash)
        try:
            res = self._git.run(repo_name, "ls-tree", [safe_sha, "--", safe_path])
        except (GitSecurityError, GitRunnerError):
            return None
        line = res.stdout.strip()
        if not line:
            return None
        # Format: "<mode> <type> <oid>\t<path>"
        meta_part = line.split("\t", 1)[0]
        fields = meta_part.split()
        if len(fields) < 3:
            return None
        mode, obj_type, oid = fields[0], fields[1], fields[2]
        if mode == "120000":
            raise SourceReadSecurityError(f"Symlink target '{safe_path}' is refused")
        if obj_type != "blob":
            raise SourceReadSecurityError(f"Non-blob Git object '{safe_path}' (type={obj_type}) is refused")
        return mode, oid

    def read_file(self, repo_name: str, commit_hash: str, rel_path: str) -> BaseCommitFile:
        """Read a UTF-8 text file from a Git commit object with size, symlink, and binary guards."""
        safe_sha = validate_commit_hash(commit_hash)
        safe_path = validate_safe_repo_path(rel_path)

        entry = self._ls_tree_entry(repo_name, safe_sha, safe_path)
        if entry is None:
            raise SourceReadError(f"File '{safe_path}' does not exist at commit {safe_sha[:12]}")

        object_spec = f"{safe_sha}:{safe_path}"
        try:
            size_res = self._git.run(repo_name, "cat-file", ["-s", object_spec])
            blob_size = int(size_res.stdout.strip())
        except (GitSecurityError, GitRunnerError, ValueError) as exc:
            raise SourceReadError(f"Unable to inspect size of '{safe_path}' at {safe_sha[:12]}") from exc

        if blob_size > self._max_file_bytes:
            raise SourceReadSecurityError(
                f"File '{safe_path}' ({blob_size} bytes) exceeds limit ({self._max_file_bytes} bytes)"
            )

        try:
            show_res = self._git.run(
                repo_name,
                "show",
                [object_spec],
                reject_oversized=True,
            )
        except (GitSecurityError, GitRunnerError) as exc:
            raise SourceReadError(f"Unable to read '{safe_path}' at {safe_sha[:12]}") from exc

        content = show_res.stdout
        if "\x00" in content or "\ufffd" in content:
            raise SourceReadSecurityError(f"Binary or non-UTF-8 file '{safe_path}' is refused")

        content_bytes = content.encode("utf-8")
        if len(content_bytes) > self._max_file_bytes:
            raise SourceReadSecurityError(
                f"File '{safe_path}' exceeds byte cap ({self._max_file_bytes} bytes)"
            )

        return BaseCommitFile(
            repo_name=repo_name,
            commit_hash=safe_sha,
            path=safe_path,
            content=content,
            byte_size=len(content_bytes),
            sha256=hashlib.sha256(content_bytes).hexdigest(),
        )

    def is_ancestor(self, repo_name: str, ancestor_commit: str, descendant_commit: str) -> bool:
        """Return True iff ancestor_commit appears in the history of descendant_commit."""
        try:
            anc = validate_commit_hash(ancestor_commit)
            desc = validate_commit_hash(descendant_commit)
        except GitSecurityError:
            return False
        if anc == desc:
            return True
        if not self.commit_exists(repo_name, anc) or not self.commit_exists(repo_name, desc):
            return False
        try:
            res = self._git.run(
                repo_name,
                "log",
                ["--format=%H", "-n", str(_ANCESTOR_SEARCH_LIMIT), desc],
            )
        except (GitSecurityError, GitRunnerError):
            return False
        history = [line.strip().lower() for line in res.stdout.splitlines() if line.strip()]
        return any(h == anc or h.startswith(anc) for h in history)

    def verify_repository_version_and_symbols(
        self,
        *,
        repo_name: str,
        base_commit: str,
        indexed_commit: str,
        cited_files: Sequence[str],
        cited_file_symbols: dict[str, Sequence[str]] | None = None,
    ) -> VersionVerificationResult:
        """Verify base_commit vs indexed_commit and confirm cited files/symbols exist at base_commit."""
        try:
            safe_base = validate_commit_hash(base_commit)
            safe_indexed = validate_commit_hash(indexed_commit)
        except GitSecurityError as exc:
            return VersionVerificationResult(
                verified=False,
                reason=f"Invalid commit hash: {exc}",
                base_commit=str(base_commit),
                indexed_commit=str(indexed_commit),
                is_exact_match=False,
                is_verified_ancestor=False,
            )

        if not self.commit_exists(repo_name, safe_base):
            return VersionVerificationResult(
                verified=False,
                reason=f"Base commit {safe_base[:12]} does not exist in repository '{repo_name}'",
                base_commit=safe_base,
                indexed_commit=safe_indexed,
                is_exact_match=False,
                is_verified_ancestor=False,
            )

        if not self.commit_exists(repo_name, safe_indexed):
            return VersionVerificationResult(
                verified=False,
                reason=f"Indexed commit {safe_indexed[:12]} does not exist in repository '{repo_name}'",
                base_commit=safe_base,
                indexed_commit=safe_indexed,
                is_exact_match=False,
                is_verified_ancestor=False,
            )

        is_exact = safe_base == safe_indexed
        is_anc = True if is_exact else self.is_ancestor(repo_name, safe_base, safe_indexed)
        if not is_anc:
            return VersionVerificationResult(
                verified=False,
                reason=(
                    f"Base commit {safe_base[:12]} is not equal to or an ancestor of "
                    f"indexed commit {safe_indexed[:12]}"
                ),
                base_commit=safe_base,
                indexed_commit=safe_indexed,
                is_exact_match=False,
                is_verified_ancestor=False,
            )

        unique_files = sorted({validate_safe_repo_path(f) for f in cited_files if f and f.strip()})
        missing_files: list[str] = []
        modified_files: list[str] = []
        missing_symbols: list[str] = []
        symbol_map = cited_file_symbols or {}

        for rel_path in unique_files:
            try:
                base_file = self.read_file(repo_name, safe_base, rel_path)
            except (SourceReadError, SourceReadSecurityError):
                missing_files.append(rel_path)
                continue

            if not is_exact:
                try:
                    indexed_file = self.read_file(repo_name, safe_indexed, rel_path)
                except (SourceReadError, SourceReadSecurityError):
                    modified_files.append(rel_path)
                    continue
                if base_file.sha256 != indexed_file.sha256:
                    modified_files.append(rel_path)

            expected_syms = symbol_map.get(rel_path, ())
            if expected_syms and rel_path.endswith(".py"):
                present_syms = extract_python_symbols(base_file.content)
                for sym in expected_syms:
                    cleaned_sym = sym.strip()
                    if cleaned_sym and cleaned_sym not in present_syms:
                        missing_symbols.append(f"{rel_path}:{cleaned_sym}")

        if missing_files:
            return VersionVerificationResult(
                verified=False,
                reason=f"Cited files missing at base commit {safe_base[:12]}: {', '.join(missing_files)}",
                base_commit=safe_base,
                indexed_commit=safe_indexed,
                is_exact_match=is_exact,
                is_verified_ancestor=is_anc,
                missing_files=tuple(missing_files),
            )

        if modified_files:
            return VersionVerificationResult(
                verified=False,
                reason=(
                    f"Repository moved ahead ({safe_indexed[:12]}) and modified cited files: "
                    f"{', '.join(modified_files)}"
                ),
                base_commit=safe_base,
                indexed_commit=safe_indexed,
                is_exact_match=is_exact,
                is_verified_ancestor=is_anc,
                modified_cited_files=tuple(modified_files),
            )

        if missing_symbols:
            return VersionVerificationResult(
                verified=False,
                reason=f"Cited symbols not found at base commit {safe_base[:12]}: {', '.join(missing_symbols)}",
                base_commit=safe_base,
                indexed_commit=safe_indexed,
                is_exact_match=is_exact,
                is_verified_ancestor=is_anc,
                missing_symbols=tuple(missing_symbols),
            )

        return VersionVerificationResult(
            verified=True,
            reason=(
                "Base commit matches repository indexed commit and all cited files/symbols exist."
                if is_exact
                else (
                    f"Base commit {safe_base[:12]} is a verified ancestor of {safe_indexed[:12]} "
                    "and all cited files are byte-identical."
                )
            ),
            base_commit=safe_base,
            indexed_commit=safe_indexed,
            is_exact_match=is_exact,
            is_verified_ancestor=is_anc,
        )


def compute_directory_sha256_manifest(root: Path) -> dict[str, str]:
    """Compute a deterministic relative-path -> SHA-256 manifest over all files (including .git)."""
    manifest: dict[str, str] = {}
    resolved = root.resolve()
    for path in sorted(resolved.rglob("*")):
        if path.is_file():
            rel = path.relative_to(resolved).as_posix()
            manifest[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return manifest
