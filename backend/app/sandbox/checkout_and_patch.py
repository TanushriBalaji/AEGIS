"""Clean commit-object checkout via ``git archive`` and pure-Python patch applier (D5).

Never touches the host working tree or ``.git`` directory of any registered
repository. Strips ``.git`` and ``.env`` files defensively, records a
deterministic manifest SHA-256 of the base checkout, applies unified diffs in
pure Python using Phase 5's ``diff_engine``, and independently verifies that
every patched file's SHA-256 matches Phase 5's signed ``artifact_hashes``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac

from app.core.config import get_settings
from app.investigation.git_runner import RestrictedGitRunner, validate_commit_hash
from app.remediation.diff_engine import DiffParseError, parse_unified_diff, reapply_parsed_diff
from app.remediation.source_reader import SourceReadSecurityError, validate_safe_repo_path
from app.sandbox.tar_validator import extract_safe_tar_to_dict


class PatchVerificationError(ValueError):
    """Raised when a patch fails to parse, apply cleanly, or match expected Phase 5 file hashes."""


@dataclass(frozen=True)
class CheckoutTree:
    repo_name: str
    base_commit_hash: str
    files: dict[str, bytes]
    manifest_sha256: str
    file_count: int
    total_bytes: int


@dataclass(frozen=True)
class PatchedTree:
    repo_name: str
    base_commit_hash: str
    files: dict[str, bytes]
    changed_files: tuple[str, ...]
    recomputed_file_hashes: dict[str, str]
    diff_sha256: str


def compute_tree_manifest_sha256(files: Mapping[str, bytes]) -> str:
    """Deterministic SHA-256 over sorted ``path:sha256(bytes)`` lines."""
    lines = [
        f"{path}:{hashlib.sha256(files[path]).hexdigest()}"
        for path in sorted(files.keys())
    ]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def _is_excluded_checkout_path(rel_path: str) -> bool:
    parts = [p.lower() for p in rel_path.split("/")]
    if ".git" in parts:
        return True
    base = parts[-1] if parts else ""
    if base == ".env" or base.startswith(".env."):
        return True
    return False


def checkout_base_commit(
    repo_name: str,
    base_commit_hash: str,
    *,
    git_runner: RestrictedGitRunner | None = None,
    max_archive_bytes: int | None = None,
    max_archive_files: int | None = None,
    timeout_seconds: int | None = None,
) -> CheckoutTree:
    """Export a clean commit tree via ``git archive`` into memory with manifest hash."""
    cfg = get_settings()
    runner = git_runner or RestrictedGitRunner()
    safe_sha = validate_commit_hash(base_commit_hash)
    cap_bytes = max_archive_bytes if max_archive_bytes is not None else cfg.sandbox_max_archive_bytes
    cap_files = max_archive_files if max_archive_files is not None else cfg.sandbox_max_archive_files
    timeout = timeout_seconds if timeout_seconds is not None else cfg.sandbox_checkout_timeout_seconds

    tar_bytes = runner.archive_commit_tar(
        repo_name,
        safe_sha,
        max_bytes=cap_bytes,
        timeout_seconds=timeout,
    )
    raw_files = extract_safe_tar_to_dict(
        tar_bytes,
        max_bytes=cap_bytes,
        max_files=cap_files,
    )
    clean_files = {
        path: data
        for path, data in raw_files.items()
        if not _is_excluded_checkout_path(path)
    }
    manifest_sha = compute_tree_manifest_sha256(clean_files)
    total_bytes = sum(len(v) for v in clean_files.values())
    return CheckoutTree(
        repo_name=repo_name,
        base_commit_hash=safe_sha,
        files=clean_files,
        manifest_sha256=manifest_sha,
        file_count=len(clean_files),
        total_bytes=total_bytes,
    )


def apply_patch_to_checkout(
    checkout: CheckoutTree,
    *,
    unified_diff: str,
    expected_patched_hashes: Mapping[str, str],
    allowed_files: Sequence[str] = (),
) -> PatchedTree:
    """Apply ``unified_diff`` in pure Python and independently verify every patched file's SHA-256."""
    if not unified_diff or not unified_diff.strip():
        raise PatchVerificationError("Unified diff is empty")

    try:
        parsed_diffs = parse_unified_diff(unified_diff)
    except DiffParseError as exc:
        raise PatchVerificationError(f"Failed to parse unified diff: {exc}") from exc

    if not parsed_diffs:
        raise PatchVerificationError("Unified diff contains no file changes")

    allowed_set = {p.replace("\\", "/") for p in allowed_files if p}
    target_paths: list[str] = []
    base_text_files: dict[str, str] = {}

    for fdiff in parsed_diffs:
        try:
            safe_new = validate_safe_repo_path(fdiff.new_path)
        except SourceReadSecurityError as exc:
            raise PatchVerificationError(f"Unsafe target path '{fdiff.new_path}': {exc}") from exc

        if allowed_set and safe_new not in allowed_set:
            raise PatchVerificationError(
                f"Patch modifies '{safe_new}' which is outside allowed_files scope"
            )
        target_paths.append(safe_new)

        if fdiff.old_path != "/dev/null":
            try:
                safe_old = validate_safe_repo_path(fdiff.old_path)
            except SourceReadSecurityError as exc:
                raise PatchVerificationError(f"Unsafe source path '{fdiff.old_path}': {exc}") from exc
            if safe_old not in checkout.files:
                raise PatchVerificationError(
                    f"Base file '{safe_old}' does not exist in commit {checkout.base_commit_hash[:12]}"
                )
            try:
                base_text_files[safe_old] = checkout.files[safe_old].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise PatchVerificationError(f"Base file '{safe_old}' is not valid UTF-8") from exc

    try:
        reconstructed = reapply_parsed_diff(base_text_files, parsed_diffs)
    except DiffParseError as exc:
        raise PatchVerificationError(f"Patch failed to apply cleanly to base commit: {exc}") from exc

    new_tree: dict[str, bytes] = dict(checkout.files)
    recomputed_hashes: dict[str, str] = {}

    for path in target_paths:
        if path not in reconstructed:
            raise PatchVerificationError(f"Reconstructed content missing for '{path}'")
        patched_bytes = reconstructed[path].encode("utf-8")
        actual_sha = hashlib.sha256(patched_bytes).hexdigest()
        expected_sha = expected_patched_hashes.get(path)
        if not expected_sha or not hmac.compare_digest(actual_sha, expected_sha):
            raise PatchVerificationError(
                f"Independent SHA-256 mismatch for patched file '{path}' "
                f"(expected {str(expected_sha)[:12]}..., got {actual_sha[:12]}...)"
            )
        recomputed_hashes[path] = actual_sha
        new_tree[path] = patched_bytes

    return PatchedTree(
        repo_name=checkout.repo_name,
        base_commit_hash=checkout.base_commit_hash,
        files=new_tree,
        changed_files=tuple(target_paths),
        recomputed_file_hashes=recomputed_hashes,
        diff_sha256=hashlib.sha256(unified_diff.encode("utf-8")).hexdigest(),
    )
