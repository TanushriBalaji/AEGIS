"""Safe branch-name generator and strict validator for Phase 7 publications (D6).

Every generated branch name embeds the stable ``publication_key`` so retained
test rows never collide and Git ref names remain strictly sanitized.
"""

from __future__ import annotations

import re

_MAX_BRANCH_LENGTH = 120
_SAFE_BRANCH_RE = re.compile(r"^[a-z0-9][a-z0-9/_-]*[a-z0-9]$")
_SAFE_SEGMENT_RE = re.compile(r"[^a-z0-9_-]+")
_FORBIDDEN_EXACT = frozenset({"head", "main", "master", "develop", "production", "prod"})


class BranchNameError(ValueError):
    """Raised when a proposed GitHub branch name violates safety or policy rules."""


def generate_branch_name(
    *,
    prefix: str,
    publication_key: str,
    incident_id: int | None = None,
) -> str:
    """Deterministically generate a valid branch name embedding ``publication_key``."""
    raw_prefix = (prefix or "aegis/fix").strip().strip("/").lower()
    clean_parts = [
        _SAFE_SEGMENT_RE.sub("-", seg).strip("-_")
        for seg in raw_prefix.split("/")
        if seg.strip()
    ]
    clean_parts = [p for p in clean_parts if p] or ["aegis", "fix"]
    clean_key = _SAFE_SEGMENT_RE.sub("-", (publication_key or "").strip().lower()).strip("-_")
    if not clean_key:
        raise BranchNameError("publication_key must contain at least one alphanumeric character")

    leaf = f"inc-{int(incident_id)}-{clean_key}" if incident_id is not None else clean_key
    candidate = "/".join([*clean_parts, leaf])
    if len(candidate) > _MAX_BRANCH_LENGTH:
        max_prefix_len = max(1, _MAX_BRANCH_LENGTH - len(leaf) - 1)
        trimmed_prefix = "/".join(clean_parts)[:max_prefix_len].rstrip("/-_") or "aegis"
        candidate = f"{trimmed_prefix}/{leaf}"
    validate_branch_name(candidate, publication_key=clean_key)
    return candidate


def validate_branch_name(
    branch_name: str,
    *,
    publication_key: str,
    required_prefix: str | None = None,
) -> str:
    """Strictly validate a Git branch name; raises BranchNameError on any unsafe input."""
    if not isinstance(branch_name, str) or not branch_name:
        raise BranchNameError("Branch name must be a non-empty string")
    if len(branch_name) > _MAX_BRANCH_LENGTH:
        raise BranchNameError(f"Branch name exceeds maximum length ({_MAX_BRANCH_LENGTH})")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in branch_name):
        raise BranchNameError("Branch name must not contain control characters")
    if any(ch.isspace() for ch in branch_name):
        raise BranchNameError("Branch name must not contain whitespace")
    low = branch_name.lower()
    if low in _FORBIDDEN_EXACT or low.startswith("refs/") or low.startswith("release/"):
        raise BranchNameError("Branch name targets a forbidden or protected ref namespace")
    if ".." in branch_name or "@{" in branch_name or "//" in branch_name or "\\" in branch_name:
        raise BranchNameError("Branch name contains forbidden Git ref sequence")
    if branch_name.endswith(".lock") or branch_name.startswith(".") or branch_name.endswith("."):
        raise BranchNameError("Branch name has forbidden dot/.lock boundary")
    if not _SAFE_BRANCH_RE.match(branch_name):
        raise BranchNameError("Branch name contains disallowed characters (use lowercase a-z, 0-9, /, -, _)")
    if not publication_key or publication_key.lower() not in low:
        raise BranchNameError("Branch name must embed the publication_key")
    if required_prefix:
        norm_prefix = required_prefix.strip().strip("/").lower()
        if norm_prefix and not low.startswith(f"{norm_prefix}/"):
            raise BranchNameError("Branch name must start with the configured publish_branch_prefix")
    return branch_name
