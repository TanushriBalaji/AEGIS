"""Independent Phase 5 handoff verification gate for Phase 6 (D6).

All checks run BEFORE any sandbox container is provisioned. Any signature,
hash, database-state, separation-of-duties, commit, path, size, or scope
mismatch results in ``BLOCKED`` with zero containers created.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.investigation import Repository, RepositoryIndexStatus
from app.models.remediation import (
    PatchVersion,
    ProposalReview,
    ProposalStatus,
    RemediationProposal,
    ReviewDecision,
)
from app.models.validation import ValidationOutcome
from app.remediation.diff_engine import DiffParseError, parse_unified_diff
from app.remediation.handoff import HANDOFF_MANIFEST_VERSION, verify_handoff
from app.remediation.source_reader import SourceReadSecurityError, validate_safe_repo_path


@dataclass(frozen=True)
class ProposalDbSnapshot:
    proposal_id: int
    patch_version_id: int
    version_number: int
    incident_id: int
    investigation_id: int
    hypothesis_id: int | None
    repository_id: int | None
    repository_name: str | None
    repository_ready: bool
    base_commit_hash: str
    proposal_status: ProposalStatus
    requested_by: int
    accepted_reviewer_ids: tuple[int, ...]


@dataclass(frozen=True)
class HandoffGateResult:
    passed: bool
    errors: tuple[str, ...] = ()
    outcome_if_failed: ValidationOutcome = ValidationOutcome.BLOCKED
    payload_sha256: str = ""
    repository_name: str | None = None
    base_commit_hash: str = ""
    changed_files: tuple[str, ...] = ()
    patched_file_hashes: dict[str, str] | None = None


def _is_forbidden_path(rel_path: str, forbidden_patterns: Sequence[str]) -> bool:
    lower = rel_path.lower()
    for pat in forbidden_patterns:
        p = pat.strip().lower()
        if not p:
            continue
        if p.endswith("/"):
            if lower.startswith(p) or f"/{p}" in lower:
                return True
        elif p.startswith("."):
            if lower.endswith(p) or f"/{p}" in lower or lower == p:
                return True
        else:
            if lower == p or lower.endswith(f"/{p}") or lower.startswith(f"{p}/"):
                return True
    return False


def verify_handoff_against_records(
    manifest: Mapping[str, Any],
    *,
    db_snapshot: ProposalDbSnapshot,
    signing_key: str,
    repo_manifest_commit: str | None = None,
    require_separate_reviewer: bool = True,
    max_patch_bytes: int = 65_536,
    max_files: int = 5,
    forbidden_paths: Sequence[str] = (),
) -> HandoffGateResult:
    """Pure D6 verification gate combining cryptographic, DB, path, size, and scope checks."""
    errors: list[str] = []

    crypto = verify_handoff(dict(manifest), signing_key=signing_key)
    if not crypto.valid:
        errors.extend(crypto.errors)

    payload = manifest.get("payload") if isinstance(manifest, Mapping) else None
    if not isinstance(payload, Mapping):
        return HandoffGateResult(
            passed=False,
            errors=tuple(errors or ["Manifest missing 'payload'"]),
        )

    payload_sha = str(manifest.get("payload_sha256") or "")

    if payload.get("manifest_version") != HANDOFF_MANIFEST_VERSION:
        errors.append(f"Unsupported manifest_version: {payload.get('manifest_version')}")

    # Database identity cross-checks
    if payload.get("proposal_id") != db_snapshot.proposal_id:
        errors.append("Manifest proposal_id does not match database proposal")
    if payload.get("patch_version_id") != db_snapshot.patch_version_id:
        errors.append("Manifest patch_version_id does not match database patch version")
    if payload.get("version_number") != db_snapshot.version_number:
        errors.append("Manifest version_number does not match database patch version")
    if payload.get("incident_id") != db_snapshot.incident_id:
        errors.append("Manifest incident_id does not match database proposal")
    if payload.get("investigation_id") != db_snapshot.investigation_id:
        errors.append("Manifest investigation_id does not match database proposal")
    if payload.get("hypothesis_id") != db_snapshot.hypothesis_id:
        errors.append("Manifest hypothesis_id does not match database proposal")
    if payload.get("repository_id") != db_snapshot.repository_id:
        errors.append("Manifest repository_id does not match database proposal")

    # Proposal approval & separation-of-duties checks
    if db_snapshot.proposal_status != ProposalStatus.VALIDATED_FOR_SANDBOX:
        errors.append(
            f"Proposal status must be VALIDATED_FOR_SANDBOX (found {db_snapshot.proposal_status.value})"
        )
    if not db_snapshot.accepted_reviewer_ids:
        errors.append("No human ACCEPT_FOR_SANDBOX review recorded for this patch version")
    elif require_separate_reviewer and all(
        rid == db_snapshot.requested_by for rid in db_snapshot.accepted_reviewer_ids
    ):
        errors.append(
            "Separation-of-duties violation: proposal requester cannot be the sole sandbox acceptor"
        )

    # Repository & base commit checks
    if not db_snapshot.repository_id or not db_snapshot.repository_name:
        errors.append("Proposal has no registered repository")
    elif not db_snapshot.repository_ready:
        errors.append(f"Repository '{db_snapshot.repository_name}' is not in READY index status")

    manifest_commit = str(payload.get("base_commit_hash") or "").strip().lower()
    db_commit = db_snapshot.base_commit_hash.strip().lower()
    if not manifest_commit or manifest_commit != db_commit:
        errors.append("Manifest base_commit_hash does not match database patch version commit")
    if repo_manifest_commit is not None and manifest_commit != repo_manifest_commit.strip().lower():
        errors.append("Manifest base_commit_hash does not match repository manifest commit")

    # Diff size, path safety, scope, and patched-file hashes
    unified_diff = str(payload.get("unified_diff") or "")
    diff_bytes = unified_diff.encode("utf-8")
    if len(diff_bytes) > max_patch_bytes:
        errors.append(f"Unified diff ({len(diff_bytes)} bytes) exceeds max_patch_bytes ({max_patch_bytes})")

    parsed_files: list[str] = []
    if unified_diff.strip():
        try:
            parsed = parse_unified_diff(unified_diff)
            parsed_files = [f.new_path for f in parsed]
        except DiffParseError as exc:
            errors.append(f"Unified diff parse failed: {exc}")
    else:
        errors.append("Unified diff is empty")

    if len(parsed_files) > max_files:
        errors.append(f"Diff modifies {len(parsed_files)} files (limit {max_files})")

    plan = payload.get("plan")
    allowed_files_raw = plan.get("allowed_files", []) if isinstance(plan, Mapping) else []
    allowed_set = {str(p).replace("\\", "/") for p in allowed_files_raw if isinstance(p, str)}

    artifact_hashes = payload.get("artifact_hashes")
    patched_hashes: dict[str, str] = {}

    for raw_path in parsed_files:
        try:
            safe_path = validate_safe_repo_path(raw_path)
        except SourceReadSecurityError as exc:
            errors.append(f"Unsafe diff path '{raw_path}': {exc}")
            continue
        if _is_forbidden_path(safe_path, forbidden_paths):
            errors.append(f"Diff path '{safe_path}' is in forbidden paths")
        if allowed_set and safe_path not in allowed_set:
            errors.append(f"Diff path '{safe_path}' is outside remediation plan allowed_files")
        if isinstance(artifact_hashes, Mapping):
            expected_hash = artifact_hashes.get(safe_path)
            if isinstance(expected_hash, str) and len(expected_hash) == 64:
                patched_hashes[safe_path] = expected_hash
            else:
                errors.append(f"Missing 64-char patched file SHA-256 in artifact_hashes for '{safe_path}'")

    # Validate regression test paths and sizes
    reg_tests = payload.get("regression_tests")
    if isinstance(reg_tests, list):
        for t in reg_tests:
            if not isinstance(t, Mapping):
                errors.append("Malformed regression_tests entry")
                continue
            t_path = str(t.get("file_path") or "")
            try:
                safe_t_path = validate_safe_repo_path(t_path)
            except SourceReadSecurityError as exc:
                errors.append(f"Unsafe regression test path '{t_path}': {exc}")
                continue
            if _is_forbidden_path(safe_t_path, forbidden_paths):
                errors.append(f"Regression test path '{safe_t_path}' is in forbidden paths")
            t_code = str(t.get("code") or "")
            if len(t_code.encode("utf-8")) > max_patch_bytes:
                errors.append(f"Regression test '{safe_t_path}' exceeds byte limit")
            t_sha = str(t.get("sha256") or "")
            if not hmac.compare_digest(hashlib.sha256(t_code.encode("utf-8")).hexdigest(), t_sha):
                errors.append(f"Regression test '{safe_t_path}' sha256 mismatch")

    return HandoffGateResult(
        passed=len(errors) == 0,
        errors=tuple(errors),
        outcome_if_failed=ValidationOutcome.BLOCKED,
        payload_sha256=payload_sha,
        repository_name=db_snapshot.repository_name,
        base_commit_hash=manifest_commit,
        changed_files=tuple(parsed_files),
        patched_file_hashes=patched_hashes,
    )


def load_proposal_db_snapshot(
    db: Session,
    *,
    proposal_id: int,
    patch_version_id: int,
) -> ProposalDbSnapshot | None:
    """Load authoritative DB state for D6 independent handoff verification."""
    prop = db.get(RemediationProposal, proposal_id)
    ver = db.get(PatchVersion, patch_version_id)
    if prop is None or ver is None or ver.proposal_id != prop.id:
        return None

    repo = db.get(Repository, prop.repository_id) if prop.repository_id is not None else None
    reviews = list(
        db.scalars(
            select(ProposalReview).where(
                ProposalReview.proposal_id == prop.id,
                ProposalReview.patch_version_id == ver.id,
                ProposalReview.decision == ReviewDecision.ACCEPT_FOR_SANDBOX,
            )
        )
    )
    return ProposalDbSnapshot(
        proposal_id=prop.id,
        patch_version_id=ver.id,
        version_number=ver.version_number,
        incident_id=prop.incident_id,
        investigation_id=prop.investigation_id,
        hypothesis_id=prop.hypothesis_id,
        repository_id=prop.repository_id,
        repository_name=repo.name if repo is not None else None,
        repository_ready=bool(repo is not None and repo.index_status == RepositoryIndexStatus.READY),
        base_commit_hash=ver.base_commit_hash,
        proposal_status=prop.status,
        requested_by=prop.requested_by,
        accepted_reviewer_ids=tuple(r.reviewer_id for r in reviews),
    )


def verify_handoff_with_db(
    db: Session,
    manifest: Mapping[str, Any],
    *,
    proposal_id: int,
    patch_version_id: int,
    repo_manifest_commit: str | None = None,
    cfg: Settings | None = None,
) -> HandoffGateResult:
    """DB-backed convenience wrapper around ``verify_handoff_against_records``."""
    resolved = cfg or get_settings()
    snapshot = load_proposal_db_snapshot(
        db,
        proposal_id=proposal_id,
        patch_version_id=patch_version_id,
    )
    if snapshot is None:
        return HandoffGateResult(
            passed=False,
            errors=("Proposal or patch version not found in database",),
        )
    signing_key = resolved.remediation_handoff_signing_key or ""
    return verify_handoff_against_records(
        manifest,
        db_snapshot=snapshot,
        signing_key=signing_key,
        repo_manifest_commit=repo_manifest_commit,
        require_separate_reviewer=resolved.remediation_require_separate_reviewer,
        max_patch_bytes=resolved.remediation_max_patch_bytes,
        max_files=resolved.remediation_max_files,
        forbidden_paths=resolved.remediation_forbidden_paths_tuple,
    )
