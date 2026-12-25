"""Pure deterministic publication eligibility engine (D4, injected Clock).

Re-verifies every Phase 5 & Phase 6 invariant without contacting GitHub or
calling ``datetime.now()``:
- Repository & installation active
- Phase 6 HMAC-signed handoff verified via ``verify_phase7_handoff``
- Report SHA-256 verified via ``verify_report_hash`` and matches handoff
- Patch SHA-256 and base commit SHA match across proposal, version, run, handoff
- Plan scope covers every changed file
- Validation freshness within ``PUBLISH_MAX_VALIDATION_AGE_HOURS``
- Remote base branch head SHA (when known) matches ``base_commit_sha``
- One active publication per ``(repository, patch_version)``
- ``VERIFIED_WITH_WARNINGS`` policy: eligible ONLY when ``allow_warnings=True``,
  explicitly requiring admin approval and (when ``development_only_isolation=True``)
  a human dev-isolation acknowledgement.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from app.models.github import (
    GitHubInstallationStatus,
    PublicationEligibilityOutcome,
)
from app.models.validation import ValidationLifecycleStatus, ValidationOutcome
from app.sandbox.handoff_phase7 import verify_phase7_handoff
from app.sandbox.report_builder import verify_report_hash

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class EligibilityPolicy:
    allow_warnings: bool = False
    max_validation_age_hours: int = 24


@dataclass(frozen=True)
class EligibilityInput:
    # Repository / installation state
    installation_status: GitHubInstallationStatus
    repository_active: bool
    repository_archived: bool = False
    has_other_active_publication: bool = False

    # Phase 6 validation + report + signed handoff
    validation_status: ValidationLifecycleStatus = ValidationLifecycleStatus.COMPLETED
    validation_outcome: ValidationOutcome | None = None
    validation_finished_at: datetime | None = None
    development_only_isolation: bool = True
    isolation_mode: str = "docker_hardened_dev"
    report_payload: Mapping[str, Any] | None = None
    report_sha256: str = ""
    phase6_handoff_manifest: Mapping[str, Any] | None = None
    handoff_signing_key: str = ""

    # Phase 5 proposal / version / plan facts
    proposal_base_commit_sha: str = ""
    patch_version_base_commit_sha: str = ""
    validation_base_commit_sha: str = ""
    patch_version_diff_sha256: str = ""
    validation_patched_diff_sha256: str = ""
    changed_files: Sequence[str] = ()
    plan_allowed_files: Sequence[str] = ()

    # Optional live GitHub base head SHA (checked at request and TOCTOU publish time)
    remote_base_commit_sha: str | None = None


@dataclass(frozen=True)
class EligibilityResult:
    outcome: PublicationEligibilityOutcome
    reason_codes: tuple[str, ...]
    requires_admin_approval: bool = True
    requires_dev_isolation_ack: bool = False


def _ensure_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def evaluate_publication_eligibility(
    inp: EligibilityInput,
    *,
    policy: EligibilityPolicy,
    clock: Clock,
) -> EligibilityResult:
    """Pure deterministic eligibility decision (D4). Uses injected ``clock`` only."""
    now = _ensure_utc(clock())

    # 1. Repository & installation availability
    repo_reasons: list[str] = []
    if inp.installation_status != GitHubInstallationStatus.ACTIVE:
        repo_reasons.append(f"INSTALLATION_{inp.installation_status.value}")
    if not inp.repository_active:
        repo_reasons.append("REPOSITORY_INACTIVE")
    if inp.repository_archived:
        repo_reasons.append("REPOSITORY_ARCHIVED")
    if repo_reasons:
        return EligibilityResult(
            outcome=PublicationEligibilityOutcome.REPOSITORY_UNAVAILABLE,
            reason_codes=tuple(repo_reasons),
        )

    # 2. Cryptographic & structural integrity checks (tampering -> INTEGRITY_FAILURE)
    integrity_reasons: list[str] = []
    if inp.phase6_handoff_manifest is None:
        integrity_reasons.append("MISSING_PHASE6_HANDOFF")
    else:
        ho_res = verify_phase7_handoff(
            inp.phase6_handoff_manifest,
            signing_key=inp.handoff_signing_key,
        )
        if not ho_res.valid:
            integrity_reasons.append("PHASE6_HANDOFF_INVALID")

    if inp.report_payload is None or not inp.report_sha256:
        integrity_reasons.append("MISSING_VALIDATION_REPORT")
    elif not verify_report_hash(inp.report_payload, inp.report_sha256):
        integrity_reasons.append("REPORT_HASH_MISMATCH")

    if inp.phase6_handoff_manifest and isinstance(inp.phase6_handoff_manifest.get("payload"), Mapping):
        ho_payload = inp.phase6_handoff_manifest["payload"]
        if str(ho_payload.get("report_sha256") or "") != inp.report_sha256:
            integrity_reasons.append("HANDOFF_REPORT_HASH_MISMATCH")
        if str(ho_payload.get("validated_patch_sha256") or "") != inp.patch_version_diff_sha256:
            integrity_reasons.append("HANDOFF_PATCH_HASH_MISMATCH")
        if str(ho_payload.get("base_commit_hash") or "") != inp.validation_base_commit_sha:
            integrity_reasons.append("HANDOFF_BASE_COMMIT_MISMATCH")

    if not inp.patch_version_diff_sha256 or inp.patch_version_diff_sha256 != inp.validation_patched_diff_sha256:
        integrity_reasons.append("PATCH_HASH_MISMATCH")

    commits = {
        inp.proposal_base_commit_sha,
        inp.patch_version_base_commit_sha,
        inp.validation_base_commit_sha,
    }
    if "" in commits or len(commits) != 1:
        integrity_reasons.append("BASE_COMMIT_MISMATCH")

    allowed_set = {f.strip() for f in inp.plan_allowed_files if f and f.strip()}
    changed_set = {f.strip() for f in inp.changed_files if f and f.strip()}
    if not changed_set or not changed_set.issubset(allowed_set):
        integrity_reasons.append("CHANGED_FILES_OUTSIDE_PLAN_SCOPE")

    if integrity_reasons:
        return EligibilityResult(
            outcome=PublicationEligibilityOutcome.INTEGRITY_FAILURE,
            reason_codes=tuple(integrity_reasons),
        )

    # 3. Validation completion & outcome checks
    if inp.validation_status != ValidationLifecycleStatus.COMPLETED:
        return EligibilityResult(
            outcome=PublicationEligibilityOutcome.INELIGIBLE,
            reason_codes=("VALIDATION_NOT_COMPLETED",),
        )

    if inp.validation_outcome not in (
        ValidationOutcome.VERIFIED,
        ValidationOutcome.VERIFIED_WITH_WARNINGS,
    ):
        return EligibilityResult(
            outcome=PublicationEligibilityOutcome.INELIGIBLE,
            reason_codes=(
                f"VALIDATION_OUTCOME_{inp.validation_outcome.value if inp.validation_outcome else 'NONE'}",
            ),
        )

    if inp.development_only_isolation and inp.validation_outcome == ValidationOutcome.VERIFIED:
        return EligibilityResult(
            outcome=PublicationEligibilityOutcome.INTEGRITY_FAILURE,
            reason_codes=("DEV_ISOLATION_CANNOT_BE_PLAIN_VERIFIED",),
        )

    # 4. Active publication uniqueness
    if inp.has_other_active_publication:
        return EligibilityResult(
            outcome=PublicationEligibilityOutcome.INELIGIBLE,
            reason_codes=("ACTIVE_PUBLICATION_EXISTS",),
        )

    # 5. Validation freshness & base-branch drift
    stale_reasons: list[str] = []
    if inp.validation_finished_at is None:
        stale_reasons.append("VALIDATION_FINISHED_AT_MISSING")
    else:
        age = now - _ensure_utc(inp.validation_finished_at)
        if age > timedelta(hours=policy.max_validation_age_hours):
            stale_reasons.append("VALIDATION_EXPIRED")
    if inp.remote_base_commit_sha is not None and inp.remote_base_commit_sha != inp.validation_base_commit_sha:
        stale_reasons.append("BASE_BRANCH_MOVED")
    if stale_reasons:
        return EligibilityResult(
            outcome=PublicationEligibilityOutcome.STALE_VALIDATION,
            reason_codes=tuple(stale_reasons),
        )

    # 6. VERIFIED vs VERIFIED_WITH_WARNINGS policy (D4)
    if inp.validation_outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS:
        if not policy.allow_warnings:
            return EligibilityResult(
                outcome=PublicationEligibilityOutcome.INELIGIBLE,
                reason_codes=("WARNINGS_DISALLOWED_BY_POLICY",),
            )
        reasons = ["VERIFIED_WITH_WARNINGS_REQUIRES_ADMIN_APPROVAL"]
        if inp.development_only_isolation:
            reasons.append("DEV_ISOLATION_ACK_REQUIRED")
        return EligibilityResult(
            outcome=PublicationEligibilityOutcome.REQUIRES_ADDITIONAL_APPROVAL,
            reason_codes=tuple(reasons),
            requires_admin_approval=True,
            requires_dev_isolation_ack=bool(inp.development_only_isolation),
        )

    return EligibilityResult(
        outcome=PublicationEligibilityOutcome.ELIGIBLE,
        reason_codes=("VERIFIED_ELIGIBLE",),
        requires_admin_approval=True,
        requires_dev_isolation_ack=False,
    )
