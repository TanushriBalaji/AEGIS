"""Pure fact-bound human authorization, separation of duties, expiry & revocation logic (D5).

All checks are pure functions using an injected ``Clock`` (no ``datetime.now()``).
"Currently approved" means an ``APPROVED`` authorization row with no later
``REVOKED`` row, whose bound facts match the current publication facts exactly
and whose ``expires_at`` has not passed.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from app.models.github import AuthorizationDecision
from app.models.validation import ValidationOutcome

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class BoundPublicationFacts:
    github_repo_id: int
    base_commit_sha: str
    patch_version_id: int
    patch_sha256: str
    validation_run_id: int
    report_sha256: str
    validation_outcome: str
    development_only_isolation: bool


@dataclass(frozen=True)
class AuthorizationRecord:
    decision: AuthorizationDecision
    bound_facts: BoundPublicationFacts
    dev_isolation_acknowledged: bool
    actor_user_id: int
    actor_role: str
    expires_at: datetime | None
    created_at: datetime


@dataclass(frozen=True)
class AuthorizationCheckResult:
    valid: bool
    reason_codes: tuple[str, ...] = ()


def _ensure_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def validate_approval_request(
    *,
    approver_user_id: int,
    approver_role: str,
    proposal_requester_id: int,
    publication_requester_id: int,
    phase5_reviewer_id: int | None,
    require_separate_phase5_reviewer: bool,
    validation_outcome: str,
    development_only_isolation: bool,
    allow_warnings: bool,
    dev_isolation_acknowledged: bool,
) -> AuthorizationCheckResult:
    """Validate whether a human approval may be recorded for a publication (D4, D5, D11)."""
    reasons: list[str] = []

    if approver_role != "admin":
        reasons.append("APPROVER_MUST_BE_ADMIN")
    if approver_user_id == proposal_requester_id:
        reasons.append("APPROVER_CANNOT_BE_PROPOSAL_REQUESTER")
    if approver_user_id == publication_requester_id:
        reasons.append("APPROVER_CANNOT_BE_PUBLICATION_REQUESTER")
    if (
        require_separate_phase5_reviewer
        and phase5_reviewer_id is not None
        and approver_user_id == phase5_reviewer_id
    ):
        reasons.append("APPROVER_CANNOT_BE_PHASE5_REVIEWER")

    if validation_outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS.value:
        if not allow_warnings:
            reasons.append("WARNINGS_DISALLOWED_BY_POLICY")
        if development_only_isolation and not dev_isolation_acknowledged:
            reasons.append("DEV_ISOLATION_ACK_REQUIRED")
    elif validation_outcome != ValidationOutcome.VERIFIED.value:
        reasons.append("OUTCOME_NOT_APPROVABLE")

    return AuthorizationCheckResult(valid=len(reasons) == 0, reason_codes=tuple(reasons))


def verify_active_authorization(
    records: Sequence[AuthorizationRecord],
    *,
    current_facts: BoundPublicationFacts,
    clock: Clock,
) -> AuthorizationCheckResult:
    """TOCTOU verification at publish time: confirm approved, not revoked/expired, and all bound facts match."""
    now = _ensure_utc(clock())
    ordered = sorted(records, key=lambda r: _ensure_utc(r.created_at))

    if not ordered:
        return AuthorizationCheckResult(valid=False, reason_codes=("NO_AUTHORIZATION",))

    rejected = [r for r in ordered if r.decision == AuthorizationDecision.REJECTED]
    if rejected:
        return AuthorizationCheckResult(valid=False, reason_codes=("AUTHORIZATION_REJECTED",))

    approved_list = [r for r in ordered if r.decision == AuthorizationDecision.APPROVED]
    if not approved_list:
        return AuthorizationCheckResult(valid=False, reason_codes=("NO_APPROVAL_RECORD",))

    approved = approved_list[-1]
    approved_ts = _ensure_utc(approved.created_at)

    # Any REVOKED row at or after APPROVED invalidates authorization
    revoked_after = [
        r
        for r in ordered
        if r.decision == AuthorizationDecision.REVOKED and _ensure_utc(r.created_at) >= approved_ts
    ]
    if revoked_after:
        return AuthorizationCheckResult(valid=False, reason_codes=("AUTHORIZATION_REVOKED",))

    if approved.expires_at is not None and now >= _ensure_utc(approved.expires_at):
        return AuthorizationCheckResult(valid=False, reason_codes=("AUTHORIZATION_EXPIRED",))

    mismatches: list[str] = []
    bf = approved.bound_facts
    for field_name in (
        "github_repo_id",
        "base_commit_sha",
        "patch_version_id",
        "patch_sha256",
        "validation_run_id",
        "report_sha256",
        "validation_outcome",
        "development_only_isolation",
    ):
        if getattr(bf, field_name) != getattr(current_facts, field_name):
            mismatches.append(f"BOUND_FACT_MISMATCH:{field_name}")

    if current_facts.development_only_isolation and not approved.dev_isolation_acknowledged:
        mismatches.append("DEV_ISOLATION_ACK_REQUIRED")

    if mismatches:
        return AuthorizationCheckResult(valid=False, reason_codes=tuple(mismatches))

    return AuthorizationCheckResult(valid=True, reason_codes=())
