"""D8/D9 remediation proposal lifecycle state machine, deduplication, and append-only audit helpers."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.detection.clock import Clock
from app.models.remediation import (
    ACTIVE_PROPOSAL_STATUSES,
    LifecycleActorType,
    ProposalLifecycleHistory,
    ProposalStatus,
    RemediationProposal,
    RemediationToolAudit,
)

TERMINAL_PROPOSAL_STATUSES: frozenset[ProposalStatus] = frozenset(
    {
        ProposalStatus.VALIDATED_FOR_SANDBOX,
        ProposalStatus.REJECTED,
        ProposalStatus.FAILED,
        ProposalStatus.CANCELLED,
        ProposalStatus.SUPERSEDED,
    }
)

# Explicit D9 transition table.
ALLOWED_TRANSITIONS: dict[ProposalStatus, frozenset[ProposalStatus]] = {
    ProposalStatus.REQUESTED: frozenset(
        {
            ProposalStatus.ELIGIBILITY_CHECK,
            ProposalStatus.CANCELLED,
            ProposalStatus.FAILED,
            ProposalStatus.REJECTED,
        }
    ),
    ProposalStatus.ELIGIBILITY_CHECK: frozenset(
        {
            ProposalStatus.PLANNING,
            ProposalStatus.REJECTED,
            ProposalStatus.FAILED,
            ProposalStatus.CANCELLED,
        }
    ),
    ProposalStatus.PLANNING: frozenset(
        {
            ProposalStatus.GENERATING,
            ProposalStatus.REJECTED,
            ProposalStatus.FAILED,
            ProposalStatus.CANCELLED,
        }
    ),
    ProposalStatus.GENERATING: frozenset(
        {
            ProposalStatus.TEST_GENERATING,
            ProposalStatus.VALIDATING,
            ProposalStatus.REJECTED,
            ProposalStatus.FAILED,
            ProposalStatus.CANCELLED,
        }
    ),
    ProposalStatus.TEST_GENERATING: frozenset(
        {
            ProposalStatus.VALIDATING,
            ProposalStatus.REJECTED,
            ProposalStatus.FAILED,
            ProposalStatus.CANCELLED,
        }
    ),
    ProposalStatus.VALIDATING: frozenset(
        {
            ProposalStatus.REVIEW_REQUIRED,
            ProposalStatus.REJECTED,
            ProposalStatus.FAILED,
            ProposalStatus.CANCELLED,
        }
    ),
    ProposalStatus.REVIEW_REQUIRED: frozenset(
        {
            ProposalStatus.VALIDATED_FOR_SANDBOX,
            ProposalStatus.REJECTED,
            ProposalStatus.CANCELLED,
            ProposalStatus.SUPERSEDED,
        }
    ),
    ProposalStatus.VALIDATED_FOR_SANDBOX: frozenset({ProposalStatus.SUPERSEDED}),
    ProposalStatus.REJECTED: frozenset({ProposalStatus.SUPERSEDED}),
    ProposalStatus.FAILED: frozenset({ProposalStatus.SUPERSEDED}),
    ProposalStatus.CANCELLED: frozenset({ProposalStatus.SUPERSEDED}),
    ProposalStatus.SUPERSEDED: frozenset({ProposalStatus.REQUESTED}),
}


class InvalidProposalTransitionError(ValueError):
    """Raised when an attempted lifecycle state transition violates D9 rules."""


class DuplicateActiveProposalError(ValueError):
    """Raised when the database partial unique index rejects a duplicate active proposal (409)."""


def _utc_now(clock: Clock | None) -> datetime:
    return clock.now() if clock is not None else datetime.now(timezone.utc)


def is_valid_transition(from_status: ProposalStatus, to_status: ProposalStatus) -> bool:
    if from_status == to_status:
        return True
    return to_status in ALLOWED_TRANSITIONS.get(from_status, frozenset())


def transition_proposal_status(
    db: Session,
    proposal: RemediationProposal,
    to_status: ProposalStatus,
    *,
    actor_type: LifecycleActorType,
    trigger: str,
    reason: str | None = None,
    actor_user_id: int | None = None,
    patch_version_id: int | None = None,
    version_number: int | None = None,
    clock: Clock | None = None,
) -> ProposalLifecycleHistory:
    """Validate and apply a D9 lifecycle transition, appending an immutable history row."""
    from_status = proposal.status
    if not is_valid_transition(from_status, to_status):
        raise InvalidProposalTransitionError(
            f"Illegal proposal transition {from_status.value} -> {to_status.value}"
        )

    now = _utc_now(clock)
    proposal.status = to_status
    if to_status == ProposalStatus.ELIGIBILITY_CHECK and proposal.started_at is None:
        proposal.started_at = now
    if to_status in TERMINAL_PROPOSAL_STATUSES:
        proposal.finished_at = now
    elif to_status == ProposalStatus.REQUESTED:
        proposal.finished_at = None
        proposal.cancel_requested = False

    history = ProposalLifecycleHistory(
        proposal_id=proposal.id,
        patch_version_id=patch_version_id,
        from_status=from_status,
        to_status=to_status,
        actor_type=actor_type,
        actor_user_id=actor_user_id,
        trigger=trigger[:100],
        reason=reason[:1000] if reason else None,
        version_number=version_number if version_number is not None else proposal.current_version_number,
    )
    db.add(history)
    db.flush()
    return history


def create_proposal_record(
    db: Session,
    *,
    incident_id: int,
    investigation_id: int,
    hypothesis_id: int | None,
    repository_id: int | None,
    base_commit_hash: str | None,
    requested_by: int,
    is_test: bool = False,
    security_override_by: int | None = None,
    security_override_reason: str | None = None,
    trigger: str = "api_request",
) -> RemediationProposal:
    """Create a new REQUESTED proposal with initial lifecycle history; enforces DB uniqueness."""
    # Pre-check in SQLite unit tests where PostgreSQL partial unique index isn't enforced
    # (on PostgreSQL, uq_remediation_proposals_active_scope enforces this atomically too).
    existing = db.scalar(
        select(RemediationProposal.id).where(
            RemediationProposal.incident_id == incident_id,
            RemediationProposal.hypothesis_id == hypothesis_id,
            RemediationProposal.base_commit_hash == base_commit_hash,
            RemediationProposal.status.in_(ACTIVE_PROPOSAL_STATUSES),
        )
    )
    if existing is not None:
        raise DuplicateActiveProposalError(
            f"An active remediation proposal ({existing}) already exists for this scope."
        )

    proposal = RemediationProposal(
        incident_id=incident_id,
        investigation_id=investigation_id,
        hypothesis_id=hypothesis_id,
        repository_id=repository_id,
        base_commit_hash=base_commit_hash,
        status=ProposalStatus.REQUESTED,
        requested_by=requested_by,
        is_test=is_test,
        security_override_by=security_override_by,
        security_override_reason=security_override_reason[:1000] if security_override_reason else None,
    )
    db.add(proposal)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise DuplicateActiveProposalError(
            "An active remediation proposal already exists for this incident, hypothesis, and base commit."
        ) from exc

    db.add(
        ProposalLifecycleHistory(
            proposal_id=proposal.id,
            from_status=None,
            to_status=ProposalStatus.REQUESTED,
            actor_type=LifecycleActorType.USER,
            actor_user_id=requested_by,
            trigger=trigger[:100],
            reason="Remediation proposal requested.",
            version_number=0,
        )
    )
    db.flush()
    return proposal


def prepare_regeneration(
    db: Session,
    proposal: RemediationProposal,
    *,
    actor_user_id: int,
    reason: str = "Regeneration requested",
    clock: Clock | None = None,
) -> int:
    """Mark the current version SUPERSEDED and re-queue the proposal for version N+1 (D8)."""
    if proposal.status in (
        ProposalStatus.REQUESTED,
        ProposalStatus.ELIGIBILITY_CHECK,
        ProposalStatus.PLANNING,
        ProposalStatus.GENERATING,
        ProposalStatus.TEST_GENERATING,
        ProposalStatus.VALIDATING,
    ):
        raise InvalidProposalTransitionError(
            f"Cannot regenerate proposal while in active status '{proposal.status.value}'"
        )

    old_version = proposal.current_version_number
    if proposal.status != ProposalStatus.SUPERSEDED:
        transition_proposal_status(
            db,
            proposal,
            ProposalStatus.SUPERSEDED,
            actor_type=LifecycleActorType.USER,
            actor_user_id=actor_user_id,
            trigger="regenerate_supersede",
            reason=f"Version {old_version} superseded: {reason}",
            version_number=old_version,
            clock=clock,
        )

    proposal.error_class = None
    proposal.error_message = None
    transition_proposal_status(
        db,
        proposal,
        ProposalStatus.REQUESTED,
        actor_type=LifecycleActorType.USER,
        actor_user_id=actor_user_id,
        trigger="regenerate_request",
        reason=f"Queued regeneration for version {old_version + 1}: {reason}",
        version_number=old_version + 1,
        clock=clock,
    )
    return old_version + 1


def record_remediation_node_audit(
    db: Session,
    *,
    proposal_id: int,
    node_name: str,
    step_index: int,
    input_summary: dict[str, Any],
    output_summary: dict[str, Any],
    duration_ms: float,
    status: str,
    patch_version_id: int | None = None,
    error_class: str | None = None,
) -> RemediationToolAudit:
    """Persist one append-only RemediationToolAudit row containing ONLY sizes and SHA-256 hashes."""
    in_bytes = json.dumps(input_summary, sort_keys=True, default=str).encode("utf-8")
    out_bytes = json.dumps(output_summary, sort_keys=True, default=str).encode("utf-8")
    row = RemediationToolAudit(
        proposal_id=proposal_id,
        patch_version_id=patch_version_id,
        node_name=node_name[:100],
        step_index=max(0, int(step_index)),
        input_bytes=len(in_bytes),
        output_bytes=len(out_bytes),
        input_sha256=hashlib.sha256(in_bytes).hexdigest(),
        output_sha256=hashlib.sha256(out_bytes).hexdigest(),
        duration_ms=max(0.0, round(float(duration_ms), 2)),
        status=status[:32],
        error_class=error_class[:255] if error_class else None,
    )
    db.add(row)
    db.flush()
    return row
