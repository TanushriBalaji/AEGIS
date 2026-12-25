"""Deterministic lifecycle transition table for Phase 7 GitHub publications (D6)."""

from __future__ import annotations

from app.models.github import PublicationStatus


class InvalidPublicationTransitionError(ValueError):
    """Raised when an invalid publication lifecycle state transition is attempted."""


TERMINAL_PUBLICATION_STATUSES: frozenset[PublicationStatus] = frozenset(
    {
        PublicationStatus.PUBLISHED,
        PublicationStatus.REJECTED,
        PublicationStatus.EXPIRED,
        PublicationStatus.REVOKED,
        PublicationStatus.BLOCKED,
        PublicationStatus.FAILED,
        PublicationStatus.CANCELLED,
        PublicationStatus.CONFLICT,
        PublicationStatus.SUPERSEDED,
    }
)

ALLOWED_PUBLICATION_TRANSITIONS: dict[
    PublicationStatus, frozenset[PublicationStatus]
] = {
    PublicationStatus.DRAFT: frozenset(
        {
            PublicationStatus.ELIGIBILITY_CHECK,
            PublicationStatus.CANCELLED,
        }
    ),
    PublicationStatus.ELIGIBILITY_CHECK: frozenset(
        {
            PublicationStatus.AWAITING_APPROVAL,
            PublicationStatus.BLOCKED,
            PublicationStatus.FAILED,
            PublicationStatus.CANCELLED,
        }
    ),
    PublicationStatus.AWAITING_APPROVAL: frozenset(
        {
            PublicationStatus.APPROVED,
            PublicationStatus.REJECTED,
            PublicationStatus.EXPIRED,
            PublicationStatus.CANCELLED,
            PublicationStatus.SUPERSEDED,
        }
    ),
    PublicationStatus.APPROVED: frozenset(
        {
            PublicationStatus.PUBLISHING,
            PublicationStatus.REVOKED,
            PublicationStatus.EXPIRED,
            PublicationStatus.CANCELLED,
            PublicationStatus.SUPERSEDED,
        }
    ),
    PublicationStatus.PUBLISHING: frozenset(
        {
            PublicationStatus.PUBLISHED,
            PublicationStatus.REVOKED,
            PublicationStatus.BLOCKED,
            PublicationStatus.FAILED,
            PublicationStatus.CONFLICT,
            PublicationStatus.CANCELLED,
        }
    ),
    PublicationStatus.PUBLISHED: frozenset(),
    PublicationStatus.REJECTED: frozenset(),
    PublicationStatus.EXPIRED: frozenset(),
    PublicationStatus.REVOKED: frozenset(),
    PublicationStatus.BLOCKED: frozenset(),
    PublicationStatus.FAILED: frozenset(),
    PublicationStatus.CANCELLED: frozenset(),
    PublicationStatus.CONFLICT: frozenset(),
    PublicationStatus.SUPERSEDED: frozenset(),
}


def is_valid_publication_transition(
    from_status: PublicationStatus,
    to_status: PublicationStatus,
) -> bool:
    return to_status in ALLOWED_PUBLICATION_TRANSITIONS.get(from_status, frozenset())


def validate_publication_transition(
    from_status: PublicationStatus,
    to_status: PublicationStatus,
) -> None:
    if not is_valid_publication_transition(from_status, to_status):
        raise InvalidPublicationTransitionError(
            f"Invalid publication transition: {from_status.value} -> {to_status.value}"
        )
