"""Deterministic lifecycle transition table for Phase 6 validation runs (D10)."""

from __future__ import annotations

from app.models.validation import ValidationLifecycleStatus


class InvalidValidationTransitionError(ValueError):
    """Raised when an invalid validation lifecycle state transition is attempted."""


TERMINAL_VALIDATION_STATUSES: frozenset[ValidationLifecycleStatus] = frozenset(
    {
        ValidationLifecycleStatus.COMPLETED,
        ValidationLifecycleStatus.FAILED,
        ValidationLifecycleStatus.BLOCKED,
        ValidationLifecycleStatus.CANCELLED,
    }
)

ALLOWED_VALIDATION_TRANSITIONS: dict[
    ValidationLifecycleStatus, frozenset[ValidationLifecycleStatus]
] = {
    ValidationLifecycleStatus.REQUESTED: frozenset(
        {
            ValidationLifecycleStatus.PACKAGE_VERIFICATION,
            ValidationLifecycleStatus.CANCELLED,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.BLOCKED,
        }
    ),
    ValidationLifecycleStatus.PACKAGE_VERIFICATION: frozenset(
        {
            ValidationLifecycleStatus.SANDBOX_PROVISIONING,
            ValidationLifecycleStatus.BLOCKED,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.SANDBOX_PROVISIONING: frozenset(
        {
            ValidationLifecycleStatus.BASELINE_TESTING,
            ValidationLifecycleStatus.CLEANUP,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.BLOCKED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.BASELINE_TESTING: frozenset(
        {
            ValidationLifecycleStatus.PATCH_APPLICATION,
            ValidationLifecycleStatus.RESULT_ANALYSIS,
            ValidationLifecycleStatus.CLEANUP,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.PATCH_APPLICATION: frozenset(
        {
            ValidationLifecycleStatus.REGRESSION_TESTING,
            ValidationLifecycleStatus.RESULT_ANALYSIS,
            ValidationLifecycleStatus.CLEANUP,
            ValidationLifecycleStatus.BLOCKED,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.REGRESSION_TESTING: frozenset(
        {
            ValidationLifecycleStatus.FULL_TESTING,
            ValidationLifecycleStatus.SECURITY_SCANNING,
            ValidationLifecycleStatus.RESULT_ANALYSIS,
            ValidationLifecycleStatus.CLEANUP,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.FULL_TESTING: frozenset(
        {
            ValidationLifecycleStatus.SECURITY_SCANNING,
            ValidationLifecycleStatus.RESULT_ANALYSIS,
            ValidationLifecycleStatus.CLEANUP,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.SECURITY_SCANNING: frozenset(
        {
            ValidationLifecycleStatus.RESULT_ANALYSIS,
            ValidationLifecycleStatus.CLEANUP,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.RESULT_ANALYSIS: frozenset(
        {
            ValidationLifecycleStatus.CLEANUP,
            ValidationLifecycleStatus.COMPLETED,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.BLOCKED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.CLEANUP: frozenset(
        {
            ValidationLifecycleStatus.COMPLETED,
            ValidationLifecycleStatus.FAILED,
            ValidationLifecycleStatus.BLOCKED,
            ValidationLifecycleStatus.CANCELLED,
        }
    ),
    ValidationLifecycleStatus.COMPLETED: frozenset(),
    ValidationLifecycleStatus.FAILED: frozenset(),
    ValidationLifecycleStatus.BLOCKED: frozenset(),
    ValidationLifecycleStatus.CANCELLED: frozenset(),
}


def is_valid_validation_transition(
    from_status: ValidationLifecycleStatus,
    to_status: ValidationLifecycleStatus,
) -> bool:
    return to_status in ALLOWED_VALIDATION_TRANSITIONS.get(from_status, frozenset())


def validate_validation_transition(
    from_status: ValidationLifecycleStatus,
    to_status: ValidationLifecycleStatus,
) -> None:
    if not is_valid_validation_transition(from_status, to_status):
        raise InvalidValidationTransitionError(
            f"Invalid validation lifecycle transition: {from_status.value} -> {to_status.value}"
        )
