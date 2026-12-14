"""Explicit incident lifecycle, recurrence, and recovery hysteresis rules."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from collections.abc import Mapping

from app.detection.clock import Clock


class IncidentState(str, Enum):
    DETECTED = "DETECTED"
    INVESTIGATING = "INVESTIGATING"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    MITIGATING = "MITIGATING"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class ActorType(str, Enum):
    SYSTEM = "system"
    USER = "user"


TRANSITIONS: Mapping[IncidentState, frozenset[IncidentState]] = MappingProxyType({
    IncidentState.DETECTED: frozenset(
        {
            IncidentState.INVESTIGATING,
            IncidentState.ACKNOWLEDGED,
            IncidentState.MITIGATING,
            IncidentState.RESOLVED,
        }
    ),
    IncidentState.INVESTIGATING: frozenset(
        {
            IncidentState.ACKNOWLEDGED,
            IncidentState.MITIGATING,
            IncidentState.RESOLVED,
        }
    ),
    IncidentState.ACKNOWLEDGED: frozenset(
        {
            IncidentState.INVESTIGATING,
            IncidentState.MITIGATING,
            IncidentState.RESOLVED,
        }
    ),
    IncidentState.MITIGATING: frozenset(
        {
            IncidentState.INVESTIGATING,
            IncidentState.ACKNOWLEDGED,
            IncidentState.RESOLVED,
        }
    ),
    IncidentState.RESOLVED: frozenset({IncidentState.CLOSED}),
    IncidentState.CLOSED: frozenset(),
})


@dataclass(frozen=True)
class LifecycleHistory:
    actor_type: ActorType
    action: str
    from_state: IncidentState
    to_state: IncidentState
    reason: str
    changed_at: datetime


@dataclass(frozen=True)
class TransitionResult:
    state: IncidentState
    history: LifecycleHistory


@dataclass(frozen=True)
class RecurrenceDecision:
    incident_id: str
    state: IncidentState
    auto_reopened: bool
    created_new: bool
    previous_incident_id: str | None
    history_action: str
    decided_at: datetime
    history: LifecycleHistory | None = None


@dataclass(frozen=True)
class RecoveryProgress:
    consecutive_evaluations: int = 0
    first_recovery_at: datetime | None = None


@dataclass(frozen=True)
class RecoveryObservation:
    has_data: bool
    condition_met: bool
    traffic_count: int = 0
    minimum_traffic: int = 1
    heartbeat_incident: bool = False
    heartbeat_resumed: bool = False


@dataclass(frozen=True)
class RecoveryResult:
    resolved: bool
    state: IncidentState
    progress: RecoveryProgress
    history: LifecycleHistory | None
    reason: str


def _now(clock: Clock) -> datetime:
    value = clock.now()
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def transition(
    state: IncidentState,
    target: IncidentState,
    *,
    actor_type: ActorType,
    reason: str,
    clock: Clock,
) -> TransitionResult:
    """Apply one allowed state transition and return its audit record."""
    if target not in TRANSITIONS[state]:
        raise ValueError(f"invalid incident transition: {state.value} -> {target.value}")
    if not isinstance(actor_type, ActorType):
        raise ValueError("actor_type must be system or user")
    if target is IncidentState.CLOSED and actor_type is not ActorType.USER:
        raise ValueError("incident closure requires a manual user transition")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
        raise ValueError("transition reason must contain 1 to 1000 characters")
    action = (
        "auto_resolved" if actor_type is ActorType.SYSTEM and target is IncidentState.RESOLVED
        else "closed" if target is IncidentState.CLOSED
        else target.value.lower()
    )
    return TransitionResult(
        state=target,
        history=LifecycleHistory(actor_type, action, state, target, reason.strip(), _now(clock)),
    )


def handle_recurrence(
    *,
    incident_id: str,
    previous_state: IncidentState,
    resolved_at: datetime | None,
    recurrence_window_seconds: float,
    new_incident_id: str,
    clock: Clock,
) -> RecurrenceDecision:
    """Reopen a recently resolved matching incident, otherwise create a linked one."""
    if recurrence_window_seconds < 0:
        raise ValueError("recurrence window must be nonnegative")
    now = _now(clock)
    if previous_state in {
        IncidentState.DETECTED,
        IncidentState.INVESTIGATING,
        IncidentState.ACKNOWLEDGED,
        IncidentState.MITIGATING,
    }:
        return RecurrenceDecision(incident_id, previous_state, False, False, None, "recurrence_joined_active", now)
    if previous_state is IncidentState.RESOLVED and resolved_at is not None:
        resolved = resolved_at.replace(tzinfo=timezone.utc) if resolved_at.tzinfo is None else resolved_at.astimezone(timezone.utc)
        elapsed = (now - resolved).total_seconds()
        if 0 <= elapsed <= recurrence_window_seconds:
            history = LifecycleHistory(
                ActorType.SYSTEM,
                "auto_reopened",
                IncidentState.RESOLVED,
                IncidentState.DETECTED,
                "same incident key recurred within the reopen window",
                now,
            )
            return RecurrenceDecision(
                incident_id,
                IncidentState.DETECTED,
                True,
                False,
                None,
                "auto_reopened",
                now,
                history,
            )
    if not new_incident_id or new_incident_id == incident_id:
        raise ValueError("a distinct new_incident_id is required after the recurrence window")
    return RecurrenceDecision(
        new_incident_id,
        IncidentState.DETECTED,
        False,
        True,
        incident_id,
        "created_after_recurrence",
        now,
    )


def evaluate_auto_resolution(
    state: IncidentState,
    observation: RecoveryObservation,
    progress: RecoveryProgress,
    *,
    required_consecutive: int,
    recovery_window_seconds: float,
    clock: Clock,
) -> RecoveryResult:
    """Resolve only after eligible, consecutive recovery samples span the hold."""
    if required_consecutive <= 0 or recovery_window_seconds < 0:
        raise ValueError("recovery hold values are out of range")
    if state in {IncidentState.RESOLVED, IncidentState.CLOSED}:
        return RecoveryResult(False, state, progress, None, "incident_not_active")
    if observation.heartbeat_incident:
        eligible = observation.has_data and observation.heartbeat_resumed and observation.condition_met
    else:
        eligible = (
            observation.has_data
            and observation.condition_met
            and observation.minimum_traffic > 0
            and observation.traffic_count >= observation.minimum_traffic
        )
    if not eligible:
        reason = "no_data_or_recovery_condition_not_met" if not observation.has_data or not observation.condition_met else "minimum_recovery_traffic_not_met"
        return RecoveryResult(False, state, RecoveryProgress(), None, reason)

    now = _now(clock)
    first = progress.first_recovery_at or now
    first = first.replace(tzinfo=timezone.utc) if first.tzinfo is None else first.astimezone(timezone.utc)
    count = progress.consecutive_evaluations + 1
    elapsed = max(0.0, (now - first).total_seconds())
    if count < required_consecutive or elapsed < recovery_window_seconds:
        return RecoveryResult(
            False,
            state,
            RecoveryProgress(count, first),
            None,
            "recovery_hysteresis_pending",
        )
    result = transition(
        state,
        IncidentState.RESOLVED,
        actor_type=ActorType.SYSTEM,
        reason="recovery condition held for required evaluations and interval",
        clock=clock,
    )
    return RecoveryResult(True, IncidentState.RESOLVED, RecoveryProgress(), result.history, "recovery_hysteresis_satisfied")
