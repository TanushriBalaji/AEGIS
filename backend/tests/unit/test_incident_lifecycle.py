from datetime import datetime, timedelta, timezone

import pytest

from app.detection.clock import FixedClock
from app.incidents.lifecycle import (
    ActorType,
    IncidentState,
    RecoveryObservation,
    RecoveryProgress,
    evaluate_auto_resolution,
    handle_recurrence,
    transition,
)


BASE = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_transition_table_rejects_invalid_and_closed_is_manual_terminal() -> None:
    with pytest.raises(ValueError, match="invalid incident transition"):
        transition(IncidentState.DETECTED, IncidentState.CLOSED, actor_type=ActorType.USER, reason="close", clock=FixedClock(BASE))
    resolved = transition(IncidentState.RESOLVED, IncidentState.CLOSED, actor_type=ActorType.USER, reason="reviewed", clock=FixedClock(BASE))
    assert resolved.history.actor_type is ActorType.USER
    with pytest.raises(ValueError):
        transition(IncidentState.RESOLVED, IncidentState.CLOSED, actor_type=ActorType.SYSTEM, reason="auto close", clock=FixedClock(BASE))
    with pytest.raises(ValueError):
        transition(IncidentState.CLOSED, IncidentState.DETECTED, actor_type=ActorType.USER, reason="reopen", clock=FixedClock(BASE))


def test_recent_resolved_recurrence_reopens_and_old_or_closed_creates_linked_incident() -> None:
    recent = handle_recurrence(
        incident_id="inc-1", previous_state=IncidentState.RESOLVED,
        resolved_at=BASE, recurrence_window_seconds=600, new_incident_id="inc-2",
        clock=FixedClock(BASE + timedelta(seconds=599)),
    )
    assert recent.incident_id == "inc-1" and recent.auto_reopened
    assert recent.state is IncidentState.DETECTED and recent.history_action == "auto_reopened"
    assert recent.history is not None and recent.history.actor_type is ActorType.SYSTEM
    assert recent.history.from_state is IncidentState.RESOLVED
    assert recent.history.to_state is IncidentState.DETECTED
    expired = handle_recurrence(
        incident_id="inc-1", previous_state=IncidentState.RESOLVED,
        resolved_at=BASE, recurrence_window_seconds=600, new_incident_id="inc-2",
        clock=FixedClock(BASE + timedelta(seconds=601)),
    )
    assert expired.created_new and expired.previous_incident_id == "inc-1"
    closed = handle_recurrence(
        incident_id="inc-1", previous_state=IncidentState.CLOSED,
        resolved_at=BASE, recurrence_window_seconds=600, new_incident_id="inc-3",
        clock=FixedClock(BASE + timedelta(seconds=1)),
    )
    assert closed.created_new and closed.incident_id == "inc-3"


def test_auto_resolve_needs_recovery_count_interval_and_minimum_traffic() -> None:
    observation = RecoveryObservation(True, True, traffic_count=20, minimum_traffic=10)
    first = evaluate_auto_resolution(
        IncidentState.MITIGATING, observation, RecoveryProgress(),
        required_consecutive=2, recovery_window_seconds=60, clock=FixedClock(BASE),
    )
    assert not first.resolved
    second = evaluate_auto_resolution(
        IncidentState.MITIGATING, observation, first.progress,
        required_consecutive=2, recovery_window_seconds=60,
        clock=FixedClock(BASE + timedelta(seconds=60)),
    )
    assert second.resolved and second.state is IncidentState.RESOLVED
    assert second.history and second.history.actor_type is ActorType.SYSTEM
    assert second.history.action == "auto_resolved"


def test_no_data_or_low_traffic_never_resolves_and_breaks_streak() -> None:
    first = evaluate_auto_resolution(
        IncidentState.DETECTED,
        RecoveryObservation(True, True, traffic_count=20, minimum_traffic=10),
        RecoveryProgress(), required_consecutive=2, recovery_window_seconds=0,
        clock=FixedClock(BASE),
    )
    no_data = evaluate_auto_resolution(
        IncidentState.DETECTED,
        RecoveryObservation(False, False), first.progress,
        required_consecutive=2, recovery_window_seconds=0,
        clock=FixedClock(BASE + timedelta(seconds=1)),
    )
    assert not no_data.resolved and no_data.progress.consecutive_evaluations == 0
    low = evaluate_auto_resolution(
        IncidentState.DETECTED,
        RecoveryObservation(True, True, traffic_count=2, minimum_traffic=10), first.progress,
        required_consecutive=2, recovery_window_seconds=0,
        clock=FixedClock(BASE + timedelta(seconds=1)),
    )
    assert not low.resolved and low.progress.consecutive_evaluations == 0


def test_heartbeat_incident_recovers_only_when_heartbeat_resumes() -> None:
    missing = evaluate_auto_resolution(
        IncidentState.DETECTED,
        RecoveryObservation(True, True, heartbeat_incident=True, heartbeat_resumed=False),
        RecoveryProgress(), required_consecutive=1, recovery_window_seconds=0,
        clock=FixedClock(BASE),
    )
    assert not missing.resolved
    resumed = evaluate_auto_resolution(
        IncidentState.DETECTED,
        RecoveryObservation(True, True, heartbeat_incident=True, heartbeat_resumed=True),
        RecoveryProgress(), required_consecutive=1, recovery_window_seconds=0,
        clock=FixedClock(BASE),
    )
    assert resumed.resolved
