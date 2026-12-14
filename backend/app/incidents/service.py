"""Transactional application service for incident persistence and lifecycle."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.detection.clock import Clock
from app.incidents.lifecycle import ActorType, IncidentState, transition
from app.incidents.repository import (
    ApplySignalResult,
    IncidentSignalInput,
    MAX_INCIDENT_EVIDENCE_BYTES,
    add_related_incident_link_in_transaction,
    apply_signal_in_transaction,
    bounded_json_object,
)
from app.models.detection import (
    CorrelationConfidence,
    HistoryActorType,
    Incident,
    IncidentHistory,
    IncidentStatus,
    MAX_EVIDENCE_JSON_BYTES,
)


@dataclass(frozen=True)
class TransitionServiceResult:
    incident_id: int
    state: IncidentStatus
    action: str
    changed_at: datetime
    notification_required: bool


class IncidentService:
    """Own session and transaction boundaries for incident operations."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        clock: Clock,
        reopen_window_seconds: int = 3600,
        max_linked_events: int = 500,
        max_evidence_bytes: int = MAX_INCIDENT_EVIDENCE_BYTES,
        notify_interval_seconds: int = 300,
    ) -> None:
        if min(reopen_window_seconds, max_linked_events, notify_interval_seconds) < 0:
            raise ValueError("incident service limits cannot be negative")
        if not 64 <= max_evidence_bytes <= MAX_INCIDENT_EVIDENCE_BYTES:
            raise ValueError("max_evidence_bytes must be within the schema byte cap")
        self._session_factory = session_factory
        self._clock = clock
        self._reopen_window_seconds = reopen_window_seconds
        self._max_linked_events = max_linked_events
        self._max_evidence_bytes = max_evidence_bytes
        self._notify_interval_seconds = notify_interval_seconds

    def apply_signal(self, signal: IncidentSignalInput) -> ApplySignalResult:
        now = self._utc_now()
        with self._session_factory() as db:
            with db.begin():
                return apply_signal_in_transaction(
                    db,
                    signal,
                    now=now,
                    reopen_window_seconds=self._reopen_window_seconds,
                    max_linked_events=self._max_linked_events,
                    max_evidence_bytes=self._max_evidence_bytes,
                    notify_interval_seconds=self._notify_interval_seconds,
                )

    def transition_incident(
        self,
        incident_id: int,
        target: IncidentStatus,
        *,
        actor_type: HistoryActorType,
        actor_id: int | None,
        reason: str,
    ) -> TransitionServiceResult:
        now = self._utc_now()
        if actor_type is HistoryActorType.USER and actor_id is None:
            raise ValueError("user transitions require actor_id")
        if actor_type is HistoryActorType.SYSTEM and actor_id is not None:
            raise ValueError("system transitions cannot have actor_id")
        lifecycle_actor = ActorType.USER if actor_type is HistoryActorType.USER else ActorType.SYSTEM
        with self._session_factory() as db:
            with db.begin():
                incident = db.scalar(
                    select(Incident).where(Incident.id == incident_id).with_for_update()
                )
                if incident is None:
                    raise LookupError("incident not found")
                old_state = IncidentState(incident.status.value)
                transition_result = transition(
                    old_state,
                    IncidentState(target.value),
                    actor_type=lifecycle_actor,
                    reason=reason,
                    clock=_FixedClock(now),
                )
                old_status = incident.status
                incident.status = IncidentStatus(transition_result.state.value)
                incident.resolved_at = (
                    now if incident.status is IncidentStatus.RESOLVED else incident.resolved_at
                )
                incident.last_seen_at = max(incident.last_seen_at, now)
                incident.updated_at = now
                incident.last_notified_at = now
                details, _ = bounded_json_object(
                    {
                        "actor_type": actor_type.value,
                        "transition": transition_result.history.action,
                    },
                    max_bytes=MAX_EVIDENCE_JSON_BYTES,
                )
                db.add(
                    IncidentHistory(
                        incident_id=incident.id,
                        actor_type=actor_type,
                        actor_id=actor_id,
                        action=transition_result.history.action,
                        from_state=old_status,
                        to_state=incident.status,
                        old_severity=None,
                        new_severity=None,
                        reason=transition_result.history.reason,
                        details=details,
                        created_at=now,
                    )
                )
                db.flush()
                return TransitionServiceResult(
                    incident_id=incident.id,
                    state=incident.status,
                    action=transition_result.history.action,
                    changed_at=now,
                    notification_required=True,
                )

    def add_related_link(
        self,
        incident_id: int,
        related_incident_id: int,
        *,
        confidence: CorrelationConfidence,
        method: str,
        evidence: dict[str, Any],
    ) -> bool:
        now = self._utc_now()
        with self._session_factory() as db:
            with db.begin():
                return add_related_incident_link_in_transaction(
                    db,
                    incident_id=incident_id,
                    related_incident_id=related_incident_id,
                    confidence=confidence,
                    method=method,
                    evidence=evidence,
                    now=now,
                )

    def _utc_now(self) -> datetime:
        value = self._clock.now()
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


class _FixedClock:
    """Internal adapter to reuse pure transition validation at the service time."""

    def __init__(self, instant: datetime) -> None:
        self._instant = instant

    def now(self) -> datetime:
        return self._instant
