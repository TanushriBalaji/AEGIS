from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update, delete
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from app.detection.clock import FixedClock
from app.incidents.repository import IncidentSignalInput, make_incident_key
from app.incidents.service import IncidentService
from app.models.detection import (
    CorrelationConfidence,
    DetectionRule,
    DetectorType,
    HistoryActorType,
    Incident,
    IncidentEvent,
    IncidentHistory,
    IncidentLink,
    IncidentSeverity,
    IncidentSignal,
    IncidentStatus,
)
from app.models.telemetry_event import TelemetryEvent

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 13, 10, 0, tzinfo=timezone.utc)
RULE_ID = "test-integration.incident-persistence.v1"


class MutableClock:
    def __init__(self, instant: datetime) -> None:
        self.instant = instant

    def now(self) -> datetime:
        return self.instant


def _digest(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def _ensure_rule(factory: sessionmaker[Session]) -> None:
    with factory() as db, db.begin():
        if db.scalar(select(DetectionRule.id).where(DetectionRule.rule_id == RULE_ID)) is None:
            db.add(
                DetectionRule(
                    rule_id=RULE_ID,
                    name="Integration persistence fixture",
                    description="Isolated integration-test rule row",
                    detector_type=DetectorType.ERROR_RATE_SPIKE,
                    enabled=True,
                    applicable_services=["*"],
                    window_minutes=5,
                    params={},
                    severity_mapping={},
                    cooldown_seconds=0,
                    recovery_params={},
                    version=1,
                )
            )


def _service(
    factory: sessionmaker[Session],
    clock: MutableClock | FixedClock,
    *,
    reopen_window_seconds: int = 300,
    max_linked_events: int = 500,
    max_evidence_bytes: int = 32_768,
    notify_interval_seconds: int = 300,
) -> IncidentService:
    return IncidentService(
        factory,
        clock=clock,
        reopen_window_seconds=reopen_window_seconds,
        max_linked_events=max_linked_events,
        max_evidence_bytes=max_evidence_bytes,
        notify_interval_seconds=notify_interval_seconds,
    )


def _signal(
    service_name: str,
    key: str,
    signal_token: str,
    *,
    severity: IncidentSeverity = IncidentSeverity.SEV_4,
    evidence: dict | None = None,
    event_ids: tuple = (),
) -> IncidentSignalInput:
    return IncidentSignalInput(
        signal_id=_digest(f"{service_name}:{signal_token}"),
        incident_key=key,
        rule_id=RULE_ID,
        primary_service=service_name,
        title="Integration detector signal",
        description="test-prefixed incident persistence case",
        detection_source="integration-test",
        severity=severity,
        severity_reason={"reason_factors": ["numeric test metric"]},
        scope="*",
        affected_services=(service_name,),
        evidence=evidence or {"source": "test", "signal": signal_token},
        event_ids=event_ids,
        is_test=True,
    )


def _incident(factory: sessionmaker[Session], incident_id: int) -> Incident:
    with factory() as db:
        row = db.get(Incident, incident_id)
        assert row is not None
        return row


def test_concurrent_signal_creation_uses_one_active_incident(
    integration_session_factory: sessionmaker[Session],
) -> None:
    _ensure_rule(integration_session_factory)
    service_name = f"test-integration-{uuid4().hex}"
    key = make_incident_key(RULE_ID, service_name)
    service = _service(integration_session_factory, FixedClock(NOW))
    signals = [_signal(service_name, key, f"concurrent-{index}") for index in range(12)]

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(service.apply_signal, signals))

    assert len({result.incident_id for result in results}) == 1
    incident_id = results[0].incident_id
    with integration_session_factory() as db:
        active_count = db.scalar(
            select(func.count()).select_from(Incident).where(
                Incident.incident_key == key,
                Incident.status.notin_((IncidentStatus.RESOLVED, IncidentStatus.CLOSED)),
            )
        )
        assert active_count == 1
        incident = db.get(Incident, incident_id)
        assert incident is not None and incident.occurrence_count == 12
        assert db.scalar(
            select(func.count()).select_from(IncidentSignal).where(IncidentSignal.incident_id == incident_id)
        ) == 12
        assert db.scalar(
            select(func.count()).select_from(IncidentHistory).where(
                IncidentHistory.incident_id == incident_id,
                IncidentHistory.action == "signal_joined",
            )
        ) == 11


def test_duplicate_signal_id_has_one_effect(
    integration_session_factory: sessionmaker[Session],
) -> None:
    _ensure_rule(integration_session_factory)
    service_name = f"test-integration-{uuid4().hex}"
    key = make_incident_key(RULE_ID, service_name)
    service = _service(integration_session_factory, FixedClock(NOW))
    signal = _signal(service_name, key, f"duplicate-{uuid4().hex}")

    first = service.apply_signal(signal)
    duplicate = service.apply_signal(signal)

    assert first.created and not first.duplicate_signal
    assert duplicate.duplicate_signal and not duplicate.updated and not duplicate.notification_required
    incident = _incident(integration_session_factory, first.incident_id)
    assert incident.occurrence_count == 1
    with integration_session_factory() as db:
        assert db.scalar(
            select(func.count()).select_from(IncidentSignal).where(IncidentSignal.signal_id == signal.signal_id)
        ) == 1
        assert db.scalar(
            select(func.count()).select_from(IncidentHistory).where(IncidentHistory.incident_id == incident.id)
        ) == 1


def test_existing_incident_updates_escalates_and_throttles_routine_notifications(
    integration_session_factory: sessionmaker[Session],
) -> None:
    _ensure_rule(integration_session_factory)
    service_name = f"test-integration-{uuid4().hex}"
    key = make_incident_key(RULE_ID, service_name)
    clock = MutableClock(NOW)
    service = _service(integration_session_factory, clock)

    first = service.apply_signal(_signal(service_name, key, "update-1", evidence={"measure": "error_rate", "value": 0.01}))
    escalation = service.apply_signal(
        _signal(
            service_name,
            key,
            "update-2",
            severity=IncidentSeverity.SEV_2,
            evidence={"measure": "error_rate", "value": 0.01},
        )
    )
    routine = service.apply_signal(
        _signal(
            service_name,
            key,
            "update-3",
            severity=IncidentSeverity.SEV_2,
            evidence={"measure": "error_rate", "value": 0.01},
        )
    )
    downgrade = service.apply_signal(
        _signal(
            service_name,
            key,
            "update-4",
            severity=IncidentSeverity.SEV_3,
            evidence={"measure": "error_rate", "value": 0.01},
        )
    )

    assert first.created and escalation.incident_id == first.incident_id
    assert escalation.severity_changed and escalation.notification_required
    assert routine.updated and not routine.severity_changed and not routine.notification_required
    assert downgrade.severity_changed and downgrade.notification_required
    incident = _incident(integration_session_factory, first.incident_id)
    assert incident.severity is IncidentSeverity.SEV_3
    assert incident.occurrence_count == 4
    with integration_session_factory() as db:
        assert db.scalar(
            select(func.count()).select_from(IncidentHistory).where(
                IncidentHistory.incident_id == incident.id,
                IncidentHistory.action == "severity_changed",
            )
        ) == 2
        joined = db.scalar(
            select(IncidentHistory).where(
                IncidentHistory.incident_id == incident.id,
                IncidentHistory.action == "signal_joined",
            ).order_by(IncidentHistory.id.asc())
        )
        assert joined is not None
        assert joined.details["match"] == "incident_key"
        assert "same rule/service/scope/fingerprint key" in joined.details["reason"]


def test_resolved_incident_reopens_inside_window_then_links_new_incident_after_window(
    integration_session_factory: sessionmaker[Session],
) -> None:
    _ensure_rule(integration_session_factory)
    service_name = f"test-integration-{uuid4().hex}"
    key = make_incident_key(RULE_ID, service_name)
    clock = MutableClock(NOW)
    service = _service(integration_session_factory, clock, reopen_window_seconds=120)
    first = service.apply_signal(_signal(service_name, key, "recurrence-1"))
    service.transition_incident(
        first.incident_id,
        IncidentStatus.RESOLVED,
        actor_type=HistoryActorType.SYSTEM,
        actor_id=None,
        reason="recovery verified",
    )

    clock.instant = NOW + timedelta(seconds=60)
    reopened = service.apply_signal(_signal(service_name, key, "recurrence-2"))
    assert reopened.incident_id == first.incident_id and reopened.reopened
    assert _incident(integration_session_factory, first.incident_id).status is IncidentStatus.DETECTED
    service.transition_incident(
        first.incident_id,
        IncidentStatus.RESOLVED,
        actor_type=HistoryActorType.SYSTEM,
        actor_id=None,
        reason="recovery verified again",
    )

    clock.instant = NOW + timedelta(seconds=250)
    new_incident = service.apply_signal(_signal(service_name, key, "recurrence-3"))
    assert new_incident.created and new_incident.incident_id != first.incident_id
    with integration_session_factory() as db:
        current = db.get(Incident, new_incident.incident_id)
        assert current is not None and current.previous_incident_id == first.incident_id
        actions = list(
            db.scalars(
                select(IncidentHistory.action).where(IncidentHistory.incident_id == first.incident_id)
            )
        )
        assert "auto_reopened" in actions
        assert "auto_resolved" in actions


def test_linked_events_and_evidence_are_bounded(
    integration_session_factory: sessionmaker[Session],
) -> None:
    _ensure_rule(integration_session_factory)
    service_name = f"test-integration-{uuid4().hex}"
    event_ids = tuple(uuid4() for _ in range(3))
    with integration_session_factory() as db, db.begin():
        for event_id in event_ids:
            db.add(
                TelemetryEvent(
                    event_id=event_id,
                    timestamp=NOW,
                    service_name=service_name,
                    environment="test",
                    severity="ERROR",
                    message="integration marker event",
                    fingerprint="a" * 64,
                    event_type="http.request",
                    event_metadata={},
                )
            )
    service = _service(
        integration_session_factory,
        FixedClock(NOW),
        max_linked_events=2,
        max_evidence_bytes=512,
    )
    key = make_incident_key(RULE_ID, service_name)
    result = service.apply_signal(
        _signal(
            service_name,
            key,
            "caps-1",
            evidence={"payload": "x" * 4000, "source": "test"},
            event_ids=event_ids,
        )
    )

    assert result.linked_event_count == 2 and result.overflow_event_count == 1
    assert result.event_count == 3 and result.truncated
    with integration_session_factory() as db:
        incident = db.get(Incident, result.incident_id)
        assert incident is not None
        assert incident.event_count == 3
        assert incident.linked_event_overflow_count == 1
        assert incident.truncated
        assert db.scalar(
            select(func.count()).select_from(IncidentEvent).where(IncidentEvent.incident_id == incident.id)
        ) == 2
        evidence_bytes = db.execute(
            text("SELECT octet_length(evidence::text) FROM incidents WHERE id = :incident_id"),
            {"incident_id": incident.id},
        ).scalar_one()
        assert evidence_bytes <= 512
        assert incident.evidence["truncated"] is True


def test_related_incident_link_is_idempotent_and_history_is_append_only(
    integration_session_factory: sessionmaker[Session],
) -> None:
    _ensure_rule(integration_session_factory)
    first_service_name = f"test-integration-{uuid4().hex}"
    second_service_name = f"test-integration-{uuid4().hex}"
    service = _service(integration_session_factory, FixedClock(NOW))
    first = service.apply_signal(
        _signal(first_service_name, make_incident_key(RULE_ID, first_service_name), "link-a")
    )
    second = service.apply_signal(
        _signal(second_service_name, make_incident_key(RULE_ID, second_service_name), "link-b")
    )
    link_args = {
        "confidence": CorrelationConfidence.STRONG,
        "method": "shared_trace+observed_dependency",
        "evidence": {"signals": ["shared_trace_id", "observed_dependency_edge"]},
    }
    assert service.add_related_link(first.incident_id, second.incident_id, **link_args)
    assert not service.add_related_link(first.incident_id, second.incident_id, **link_args)

    with integration_session_factory() as db:
        assert db.scalar(
            select(func.count()).select_from(IncidentLink).where(
                IncidentLink.incident_id == first.incident_id,
                IncidentLink.related_incident_id == second.incident_id,
            )
        ) == 1
        history_id = db.scalar(
            select(IncidentHistory.id)
            .where(IncidentHistory.incident_id == first.incident_id)
            .order_by(IncidentHistory.id.asc())
            .limit(1)
        )
        assert history_id is not None

    mutations = (
        update(IncidentHistory).where(IncidentHistory.id == history_id).values(reason="tampered"),
        delete(IncidentHistory).where(IncidentHistory.id == history_id),
    )
    for statement in mutations:
        with pytest.raises(DBAPIError, match="incident_history is append-only"):
            with integration_session_factory() as db, db.begin():
                db.execute(statement)
