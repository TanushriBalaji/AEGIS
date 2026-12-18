"""Milestone 6 integration test: bounded context builder against PostgreSQL aegis_test."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.detection.clock import FixedClock
from app.investigation.context_builder import IncidentContextBuilder
from app.models.detection import (
    DetectionRule,
    DetectorType,
    Incident,
    IncidentEvent,
    IncidentSeverity,
    IncidentStatus,
)
from app.models.telemetry_event import TelemetryEvent

pytestmark = [pytest.mark.integration]


def test_context_builder_truncation_and_read_only_in_postgres(
    integration_session_factory: sessionmaker[Session],
) -> None:
    """Verify truncation notes and unchanged incidents/telemetry_events counts in aegis_test."""
    run_id = uuid4().hex[:8]
    rule_id = f"test.ctx.rule.{run_id}"
    service_name = f"test-ctx-svc-{run_id}"
    now = datetime(2026, 12, 17, 13, 0, tzinfo=timezone.utc)
    first_seen = now - timedelta(minutes=8)
    last_seen = now - timedelta(minutes=1)

    incident_id: int | None = None
    event_ids: list[UUID] = []

    try:
        with integration_session_factory() as db:
            rule = DetectionRule(
                rule_id=rule_id,
                name=f"Test Context Rule {run_id}",
                detector_type=DetectorType.EXCEPTION_FREQUENCY,
                window_minutes=5,
                params={},
                severity_mapping={},
                recovery_params={},
            )
            db.add(rule)
            db.flush()

            incident = Incident(
                incident_key=hashlib.sha256(f"ctx-inc-{run_id}".encode()).hexdigest(),
                rule_id=rule_id,
                primary_service=service_name,
                title=f"Test context truncation {run_id}",
                description="Context builder integration verification",
                detection_source="detector.exception_frequency",
                fingerprint=hashlib.sha256(f"ctx-fp-{run_id}".encode()).hexdigest(),
                affected_services=[service_name],
                baseline_value=0.0,
                observed_value=8.0,
                status=IncidentStatus.DETECTED,
                severity=IncidentSeverity.SEV_2,
                is_test=True,
                event_count=8,
                detected_at=first_seen,
                first_seen_at=first_seen,
                last_seen_at=last_seen,
            )
            db.add(incident)
            db.flush()
            incident_id = incident.id

            # Insert 8 linked events (exceeds max_events=4 cap).
            fp = hashlib.sha256(f"ctx-fp-{run_id}".encode()).hexdigest()
            for i in range(8):
                eid = uuid4()
                event_ids.append(eid)
                db.add(
                    TelemetryEvent(
                        event_id=eid,
                        timestamp=first_seen + timedelta(seconds=i * 20),
                        service_name=service_name,
                        environment="test",
                        severity="ERROR",
                        message=f"Test linked failure #{i}",
                        event_type="exception",
                        exception_type="AttributeError",
                        fingerprint=fp,
                    )
                )
                db.flush()
                db.add(IncidentEvent(incident_id=incident.id, event_id=eid))
            db.commit()

            incidents_before = db.scalar(select(func.count()).select_from(Incident))
            events_before = db.scalar(select(func.count()).select_from(TelemetryEvent))

            builder = IncidentContextBuilder(
                clock=FixedClock(now),
                max_events=4,
                max_context_chars=8192,
            )
            ctx = builder.build(db, incident.id)

            incidents_after = db.scalar(select(func.count()).select_from(Incident))
            events_after = db.scalar(select(func.count()).select_from(TelemetryEvent))

            assert ctx.incident_id == incident.id
            assert len(ctx.linked_events) == 4
            assert ctx.truncated is True
            assert any("capped at 4" in note for note in ctx.truncation_notes)
            assert incidents_after == incidents_before
            assert events_after == events_before
    finally:
        with integration_session_factory() as db:
            if incident_id is not None:
                db.execute(delete(IncidentEvent).where(IncidentEvent.incident_id == incident_id))
                db.execute(delete(Incident).where(Incident.id == incident_id))
            if event_ids:
                db.execute(delete(TelemetryEvent).where(TelemetryEvent.event_id.in_(event_ids)))
            db.execute(delete(DetectionRule).where(DetectionRule.rule_id == rule_id))
            db.commit()
