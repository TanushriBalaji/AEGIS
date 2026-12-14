from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.models.telemetry_event import TelemetryEvent
from app.processing.pipeline import SanitizedEvent


def insert_event_idempotent(
    db: Session,
    event: SanitizedEvent,
    *,
    commit: bool = True,
) -> tuple[bool, TelemetryEvent | None]:
    """Insert a sanitized telemetry event idempotently using ON CONFLICT (event_id) DO NOTHING.

    Returns (inserted, persisted_row). When the event_id already exists, returns (False, None).
    Set commit=False when the caller must commit this insert with derived writes.
    """
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    insert_fn = sqlite_insert if dialect_name == "sqlite" else pg_insert

    values = {
        "event_id": event.event_id,
        "timestamp": event.timestamp,
        "ingested_at": event.ingested_at,
        "service_name": event.service_name,
        "environment": event.environment,
        "severity": event.severity,
        "message": event.message,
        "logger_name": event.logger_name,
        "event_type": event.event_type,
        "trace_id": event.trace_id,
        "span_id": event.span_id,
        "correlation_id": event.correlation_id,
        "request_id": event.request_id,
        "exception_type": event.exception_type,
        "sanitized_stack_trace": event.sanitized_stack_trace,
        "source": event.source,
        "fingerprint": event.fingerprint,
        "grouping_key": event.grouping_key,
        "schema_version": event.schema_version,
        "redaction_applied": event.redaction_applied,
        "redaction_summary": dict(event.redaction_summary),
        "event_metadata": dict(event.metadata),
    }

    stmt = (
        insert_fn(TelemetryEvent)
        .values(**values)
        .on_conflict_do_nothing(index_elements=["event_id"])
        .returning(TelemetryEvent.id)
    )
    inserted_id = db.execute(stmt).scalar_one_or_none()
    if commit:
        db.commit()

    if inserted_id is None:
        return False, None

    persisted = db.get(TelemetryEvent, inserted_id)
    return True, persisted


def get_event_by_event_id(db: Session, event_id: UUID) -> TelemetryEvent | None:
    return db.scalar(select(TelemetryEvent).where(TelemetryEvent.event_id == event_id))


def list_events(
    db: Session,
    *,
    start: datetime | None = None,
    end: datetime | None = None,
    service_name: str | None = None,
    severity: str | None = None,
    fingerprint: str | None = None,
    trace_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[TelemetryEvent], bool]:
    stmt = select(TelemetryEvent)

    if start is not None:
        stmt = stmt.where(TelemetryEvent.timestamp >= start)
    if end is not None:
        stmt = stmt.where(TelemetryEvent.timestamp <= end)
    if service_name is not None:
        stmt = stmt.where(TelemetryEvent.service_name == service_name.strip().lower())
    if severity is not None:
        stmt = stmt.where(TelemetryEvent.severity == severity.strip().upper())
    if fingerprint is not None:
        stmt = stmt.where(TelemetryEvent.fingerprint == fingerprint.strip())
    if trace_id is not None:
        stmt = stmt.where(TelemetryEvent.trace_id == trace_id.strip().lower())

    stmt = (
        stmt.order_by(TelemetryEvent.timestamp.desc(), TelemetryEvent.id.desc())
        .offset(offset)
        .limit(limit + 1)
    )

    rows = list(db.scalars(stmt).all())
    has_more = len(rows) > limit
    return rows[:limit], has_more
