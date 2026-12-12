from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app.ingestion.schemas import LogEventIn
from app.processing.pipeline import process_incoming
from app.repositories.telemetry_repository import (
    get_event_by_event_id,
    insert_event_idempotent,
    list_events,
)


def test_insert_event_idempotent_and_queries(db_session: Session) -> None:
    now = datetime.now(timezone.utc)
    eid1 = uuid4()
    eid2 = uuid4()

    ev1 = process_incoming(
        LogEventIn(
            event_id=eid1,
            timestamp=now - timedelta(seconds=10),
            service_name="demo-app",
            environment="development",
            severity="ERROR",
            message="DB failure on order 1",
            trace_id="1" * 32,
            exception_type="ConnectionError",
            metadata={"order_id": 1},
        )
    )
    ev2 = process_incoming(
        LogEventIn(
            event_id=eid2,
            timestamp=now - timedelta(seconds=5),
            service_name="billing-api",
            environment="production",
            severity="WARNING",
            message="Slow gateway response",
            trace_id="2" * 32,
        )
    )

    inserted, row = insert_event_idempotent(db_session, ev1)
    assert inserted is True
    assert row is not None
    assert row.event_id == eid1
    assert row.event_metadata == {"order_id": 1}

    # Duplicate delivery returns (False, None) without raising or inserting a second row
    inserted_dup, row_dup = insert_event_idempotent(db_session, ev1)
    assert inserted_dup is False
    assert row_dup is None

    inserted2, _ = insert_event_idempotent(db_session, ev2)
    assert inserted2 is True

    fetched = get_event_by_event_id(db_session, eid1)
    assert fetched is not None
    assert fetched.fingerprint == ev1.fingerprint

    # Ordered timestamp desc + has_more pagination
    page1, has_more = list_events(db_session, limit=1, offset=0)
    assert len(page1) == 1
    assert page1[0].event_id == eid2
    assert has_more is True

    page2, has_more2 = list_events(db_session, limit=1, offset=1)
    assert len(page2) == 1
    assert page2[0].event_id == eid1
    assert has_more2 is False

    # Filter checks
    filtered_svc, _ = list_events(db_session, service_name="demo-app")
    assert [r.event_id for r in filtered_svc] == [eid1]

    filtered_trace, _ = list_events(db_session, trace_id="2" * 32)
    assert [r.event_id for r in filtered_trace] == [eid2]

    filtered_sev, _ = list_events(db_session, severity="ERROR")
    assert [r.event_id for r in filtered_sev] == [eid1]
