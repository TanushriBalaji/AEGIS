from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.detection.classification import classify_event
from app.detection.metrics import (
    LATENCY_HISTOGRAM_KEYS,
    aggregate_event,
    get_window,
)
import app.messaging.consumer as consumer_module
from app.messaging.consumer import default_persist_event
from app.models.detection import (
    CriticalityTier,
    MetricBucket,
    MetricExceptionCount,
    ServiceDependency,
    ServiceRegistry,
)
from app.models.telemetry_event import TelemetryEvent
from app.processing.pipeline import SanitizedEvent

UTC = timezone.utc
NOW = datetime(2026, 12, 13, 12, 5, tzinfo=UTC)


def _event(
    *,
    service_name: str = "metrics-test",
    timestamp: datetime = datetime(2026, 12, 13, 12, 1, tzinfo=UTC),
    event_type: str = "log",
    severity: str = "INFO",
    exception_type: str | None = None,
    fingerprint: str | None = None,
    message: str = "untrusted words: database timeout 503 critical",
    metadata: dict | None = None,
) -> SanitizedEvent:
    return SanitizedEvent(
        event_id=uuid4(),
        timestamp=timestamp,
        ingested_at=NOW,
        service_name=service_name,
        environment="test",
        severity=severity,
        message=message,
        event_type=event_type,
        exception_type=exception_type,
        fingerprint=fingerprint or ("a" * 64),
        metadata=metadata or {},
    )


def _aggregate(db, event: SanitizedEvent, *, now: datetime = NOW, top_k: int = 20) -> None:
    aggregate_event(
        db,
        event,
        now=now,
        late_event_max_age_seconds=86_400,
        exception_top_k=top_k,
    )


def test_classification_uses_exact_event_types_and_valid_http_fields() -> None:
    request = SimpleNamespace(
        event_type="http.request",
        severity="INFO",
        exception_type=None,
        message="database timeout critical 503",
        metadata={"http_status_code": 503, "duration_ms": 12.5, "peer_service": "demo-inventory"},
    )
    classified = classify_event(request)
    assert classified.category == "http_5xx"
    assert classified.is_request is True
    assert classified.status_code == 503
    assert classified.duration_ms == 12.5
    assert classified.peer_service == "demo-inventory"
    assert classified.peer_kind == "service"

    untyped = classify_event(
        SimpleNamespace(
            event_type="log",
            severity="INFO",
            exception_type=None,
            message="database timeout critical 503",
            metadata={},
        )
    )
    assert untyped.category is None


def test_classification_maps_typed_database_and_dependency_failures() -> None:
    database = classify_event(
        SimpleNamespace(
            event_type="db.error",
            severity="ERROR",
            exception_type="OperationalError",
            metadata={"peer_service": "database"},
        )
    )
    assert database.category == "database"
    assert database.peer_kind == "database"

    timeout = classify_event(
        SimpleNamespace(
            event_type="dependency.timeout",
            severity="ERROR",
            exception_type="TimeoutError",
            metadata={"peer_service": "payment-gateway"},
        )
    )
    assert timeout.category == "dependency_timeout"
    assert timeout.peer_kind == "external"


@pytest.mark.parametrize(
    ("event_type", "exception_type", "expected_category", "expected_timeout", "expected_other"),
    [
        ("db.error", None, "database", 0, 1),
        ("dependency.error", None, "dependency_error", 0, 1),
        ("dependency.timeout", None, "dependency_timeout", 1, 0),
        ("log", "TimeoutError", "timeout", 1, 0),
        ("log", "DatabaseTimeoutError", None, 0, 0),
    ],
)
def test_exact_failure_categories_drive_only_their_mapped_counters(
    db_session,
    event_type: str,
    exception_type: str | None,
    expected_category: str | None,
    expected_timeout: int,
    expected_other: int,
) -> None:
    event = _event(
        service_name="typed-category-service",
        event_type=event_type,
        severity="ERROR",
        exception_type=exception_type,
    )
    assert classify_event(event).category == expected_category
    _aggregate(db_session, event)
    window = get_window(db_session, "typed-category-service", datetime(2026, 12, 13, 12, 2, tzinfo=UTC), 1)
    assert window.timeout_count == expected_timeout
    assert window.other_count == expected_other


@pytest.mark.parametrize(
    ("metadata", "expected_status", "expected_duration", "expected_category"),
    [
        ({"http_status_code": "503", "duration_ms": 12.0}, None, 12.0, None),
        ({"http_status_code": True, "duration_ms": 12.0}, None, 12.0, None),
        ({"http_status_code": 700, "duration_ms": 12.0}, None, 12.0, None),
        ({"http_status_code": 503, "duration_ms": True}, 503, None, "http_5xx"),
        ({"http_status_code": 503, "duration_ms": float("nan")}, 503, None, "http_5xx"),
        ({"http_status_code": 503, "duration_ms": -1}, 503, None, "http_5xx"),
        ({"http_status_code": 503, "duration_ms": 86_400_001}, 503, None, "http_5xx"),
    ],
)
def test_classification_ignores_malformed_http_metadata(
    metadata: dict,
    expected_status: int | None,
    expected_duration: float | None,
    expected_category: str | None,
) -> None:
    classified = classify_event(
        SimpleNamespace(
            event_type="http.request",
            severity="INFO",
            exception_type=None,
            metadata=metadata,
        )
    )
    assert classified.is_request is True
    assert classified.status_code == expected_status
    assert classified.duration_ms == expected_duration
    assert classified.category == expected_category


def test_aggregation_and_window_metrics_include_status_and_histogram(db_session) -> None:
    events = [
        _event(
            event_type="http.request",
            timestamp=datetime(2026, 12, 13, 12, 1, 5, tzinfo=UTC),
            metadata={"http_status_code": 201, "duration_ms": 10},
        ),
        _event(
            event_type="http.request",
            severity="ERROR",
            timestamp=datetime(2026, 12, 13, 12, 1, 20, tzinfo=UTC),
            metadata={"http_status_code": 503, "duration_ms": 50},
        ),
        _event(
            event_type="http.request",
            severity="WARNING",
            timestamp=datetime(2026, 12, 13, 12, 1, 50, tzinfo=UTC),
            metadata={"http_status_code": 404, "duration_ms": 100},
        ),
    ]
    for event in events:
        _aggregate(db_session, event)

    window = get_window(db_session, "metrics-test", datetime(2026, 12, 13, 12, 2, tzinfo=UTC), 2)
    assert window.bucket_count == 1
    assert window.event_count == 3
    assert window.request_count == 3
    assert window.status_4xx == 1
    assert window.status_5xx == 1
    assert window.error_count == 1
    assert window.warning_count == 1
    assert window.latency_count == 3
    assert window.latency_sum_ms == 160
    assert window.mean_latency_ms == pytest.approx(160 / 3)
    assert window.median_latency_ms == 50
    assert window.p95_latency_ms == 100
    assert window.p99_latency_ms == 100
    assert window.error_rate == pytest.approx(1 / 3)
    assert window.status_4xx_rate == pytest.approx(1 / 3)
    assert window.status_5xx_rate == pytest.approx(1 / 3)
    assert sum(window.latency_histogram[key] for key in LATENCY_HISTOGRAM_KEYS) == 3


def test_malformed_request_values_are_ignored_without_message_classification(db_session) -> None:
    event = _event(
        event_type="http.request",
        metadata={"http_status_code": "503", "duration_ms": float("inf")},
    )
    _aggregate(db_session, event)
    window = get_window(db_session, "metrics-test", datetime(2026, 12, 13, 12, 2, tzinfo=UTC), 1)
    assert window.request_count == 1
    assert window.status_5xx == 0
    assert window.latency_count == 0
    assert window.error_count == 0
    assert window.timeout_count == 0
    assert window.other_count == 0


def test_http_5xx_status_is_an_error_without_becoming_an_exception(db_session) -> None:
    event = _event(
        service_name="request-error-service",
        event_type="http.request",
        severity="INFO",
        exception_type=None,
        metadata={"http_status_code": 503},
    )
    _aggregate(db_session, event)
    window = get_window(db_session, "request-error-service", datetime(2026, 12, 13, 12, 2, tzinfo=UTC), 1)
    exception_rows = list(
        db_session.scalars(
            select(MetricExceptionCount).where(MetricExceptionCount.service_name == "request-error-service")
        ).all()
    )
    assert window.error_count == 1
    assert window.status_5xx == 1
    assert window.error_rate == 1.0
    assert exception_rows == []


def test_late_event_is_counted_in_current_bucket_and_not_other_aggregates(db_session, monkeypatch) -> None:
    event = _event(
        service_name="late-service",
        timestamp=NOW - timedelta(days=2),
        event_type="dependency.error",
        severity="ERROR",
        exception_type="RuntimeError",
        metadata={"peer_service": "demo-inventory"},
    )
    monkeypatch.setattr(
        consumer_module,
        "get_settings",
        lambda: SimpleNamespace(detection_late_event_max_age_seconds=86_400, detection_exception_top_k=20),
    )
    factory = sessionmaker(bind=db_session.get_bind(), autoflush=False, expire_on_commit=False)
    inserted, payload = default_persist_event(factory, event)
    assert inserted is True and payload is not None
    assert db_session.scalar(select(TelemetryEvent).where(TelemetryEvent.event_id == event.event_id)) is not None
    bucket = db_session.scalar(
        select(MetricBucket).where(MetricBucket.service_name == "late-service")
    )
    assert bucket is not None
    assert bucket.late_dropped_count == 1
    assert bucket.event_count == 0
    assert bucket.other_count == 0
    assert db_session.scalar(select(MetricExceptionCount).where(MetricExceptionCount.service_name == "late-service")) is None
    assert db_session.scalar(select(ServiceDependency).where(ServiceDependency.source_service == "late-service")) is None


def test_out_of_order_events_keep_event_buckets_and_registry_time_bounds(db_session) -> None:
    later = _event(service_name="ordered-service", timestamp=datetime(2026, 12, 13, 12, 3, tzinfo=UTC))
    earlier = _event(service_name="ordered-service", timestamp=datetime(2026, 12, 13, 12, 1, tzinfo=UTC))
    _aggregate(db_session, later)
    _aggregate(db_session, earlier)

    registry = db_session.get(ServiceRegistry, "ordered-service")
    assert registry is not None
    assert registry.first_seen_at.replace(tzinfo=UTC) == earlier.timestamp
    assert registry.last_seen_at.replace(tzinfo=UTC) == later.timestamp
    window = get_window(db_session, "ordered-service", datetime(2026, 12, 13, 12, 4, tzinfo=UTC), 5)
    assert window.bucket_count == 2
    assert window.event_count == 2


def test_heartbeat_and_dependencies_upsert_without_overwriting_service_tier(db_session) -> None:
    first = _event(
        service_name="caller-service",
        event_type="service.heartbeat",
        timestamp=datetime(2026, 12, 13, 12, 3, tzinfo=UTC),
        metadata={"peer_service": "demo-inventory"},
    )
    earlier = _event(
        service_name="caller-service",
        event_type="http.request",
        timestamp=datetime(2026, 12, 13, 12, 1, tzinfo=UTC),
        metadata={"peer_service": "demo-inventory", "http_status_code": 200},
    )
    _aggregate(db_session, first)
    registry = db_session.get(ServiceRegistry, "caller-service")
    assert registry is not None
    registry.criticality_tier = CriticalityTier.HIGH
    db_session.flush()
    _aggregate(db_session, earlier)

    registry = db_session.get(ServiceRegistry, "caller-service")
    dependency = db_session.get(ServiceDependency, ("caller-service", "demo-inventory", "service"))
    assert registry is not None and registry.expects_heartbeat is True
    assert registry.criticality_tier == CriticalityTier.HIGH
    assert dependency is not None
    assert dependency.observation_count == 2
    assert dependency.first_seen_at.replace(tzinfo=UTC) == earlier.timestamp
    assert dependency.last_seen_at.replace(tzinfo=UTC) == first.timestamp


def test_exception_fingerprint_cardinality_uses_one_other_bucket(db_session) -> None:
    for index in range(4):
        _aggregate(
            db_session,
            _event(
                service_name="exception-service",
                severity="ERROR",
                exception_type="RuntimeError",
                fingerprint=f"{index + 1:064x}",
            ),
            top_k=2,
        )
    rows = list(
        db_session.scalars(
            select(MetricExceptionCount).where(MetricExceptionCount.service_name == "exception-service")
        ).all()
    )
    assert len(rows) == 3
    overflow = next(row for row in rows if row.fingerprint == "__other__")
    assert overflow.exception_type == "__other__"
    assert overflow.count == 2


def test_worker_duplicate_delivery_does_not_double_count(db_session) -> None:
    factory = sessionmaker(bind=db_session.get_bind(), autoflush=False, expire_on_commit=False)
    recent_ts = datetime.now(UTC) - timedelta(seconds=30)
    event = _event(
        service_name="duplicate-service",
        event_type="http.request",
        severity="ERROR",
        timestamp=recent_ts,
        metadata={"http_status_code": 500, "duration_ms": 25},
    )
    first = default_persist_event(factory, event)
    second = default_persist_event(factory, event)
    assert first[0] is True
    assert second == (False, None)
    bucket = db_session.scalar(select(MetricBucket).where(MetricBucket.service_name == "duplicate-service"))
    assert bucket is not None
    assert bucket.event_count == 1
    assert bucket.status_5xx == 1
    assert db_session.scalar(select(TelemetryEvent).where(TelemetryEvent.event_id == event.event_id)) is not None


def test_window_is_bounded_to_sixty_buckets(db_session) -> None:
    with pytest.raises(ValueError, match="between 1 and 60"):
        get_window(db_session, "metrics-test", NOW, 61)
    with pytest.raises(ValueError, match="between 1 and 60"):
        get_window(db_session, "metrics-test", NOW, 0)


def test_low_traffic_empty_window_returns_zero_counts_and_no_rates(db_session) -> None:
    window = get_window(db_session, "quiet-service", NOW, 5)
    assert window.event_count == 0
    assert window.request_count == 0
    assert window.error_rate is None
    assert window.status_4xx_rate is None
    assert window.status_5xx_rate is None
    assert window.mean_latency_ms is None


def test_aggregation_failure_rolls_back_telemetry_insert(monkeypatch, db_session) -> None:
    factory = sessionmaker(bind=db_session.get_bind(), autoflush=False, expire_on_commit=False)

    def fail_aggregation(*_args, **_kwargs) -> None:
        raise RuntimeError("aggregation failed")

    monkeypatch.setattr(consumer_module, "aggregate_event", fail_aggregation)
    event = _event(service_name="rollback-service", event_type="http.request")
    with pytest.raises(RuntimeError, match="aggregation failed"):
        default_persist_event(factory, event)

    assert db_session.scalar(select(TelemetryEvent).where(TelemetryEvent.event_id == event.event_id)) is None
    assert db_session.scalar(select(MetricBucket).where(MetricBucket.service_name == "rollback-service")) is None
