"""Minute-bucket telemetry aggregation with bounded, additive database upserts."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math
import re
from typing import Any

from sqlalchemy import Float, Integer, cast, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.detection.classification import EventClassification, classify_event
from app.models.detection import (
    DependencyKind,
    MetricBucket,
    MetricExceptionCount,
    ServiceDependency,
    ServiceRegistry,
)

LATENCY_BUCKET_UPPER_BOUNDS_MS = (5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000)
LATENCY_HISTOGRAM_KEYS = tuple(f"le_{bound}" for bound in LATENCY_BUCKET_UPPER_BOUNDS_MS) + (
    "gt_10000",
)
_COUNTER_FIELDS = (
    "event_count",
    "error_count",
    "warning_count",
    "critical_count",
    "request_count",
    "status_4xx",
    "status_5xx",
    "timeout_count",
    "late_dropped_count",
    "other_count",
    "latency_sum_ms",
    "latency_count",
)
_FINGERPRINT_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_EXCEPTION_OTHER = "__other__"
_EXCEPTION_UNKNOWN = "__unknown__"


@dataclass(frozen=True)
class WindowMetrics:
    """A bounded sum of minute buckets and approximate latency quantiles."""

    service_name: str
    start: datetime
    end: datetime
    bucket_count: int
    event_count: int
    error_count: int
    warning_count: int
    critical_count: int
    request_count: int
    status_4xx: int
    status_5xx: int
    timeout_count: int
    late_dropped_count: int
    other_count: int
    latency_sum_ms: float
    latency_count: int
    latency_histogram: dict[str, int | float]
    mean_latency_ms: float | None
    median_latency_ms: float | None
    p95_latency_ms: float | None
    p99_latency_ms: float | None
    error_rate: float | None
    status_4xx_rate: float | None
    status_5xx_rate: float | None


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _minute(value: datetime) -> datetime:
    normalized = _utc(value)
    return normalized.replace(second=0, microsecond=0)


def _service_name(event: Any) -> str:
    value = getattr(event, "service_name", None)
    if not isinstance(value, str):
        raise ValueError("telemetry service_name must be a string")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 100 or any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError("telemetry service_name is invalid")
    return cleaned


def _new_histogram(duration_ms: float | None) -> dict[str, int | float]:
    histogram: dict[str, int | float] = {key: 0 for key in LATENCY_HISTOGRAM_KEYS}
    if duration_ms is None:
        return histogram
    for bound, key in zip(LATENCY_BUCKET_UPPER_BOUNDS_MS, LATENCY_HISTOGRAM_KEYS, strict=False):
        if duration_ms <= bound:
            histogram[key] = 1
            break
    else:
        histogram["gt_10000"] = 1
    histogram["max_ms"] = duration_ms
    return histogram


def _insert_for(db: Session, model: type[Any]):
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    if dialect_name == "postgresql":
        return pg_insert(model)
    if dialect_name == "sqlite":
        return sqlite_insert(model)
    raise NotImplementedError(f"metric aggregation is unsupported for {dialect_name}")


def _histogram_update(stmt: Any, dialect_name: str):
    current = MetricBucket.latency_histogram
    excluded = stmt.excluded.latency_histogram
    if dialect_name == "postgresql":
        pairs: list[Any] = []
        for key in LATENCY_HISTOGRAM_KEYS:
            old_count = func.coalesce(current[key].as_integer(), 0)
            new_count = func.coalesce(excluded[key].as_integer(), 0)
            pairs.extend((key, old_count + new_count))
        old_max = func.coalesce(current["max_ms"].as_float(), 0.0)
        new_max = func.coalesce(excluded["max_ms"].as_float(), 0.0)
        pairs.extend(("max_ms", func.greatest(old_max, new_max)))
        return current.op("||")(func.jsonb_build_object(*pairs))

    merged: Any = func.coalesce(current, "{}")
    for key in LATENCY_HISTOGRAM_KEYS:
        path = f"$.{key}"
        old_count = func.coalesce(cast(func.json_extract(merged, path), Integer), 0)
        new_count = func.coalesce(cast(func.json_extract(excluded, path), Integer), 0)
        merged = func.json_set(merged, path, old_count + new_count)
    old_max = func.coalesce(cast(func.json_extract(merged, "$.max_ms"), Float), 0.0)
    new_max = func.coalesce(cast(func.json_extract(excluded, "$.max_ms"), Float), 0.0)
    return func.json_set(merged, "$.max_ms", func.max(old_max, new_max))


def _upsert_metric_bucket(
    db: Session,
    *,
    service_name: str,
    bucket_start: datetime,
    counters: Mapping[str, int | float],
    histogram: Mapping[str, int | float],
) -> None:
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    stmt = _insert_for(db, MetricBucket).values(
        service_name=service_name,
        bucket_start=bucket_start,
        **dict(counters),
        latency_histogram=dict(histogram),
    )
    update_values = {
        name: getattr(MetricBucket, name) + getattr(stmt.excluded, name)
        for name in _COUNTER_FIELDS
    }
    update_values["latency_histogram"] = _histogram_update(stmt, dialect_name)
    stmt = stmt.on_conflict_do_update(
        index_elements=[MetricBucket.service_name, MetricBucket.bucket_start],
        set_=update_values,
    )
    db.execute(stmt)


def _upsert_service_registry(
    db: Session,
    *,
    service_name: str,
    event_time: datetime,
    expects_heartbeat: bool,
) -> None:
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    stmt = _insert_for(db, ServiceRegistry).values(
        service_name=service_name,
        expects_heartbeat=expects_heartbeat,
        first_seen_at=event_time,
        last_seen_at=event_time,
        is_test=service_name.lower().startswith(("e2e-", "test-")),
    )
    if dialect_name == "postgresql":
        first_seen = func.least(ServiceRegistry.first_seen_at, stmt.excluded.first_seen_at)
        last_seen = func.greatest(ServiceRegistry.last_seen_at, stmt.excluded.last_seen_at)
    else:
        first_seen = func.min(ServiceRegistry.first_seen_at, stmt.excluded.first_seen_at)
        last_seen = func.max(ServiceRegistry.last_seen_at, stmt.excluded.last_seen_at)
    stmt = stmt.on_conflict_do_update(
        index_elements=[ServiceRegistry.service_name],
        set_={
            "first_seen_at": first_seen,
            "last_seen_at": last_seen,
            "expects_heartbeat": or_(ServiceRegistry.expects_heartbeat, stmt.excluded.expects_heartbeat),
            "is_test": or_(ServiceRegistry.is_test, stmt.excluded.is_test),
        },
    )
    db.execute(stmt)


def _upsert_service_dependency(
    db: Session,
    *,
    source_service: str,
    target_service: str,
    kind: str,
    event_time: datetime,
    evidence_type: str,
) -> None:
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    stmt = _insert_for(db, ServiceDependency).values(
        source_service=source_service,
        target_service=target_service,
        kind=kind,
        directed=True,
        first_seen_at=event_time,
        last_seen_at=event_time,
        observation_count=1,
        evidence_type=evidence_type,
    )
    if dialect_name == "postgresql":
        first_seen = func.least(ServiceDependency.first_seen_at, stmt.excluded.first_seen_at)
        last_seen = func.greatest(ServiceDependency.last_seen_at, stmt.excluded.last_seen_at)
    else:
        first_seen = func.min(ServiceDependency.first_seen_at, stmt.excluded.first_seen_at)
        last_seen = func.max(ServiceDependency.last_seen_at, stmt.excluded.last_seen_at)
    stmt = stmt.on_conflict_do_update(
        index_elements=[
            ServiceDependency.source_service,
            ServiceDependency.target_service,
            ServiceDependency.kind,
        ],
        set_={
            "first_seen_at": first_seen,
            "last_seen_at": last_seen,
            "observation_count": ServiceDependency.observation_count + stmt.excluded.observation_count,
            "evidence_type": stmt.excluded.evidence_type,
        },
    )
    db.execute(stmt)


def _upsert_exception_count(
    db: Session,
    *,
    service_name: str,
    bucket_start: datetime,
    fingerprint: str,
    exception_type: str,
    top_k: int,
) -> None:
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    if dialect_name == "postgresql":
        db.execute(
            select(
                func.pg_advisory_xact_lock(
                    func.hashtext(service_name), func.hashtext(bucket_start.isoformat())
                )
            )
        )

    key_exists = db.scalar(
        select(MetricExceptionCount.fingerprint)
        .where(
            MetricExceptionCount.service_name == service_name,
            MetricExceptionCount.bucket_start == bucket_start,
            MetricExceptionCount.fingerprint == fingerprint,
            MetricExceptionCount.exception_type == exception_type,
        )
        .limit(1)
    ) is not None
    if not key_exists:
        used_slots = db.scalar(
            select(func.count())
            .select_from(MetricExceptionCount)
            .where(
                MetricExceptionCount.service_name == service_name,
                MetricExceptionCount.bucket_start == bucket_start,
                MetricExceptionCount.fingerprint != _EXCEPTION_OTHER,
            )
        ) or 0
        if used_slots >= top_k:
            fingerprint = _EXCEPTION_OTHER
            exception_type = _EXCEPTION_OTHER

    stmt = _insert_for(db, MetricExceptionCount).values(
        service_name=service_name,
        bucket_start=bucket_start,
        fingerprint=fingerprint,
        exception_type=exception_type,
        count=1,
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=[
            MetricExceptionCount.service_name,
            MetricExceptionCount.bucket_start,
            MetricExceptionCount.fingerprint,
            MetricExceptionCount.exception_type,
        ],
        set_={"count": MetricExceptionCount.count + stmt.excluded.count},
    )
    db.execute(stmt)


def _event_exception_key(event: Any, classification: EventClassification) -> tuple[str, str] | None:
    severity = classification.severity
    is_error = severity in {"ERROR", "CRITICAL"}
    is_typed_failure = classification.category in {
        "database",
        "dependency_timeout",
        "dependency_error",
        "timeout",
    }
    if classification.exception_type is None and not is_typed_failure and not is_error:
        return None
    fingerprint = getattr(event, "fingerprint", None)
    if not isinstance(fingerprint, str) or _FINGERPRINT_RE.fullmatch(fingerprint) is None:
        return None
    exception_type = classification.exception_type or _EXCEPTION_UNKNOWN
    if len(exception_type) > 255:
        exception_type = exception_type[:255]
    return fingerprint, exception_type


def aggregate_event(
    db: Session,
    event: Any,
    *,
    now: datetime,
    late_event_max_age_seconds: int,
    exception_top_k: int,
) -> None:
    """Upsert one newly persisted event; caller owns the surrounding transaction.

    A savepoint encloses all derived writes. Exceptions escape so the telemetry
    insert and every aggregate roll back together and the worker's retry path runs.
    """
    service_name = _service_name(event)
    event_time = _utc(getattr(event, "timestamp"))
    reference_time = _utc(now)
    classification = classify_event(event)
    max_age = max(0, int(late_event_max_age_seconds))
    is_late = event_time < reference_time - timedelta(seconds=max_age)
    bucket_start = _minute(reference_time if is_late else event_time)

    counters: dict[str, int | float] = {field: 0 for field in _COUNTER_FIELDS}
    histogram = _new_histogram(None)
    if is_late:
        counters["late_dropped_count"] = 1
    else:
        counters["event_count"] = 1
        if classification.severity in {"ERROR", "CRITICAL"} or classification.category in {
            "database",
            "dependency_timeout",
            "dependency_error",
            "http_5xx",
            "timeout",
        }:
            counters["error_count"] = 1
        if classification.severity == "WARNING":
            counters["warning_count"] = 1
        if classification.severity == "CRITICAL":
            counters["critical_count"] = 1
        if classification.is_request:
            counters["request_count"] = 1
            if classification.status_code is not None:
                if 400 <= classification.status_code <= 499:
                    counters["status_4xx"] = 1
                elif 500 <= classification.status_code <= 599:
                    counters["status_5xx"] = 1
            if classification.duration_ms is not None:
                duration = classification.duration_ms
                counters["latency_sum_ms"] = duration
                counters["latency_count"] = 1
                histogram = _new_histogram(duration)
        if classification.category in {"timeout", "dependency_timeout"}:
            counters["timeout_count"] = 1
        if classification.category in {"database", "dependency_error"}:
            counters["other_count"] = 1

    exception_key = None if is_late else _event_exception_key(event, classification)
    peer_service = None if is_late else classification.peer_service
    with db.begin_nested():
        _upsert_service_registry(
            db,
            service_name=service_name,
            event_time=event_time,
            expects_heartbeat=classification.event_type == "service.heartbeat",
        )
        _upsert_metric_bucket(
            db,
            service_name=service_name,
            bucket_start=bucket_start,
            counters=counters,
            histogram=histogram,
        )
        if exception_key is not None:
            _upsert_exception_count(
                db,
                service_name=service_name,
                bucket_start=bucket_start,
                fingerprint=exception_key[0],
                exception_type=exception_key[1],
                top_k=max(1, int(exception_top_k)),
            )
        if peer_service is not None and classification.peer_kind is not None and peer_service != service_name:
            evidence_type = (
                classification.event_type
                if classification.event_type in {"http.request", "db.error", "dependency.error", "dependency.timeout"}
                else "peer_service"
            )[:64]
            _upsert_service_dependency(
                db,
                source_service=service_name,
                target_service=peer_service,
                kind=classification.peer_kind,
                event_time=event_time,
                evidence_type=evidence_type,
            )


def histogram_percentile(histogram: Mapping[str, Any], percentile: float) -> float | None:
    """Return an upper-bin estimate; an overflow bucket uses its observed max bound."""
    if not math.isfinite(percentile) or not 0 < percentile <= 1:
        raise ValueError("percentile must be in (0, 1]")
    counts = [max(0, int(histogram.get(key, 0))) for key in LATENCY_HISTOGRAM_KEYS]
    total = sum(counts)
    if total == 0:
        return None
    rank = max(1, math.ceil(percentile * total))
    cumulative = 0
    for index, (key, count) in enumerate(zip(LATENCY_HISTOGRAM_KEYS, counts, strict=True)):
        cumulative += count
        if rank <= cumulative:
            if key == "gt_10000":
                upper = histogram.get("max_ms")
                if not isinstance(upper, (int, float)) or isinstance(upper, bool):
                    return float(LATENCY_BUCKET_UPPER_BOUNDS_MS[-1])
                return max(float(LATENCY_BUCKET_UPPER_BOUNDS_MS[-1]), float(upper))
            return float(LATENCY_BUCKET_UPPER_BOUNDS_MS[index])
    return None


def get_window(db: Session, service_name: str, end: datetime, minutes: int) -> WindowMetrics:
    """Sum at most 60 indexed base buckets in [end-minutes, end), never raw events."""
    if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= 60:
        raise ValueError("minutes must be between 1 and 60")
    cleaned_service = service_name.strip() if isinstance(service_name, str) else ""
    if not cleaned_service or len(cleaned_service) > 100:
        raise ValueError("service_name is invalid")
    end_bucket = _minute(end)
    start_bucket = end_bucket - timedelta(minutes=minutes)
    rows = list(
        db.scalars(
            select(MetricBucket)
            .where(
                MetricBucket.service_name == cleaned_service,
                MetricBucket.bucket_start >= start_bucket,
                MetricBucket.bucket_start < end_bucket,
            )
            .order_by(MetricBucket.bucket_start)
        ).all()
    )
    totals: dict[str, int | float] = {
        field: sum(getattr(row, field) or 0 for row in rows) for field in _COUNTER_FIELDS
    }
    histogram: dict[str, int | float] = {
        key: sum(int((row.latency_histogram or {}).get(key, 0) or 0) for row in rows)
        for key in LATENCY_HISTOGRAM_KEYS
    }
    max_latency = max(
        (float((row.latency_histogram or {}).get("max_ms", 0) or 0) for row in rows),
        default=0.0,
    )
    if max_latency > 0:
        histogram["max_ms"] = max_latency
    latency_count = int(totals["latency_count"])
    latency_sum = float(totals["latency_sum_ms"])
    return WindowMetrics(
        service_name=cleaned_service,
        start=start_bucket,
        end=end_bucket,
        bucket_count=len(rows),
        event_count=int(totals["event_count"]),
        error_count=int(totals["error_count"]),
        warning_count=int(totals["warning_count"]),
        critical_count=int(totals["critical_count"]),
        request_count=int(totals["request_count"]),
        status_4xx=int(totals["status_4xx"]),
        status_5xx=int(totals["status_5xx"]),
        timeout_count=int(totals["timeout_count"]),
        late_dropped_count=int(totals["late_dropped_count"]),
        other_count=int(totals["other_count"]),
        latency_sum_ms=latency_sum,
        latency_count=latency_count,
        latency_histogram=histogram,
        mean_latency_ms=latency_sum / latency_count if latency_count else None,
        median_latency_ms=histogram_percentile(histogram, 0.5),
        p95_latency_ms=histogram_percentile(histogram, 0.95),
        p99_latency_ms=histogram_percentile(histogram, 0.99),
        error_rate=(int(totals["error_count"]) / int(totals["event_count"]))
        if totals["event_count"]
        else None,
        status_4xx_rate=(int(totals["status_4xx"]) / int(totals["request_count"]))
        if totals["request_count"]
        else None,
        status_5xx_rate=(int(totals["status_5xx"]) / int(totals["request_count"]))
        if totals["request_count"]
        else None,
    )
