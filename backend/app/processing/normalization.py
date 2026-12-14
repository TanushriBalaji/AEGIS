from datetime import datetime, timedelta, timezone
import re
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import get_settings
from app.ingestion.schemas import (
    ALL_ZERO_SPAN_ID,
    ALL_ZERO_TRACE_ID,
    ALLOWED_ENVIRONMENTS,
    ENVIRONMENT_ALIASES,
    SERVICE_NAME_RE,
    SEVERITY_ALIASES,
    SPAN_ID_RE,
    TRACE_ID_RE,
    LogEventIn,
)


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_id: UUID
    timestamp: datetime
    ingested_at: datetime
    service_name: str
    environment: str
    severity: str
    message: str
    logger_name: str | None = None
    event_type: str = "log"
    trace_id: str | None = None
    span_id: str | None = None
    correlation_id: str | None = None
    request_id: str | None = None
    exception_type: str | None = None
    stack_trace: str | None = None
    source: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    schema_version: int = 1


def normalize_severity(raw_severity: str) -> str:
    cleaned = raw_severity.strip().upper()
    mapped = SEVERITY_ALIASES.get(cleaned)
    if mapped is None:
        raise ValueError(f"Unsupported severity: {raw_severity}")
    return mapped


def normalize_service_name(raw_service: str) -> str:
    cleaned = raw_service.strip().lower()
    if not SERVICE_NAME_RE.match(cleaned):
        raise ValueError("Invalid service_name format")
    return cleaned


def normalize_environment(raw_env: str) -> str:
    cleaned = raw_env.strip().lower()
    mapped = ENVIRONMENT_ALIASES.get(cleaned)
    if mapped is None or mapped not in ALLOWED_ENVIRONMENTS:
        raise ValueError("Unsupported environment")
    return mapped


def normalize_timestamp(raw_ts: datetime, *, now: datetime | None = None) -> datetime:
    cfg = get_settings()
    ts = raw_ts.replace(tzinfo=timezone.utc) if raw_ts.tzinfo is None else raw_ts.astimezone(timezone.utc)
    reference_now = now if now is not None else datetime.now(timezone.utc)
    if ts > reference_now + timedelta(seconds=cfg.max_future_skew_seconds):
        raise ValueError("Timestamp exceeds allowed future skew")
    return ts


def normalize_exception_type(raw_exception: str | None) -> str | None:
    if raw_exception is None:
        return None
    cleaned = raw_exception.strip()
    if not cleaned:
        return None
    if cleaned.startswith("builtins."):
        cleaned = cleaned[len("builtins.") :]
    return cleaned or None


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_text(value: str) -> str:
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    return cleaned.strip()


def _sanitize_metadata_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 8:
        return value
    if isinstance(value, str):
        return _CONTROL_CHAR_RE.sub("", _ANSI_ESCAPE_RE.sub("", value))
    if isinstance(value, list):
        return [_sanitize_metadata_value(item, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        return {
            _CONTROL_CHAR_RE.sub("", _ANSI_ESCAPE_RE.sub("", str(k))): _sanitize_metadata_value(v, depth=depth + 1)
            for k, v in value.items()
        }
    return value


def _clean_optional_str(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = _sanitize_text(value)
    return cleaned if cleaned else None


def normalize_event(
    event_in: LogEventIn,
    *,
    ingested_at: datetime | None = None,
) -> NormalizedEvent:
    now = ingested_at if ingested_at is not None else datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)

    trace_id = _clean_optional_str(event_in.trace_id)
    if trace_id is not None:
        trace_id = trace_id.lower()
        if not TRACE_ID_RE.match(trace_id) or trace_id == ALL_ZERO_TRACE_ID:
            raise ValueError("Invalid trace_id")

    span_id = _clean_optional_str(event_in.span_id)
    if span_id is not None:
        span_id = span_id.lower()
        if not SPAN_ID_RE.match(span_id) or span_id == ALL_ZERO_SPAN_ID:
            raise ValueError("Invalid span_id")

    event_type = _clean_optional_str(event_in.event_type) or "log"

    return NormalizedEvent(
        event_id=event_in.event_id if event_in.event_id is not None else uuid4(),
        timestamp=normalize_timestamp(event_in.timestamp, now=now),
        ingested_at=now,
        service_name=normalize_service_name(event_in.service_name),
        environment=normalize_environment(event_in.environment),
        severity=normalize_severity(event_in.severity),
        message=_sanitize_text(event_in.message),
        logger_name=_clean_optional_str(event_in.logger_name),
        event_type=event_type.lower(),
        trace_id=trace_id,
        span_id=span_id,
        correlation_id=_clean_optional_str(event_in.correlation_id),
        request_id=_clean_optional_str(event_in.request_id),
        exception_type=normalize_exception_type(_clean_optional_str(event_in.exception_type)),
        stack_trace=_clean_optional_str(event_in.stack_trace),
        source=_clean_optional_str(event_in.source),
        metadata=_sanitize_metadata_value(dict(event_in.metadata)),
        schema_version=1,
    )
