"""Defensive classification of already-sanitized telemetry fields."""

from collections.abc import Mapping
from dataclasses import dataclass
import math
from typing import Any


_EVENT_TYPE_CATEGORIES = {
    "db.error": "database",
    "dependency.timeout": "dependency_timeout",
    "dependency.error": "dependency_error",
    "timeout": "timeout",
}

_EXCEPTION_TYPE_CATEGORIES = {
    "databaseerror": "database",
    "dbapierror": "database",
    "operationalerror": "database",
    "integrityerror": "database",
    "interfaceerror": "database",
    "programmingerror": "database",
    "sqlalchemyerror": "database",
    "psycopgerror": "database",
    "psycopg2error": "database",
    "timeouterror": "timeout",
    "timeoutexception": "timeout",
}

_PEER_KINDS = frozenset({"service", "database", "external"})
_DATABASE_PEERS = frozenset({"db", "database", "postgres", "postgresql", "mysql"})
_EXTERNAL_PEERS = frozenset({"payment-gateway"})
_MAX_DURATION_MS = 86_400_000.0


@dataclass(frozen=True)
class EventClassification:
    """Validated fields used by the metric aggregator; message text is excluded."""

    event_type: str
    severity: str
    exception_type: str | None
    category: str | None
    is_request: bool
    status_code: int | None
    duration_ms: float | None
    peer_service: str | None
    peer_kind: str | None


def _text(value: Any, *, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or len(cleaned) > limit or any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        return None
    return cleaned


def _metadata(event: Any) -> Mapping[str, Any]:
    value = getattr(event, "metadata", None)
    if not isinstance(value, Mapping):
        value = getattr(event, "event_metadata", None)
    return value if isinstance(value, Mapping) else {}


def _status_code(metadata: Mapping[str, Any]) -> int | None:
    value = metadata.get("http_status_code")
    if isinstance(value, bool) or not isinstance(value, int) or not 100 <= value <= 599:
        return None
    return value


def _duration_ms(metadata: Mapping[str, Any]) -> float | None:
    value = metadata.get("duration_ms")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    duration = float(value)
    if not math.isfinite(duration) or not 0 <= duration <= _MAX_DURATION_MS:
        return None
    return duration


def classify_event(event: Any) -> EventClassification:
    """Classify exact event/exception types and validated HTTP metadata only.

    Message text is intentionally never inspected: text may add evidence in a later
    layer, but it cannot set a metric category by itself.
    """
    metadata = _metadata(event)
    event_type = (_text(getattr(event, "event_type", None), limit=100) or "log").casefold()
    severity = (_text(getattr(event, "severity", None), limit=20) or "").upper()
    exception_type = _text(getattr(event, "exception_type", None), limit=255)
    status_code = _status_code(metadata)
    raw_duration = _duration_ms(metadata)
    is_request = event_type == "http.request"
    duration_ms = raw_duration if is_request else None

    category = _EVENT_TYPE_CATEGORIES.get(event_type)
    if is_request and status_code is not None:
        if status_code >= 500:
            category = "http_5xx"
        elif status_code >= 400:
            category = "http_4xx"
    if category is None and exception_type is not None:
        category = _EXCEPTION_TYPE_CATEGORIES.get(exception_type.casefold())

    peer_service = _text(metadata.get("peer_service"), limit=100)
    supplied_kind = _text(metadata.get("peer_kind"), limit=16)
    peer_kind: str | None = None
    if peer_service is not None:
        normalized_kind = supplied_kind.casefold() if supplied_kind is not None else None
        peer_name = peer_service.casefold()
        if normalized_kind in _PEER_KINDS:
            peer_kind = normalized_kind
        elif peer_name in _DATABASE_PEERS:
            peer_kind = "database"
        elif peer_name in _EXTERNAL_PEERS:
            peer_kind = "external"
        else:
            peer_kind = "service"

    return EventClassification(
        event_type=event_type,
        severity=severity,
        exception_type=exception_type,
        category=category,
        is_request=is_request,
        status_code=status_code,
        duration_ms=duration_ms,
        peer_service=peer_service,
        peer_kind=peer_kind,
    )
