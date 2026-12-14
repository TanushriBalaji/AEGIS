"""PostgreSQL incident persistence primitives.

All mutations must run inside the caller's transaction. Signal IDs use a
transaction advisory lock for idempotency; incident creation uses PostgreSQL's
partial unique index as the active-key concurrency boundary.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
import math
import re
from typing import Any
from uuid import UUID

from sqlalchemy import func, literal_column, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.models.detection import (
    CorrelationConfidence,
    HistoryActorType,
    Incident,
    IncidentEvent,
    IncidentHistory,
    IncidentLink,
    IncidentSeverity,
    IncidentSignal,
    IncidentStatus,
    MAX_EVIDENCE_JSON_BYTES,
    MAX_RULE_JSON_BYTES,
)

_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
MAX_INCIDENT_EVIDENCE_BYTES = MAX_EVIDENCE_JSON_BYTES
_SEVERITY_RANK = {
    IncidentSeverity.SEV_1: 0,
    IncidentSeverity.SEV_2: 1,
    IncidentSeverity.SEV_3: 2,
    IncidentSeverity.SEV_4: 3,
    IncidentSeverity.INFORMATIONAL: 4,
}
_ACTIVE_INDEX_PREDICATE = text("status NOT IN ('RESOLVED', 'CLOSED')")


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _json_value(value: Any, *, depth: int = 0) -> tuple[Any, bool]:
    """Normalize JSON values and cap recursive shape before serialization."""
    if depth > 8:
        return "[depth limited]", True
    if value is None or isinstance(value, (bool, int)):
        return value, False
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("evidence numbers must be finite")
        return value, False
    if isinstance(value, Enum):
        return value.value, False
    if isinstance(value, UUID):
        return str(value), False
    if isinstance(value, datetime):
        return _utc(value).isoformat(), False
    if isinstance(value, str):
        if len(value) > 8192:
            return value[:8192], True
        return value, False
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        truncated = len(value) > 128
        for raw_key in sorted(value, key=lambda item: str(item))[:128]:
            key = str(raw_key)[:128]
            normalized, cut = _json_value(value[raw_key], depth=depth + 1)
            result[key] = normalized
            truncated = truncated or cut
        return result, truncated
    if isinstance(value, (list, tuple)):
        result = []
        truncated = len(value) > 256
        for item in value[:256]:
            normalized, cut = _json_value(item, depth=depth + 1)
            result.append(normalized)
            truncated = truncated or cut
        return result, truncated
    raise ValueError(f"unsupported evidence value type: {type(value).__name__}")


def _serialized(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(", ", ": "),
    ).encode("utf-8")


def bounded_json_object(value: Mapping[str, Any], *, max_bytes: int) -> tuple[dict[str, Any], bool]:
    """Return a deterministic JSON object under its UTF-8 byte cap.

    Oversized objects are reduced to a bounded `data` subset with an explicit
    truncation marker. The size uses JSONB-like spaced separators, conservatively
    matching PostgreSQL's `jsonb::text` check pattern.
    """
    if max_bytes < 64:
        raise ValueError("JSON byte cap must be at least 64 bytes")
    normalized, shape_truncated = _json_value(value)
    if not isinstance(normalized, dict):
        raise ValueError("JSON payload root must be an object")
    if shape_truncated:
        normalized["truncated"] = True
    if len(_serialized(normalized)) <= max_bytes:
        return normalized, shape_truncated

    selected: dict[str, Any] = {"truncated": True, "data": {}}
    for key in sorted(normalized):
        if key == "truncated":
            continue
        candidate_data = dict(selected["data"])
        candidate_data[key] = normalized[key]
        candidate = {"truncated": True, "data": candidate_data}
        if len(_serialized(candidate)) <= max_bytes:
            selected["data"] = candidate_data
            continue
        if isinstance(normalized[key], str):
            raw = normalized[key]
            low, high = 0, len(raw)
            best = ""
            while low <= high:
                mid = (low + high) // 2
                trial_data = dict(selected["data"])
                trial_data[key] = raw[:mid] + ("…" if mid < len(raw) else "")
                trial = {"truncated": True, "data": trial_data}
                if len(_serialized(trial)) <= max_bytes:
                    best = trial_data[key]
                    low = mid + 1
                else:
                    high = mid - 1
            if best:
                selected["data"] = {**selected["data"], key: best}
    if len(_serialized(selected)) > max_bytes:
        raise ValueError("JSON byte cap is too small for truncation metadata")
    return selected, True


@dataclass(frozen=True)
class IncidentSignalInput:
    signal_id: str
    incident_key: str
    rule_id: str
    primary_service: str
    title: str
    detection_source: str
    severity: IncidentSeverity
    severity_reason: Mapping[str, Any] = field(default_factory=dict)
    scope: str = "*"
    description: str = ""
    fingerprint: str | None = None
    affected_services: tuple[str, ...] = ()
    baseline_value: float | None = None
    observed_value: float | None = None
    anomaly_score: float | None = None
    evidence: Mapping[str, Any] = field(default_factory=dict)
    event_ids: tuple[UUID, ...] = ()
    is_test: bool = False

    def __post_init__(self) -> None:
        if not _HEX_64.fullmatch(self.signal_id):
            raise ValueError("signal_id must be a 64-character lowercase hex digest")
        if not _HEX_64.fullmatch(self.incident_key):
            raise ValueError("incident_key must be a 64-character lowercase hex digest")
        for name, value, limit in (
            ("rule_id", self.rule_id, 100),
            ("primary_service", self.primary_service, 100),
            ("title", self.title, 255),
            ("detection_source", self.detection_source, 100),
            ("scope", self.scope, 255),
            ("description", self.description, 512),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{name} must contain 1 to {limit} characters")
        if self.fingerprint is not None and len(self.fingerprint) > 64:
            raise ValueError("fingerprint cannot exceed 64 characters")
        if not isinstance(self.severity, IncidentSeverity):
            raise ValueError("severity must be an IncidentSeverity value")
        for name in ("baseline_value", "observed_value", "anomaly_score"):
            value = getattr(self, name)
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
            ):
                raise ValueError(f"{name} must be finite when provided")
        if len(self.affected_services) > 100 or any(
            not isinstance(service, str) or not service or len(service) > 100
            for service in self.affected_services
        ):
            raise ValueError("affected_services must contain at most 100 short service names")
        if any(not isinstance(event_id, UUID) for event_id in self.event_ids):
            raise ValueError("event_ids must contain UUID values")
        if not isinstance(self.evidence, Mapping) or not isinstance(self.severity_reason, Mapping):
            raise ValueError("evidence and severity_reason must be objects")


@dataclass(frozen=True)
class ApplySignalResult:
    incident_id: int
    signal_id: str
    created: bool
    updated: bool
    duplicate_signal: bool
    reopened: bool
    severity_changed: bool
    evidence_added: bool
    notification_required: bool
    event_count: int
    linked_event_count: int
    overflow_event_count: int
    truncated: bool


def make_incident_key(rule_id: str, primary_service: str, scope: str = "*", fingerprint: str | None = None) -> str:
    """Build a stable SHA-256 key from rule, service, scope, and fingerprint."""
    import hashlib

    parts = (rule_id, primary_service, scope, fingerprint or "")
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def should_notify(
    *,
    now: datetime,
    last_notified_at: datetime | None,
    material_change: bool,
    interval_seconds: int,
) -> bool:
    if interval_seconds < 0:
        raise ValueError("notification interval cannot be negative")
    if material_change or last_notified_at is None:
        return True
    return (_utc(now) - _utc(last_notified_at)).total_seconds() >= interval_seconds


def _append_history(
    db: Session,
    *,
    incident_id: int,
    action: str,
    from_state: IncidentStatus | None,
    to_state: IncidentStatus | None,
    old_severity: IncidentSeverity | None,
    new_severity: IncidentSeverity | None,
    reason: str,
    details: Mapping[str, Any],
    now: datetime,
) -> None:
    bounded, _ = bounded_json_object(details, max_bytes=MAX_EVIDENCE_JSON_BYTES)
    db.add(
        IncidentHistory(
            incident_id=incident_id,
            actor_type=HistoryActorType.SYSTEM,
            actor_id=None,
            action=action,
            from_state=from_state,
            to_state=to_state,
            old_severity=old_severity,
            new_severity=new_severity,
            reason=reason[:1000],
            details=bounded,
            created_at=now,
        )
    )


def _lock_key(db: Session, key: str) -> None:
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(key, 0))))


def _find_active(db: Session, incident_key: str, *, lock: bool = True) -> Incident | None:
    statement = (
        select(Incident)
        .where(
            Incident.incident_key == incident_key,
            Incident.status.notin_((IncidentStatus.RESOLVED, IncidentStatus.CLOSED)),
        )
        .order_by(Incident.id.desc())
        .limit(1)
    )
    if lock:
        statement = statement.with_for_update()
    return db.scalar(statement)


def _merge_evidence(
    existing: Mapping[str, Any],
    incoming: Mapping[str, Any],
    *,
    max_bytes: int,
) -> tuple[dict[str, Any], bool]:
    merged = dict(existing)
    merged.update(incoming)
    bounded, truncated = bounded_json_object(merged, max_bytes=max_bytes)
    return bounded, truncated


def _link_events(
    db: Session,
    incident: Incident,
    event_ids: Sequence[UUID],
    *,
    max_linked_events: int,
    now: datetime,
) -> tuple[int, int, int]:
    unique_ids = tuple(dict.fromkeys(event_ids))
    if not unique_ids:
        return 0, 0, 0
    existing_ids = set(
        db.scalars(
            select(IncidentEvent.event_id).where(
                IncidentEvent.incident_id == incident.id,
                IncidentEvent.event_id.in_(unique_ids),
            )
        )
    )
    new_ids = tuple(event_id for event_id in unique_ids if event_id not in existing_ids)
    if not new_ids:
        return 0, 0, 0
    linked_now = db.scalar(
        select(func.count()).select_from(IncidentEvent).where(IncidentEvent.incident_id == incident.id)
    ) or 0
    available = max(0, max_linked_events - int(linked_now))
    to_link = new_ids[:available]
    linked_count = 0
    if to_link:
        result = db.execute(
            pg_insert(IncidentEvent)
            .values([{"incident_id": incident.id, "event_id": event_id, "linked_at": now} for event_id in to_link])
            .on_conflict_do_nothing(index_elements=[IncidentEvent.incident_id, IncidentEvent.event_id])
            .returning(IncidentEvent.event_id)
        )
        linked_count = len(result.scalars().all())
    overflow = len(new_ids) - linked_count
    incident.event_count += len(new_ids)
    incident.linked_event_overflow_count += overflow
    if overflow:
        incident.truncated = True
    return len(new_ids), linked_count, overflow


def _new_incident_values(signal: IncidentSignalInput, now: datetime, previous_id: int | None) -> dict[str, Any]:
    evidence, evidence_truncated = bounded_json_object(
        signal.evidence,
        max_bytes=MAX_EVIDENCE_JSON_BYTES,
    )
    severity_reason, _ = bounded_json_object(signal.severity_reason, max_bytes=MAX_RULE_JSON_BYTES)
    return {
        "incident_key": signal.incident_key,
        "rule_id": signal.rule_id,
        "primary_service": signal.primary_service,
        "scope": signal.scope,
        "title": signal.title,
        "description": signal.description,
        "detection_source": signal.detection_source,
        "fingerprint": signal.fingerprint,
        "affected_services": list(dict.fromkeys(signal.affected_services or (signal.primary_service,))),
        "baseline_value": signal.baseline_value,
        "observed_value": signal.observed_value,
        "anomaly_score": signal.anomaly_score,
        "evidence": evidence,
        "status": IncidentStatus.DETECTED,
        "severity": signal.severity,
        "severity_reason": severity_reason,
        "is_test": signal.is_test,
        "previous_incident_id": previous_id,
        "event_count": 0,
        "linked_event_overflow_count": 0,
        "truncated": evidence_truncated,
        "occurrence_count": 1,
        "schema_version": 1,
        "detected_at": now,
        "first_seen_at": now,
        "last_seen_at": now,
        "created_at": now,
        "updated_at": now,
        "last_notified_at": now,
    }


def _upsert_active_incident(
    db: Session,
    signal: IncidentSignalInput,
    *,
    now: datetime,
    previous_id: int | None,
) -> tuple[Incident, bool]:
    statement = (
        pg_insert(Incident)
        .values(**_new_incident_values(signal, now, previous_id))
        .on_conflict_do_update(
            index_elements=[Incident.incident_key],
            index_where=_ACTIVE_INDEX_PREDICATE,
            set_={
                "last_seen_at": now,
                "occurrence_count": Incident.occurrence_count + 1,
                "updated_at": now,
            },
        )
        .returning(Incident.id, literal_column("(xmax = 0)").label("was_inserted"))
    )
    incident_id, inserted = db.execute(statement).one()
    incident = db.scalar(select(Incident).where(Incident.id == incident_id).with_for_update())
    if incident is None:
        raise RuntimeError("incident upsert returned a missing row")
    return incident, bool(inserted)


def apply_signal_in_transaction(
    db: Session,
    signal: IncidentSignalInput,
    *,
    now: datetime,
    reopen_window_seconds: int,
    max_linked_events: int,
    max_evidence_bytes: int = MAX_INCIDENT_EVIDENCE_BYTES,
    notify_interval_seconds: int = 300,
) -> ApplySignalResult:
    """Idempotently apply one signal and its side effects in the current transaction."""
    if db.bind is None or db.bind.dialect.name != "postgresql":
        raise NotImplementedError("incident persistence requires PostgreSQL")
    if reopen_window_seconds < 0 or max_linked_events < 0 or notify_interval_seconds < 0:
        raise ValueError("incident limits cannot be negative")
    if not 64 <= max_evidence_bytes <= MAX_INCIDENT_EVIDENCE_BYTES:
        raise ValueError("max_evidence_bytes must be between 64 and the schema byte cap")
    now = _utc(now)

    # This lock makes the signal idempotency check and all resulting effects one
    # atomic operation, even when several consumer threads receive it together.
    _lock_key(db, f"aegis-signal:{signal.signal_id}")
    previously_applied = db.get(IncidentSignal, signal.signal_id)
    if previously_applied is not None:
        existing = db.get(Incident, previously_applied.incident_id)
        if existing is None:
            raise RuntimeError("incident signal points to a missing incident")
        return ApplySignalResult(
            existing.id,
            signal.signal_id,
            False,
            False,
            True,
            False,
            False,
            False,
            False,
            existing.event_count,
            0,
            0,
            existing.truncated,
        )

    # Row locks serialize updates and recurrence. Concurrent creation is left to
    # the partial-index ON CONFLICT path below, so the index itself arbitrates.
    incident = _find_active(db, signal.incident_key)
    created = False
    upsert_conflict = False
    reopened = False
    was_reopened_state: IncidentStatus | None = None
    previous_id: int | None = None

    if incident is None:
        last = db.scalar(
            select(Incident)
            .where(Incident.incident_key == signal.incident_key)
            .order_by(Incident.id.desc())
            .limit(1)
            .with_for_update()
        )
        reopen_candidate = (
            last is not None
            and last.status is IncidentStatus.RESOLVED
            and last.resolved_at is not None
            and 0 <= (now - _utc(last.resolved_at)).total_seconds() <= reopen_window_seconds
        )
        if reopen_candidate and last is not None:
            was_reopened_state = last.status
            changed_id = db.scalar(
                update(Incident)
                .where(Incident.id == last.id, Incident.status == IncidentStatus.RESOLVED)
                .values(
                    status=IncidentStatus.DETECTED,
                    resolved_at=None,
                    last_seen_at=now,
                    occurrence_count=Incident.occurrence_count + 1,
                    updated_at=now,
                )
                .returning(Incident.id)
            )
            if changed_id is not None:
                incident = db.scalar(select(Incident).where(Incident.id == changed_id).with_for_update())
                reopened = incident is not None
        if incident is None:
            previous_id = last.id if last is not None else None
            incident, created = _upsert_active_incident(db, signal, now=now, previous_id=previous_id)
            upsert_conflict = not created

    if incident is None:
        raise RuntimeError("incident creation did not produce an active incident")

    old_state = was_reopened_state or incident.status
    old_severity = incident.severity
    if not created and not reopened and not upsert_conflict:
        incident.occurrence_count += 1
        incident.last_seen_at = max(_utc(incident.last_seen_at), now)
        incident.updated_at = now

    bounded_incoming, incoming_truncated = bounded_json_object(signal.evidence, max_bytes=max_evidence_bytes)
    merged_evidence, evidence_truncated = _merge_evidence(
        incident.evidence or {}, bounded_incoming, max_bytes=max_evidence_bytes
    )
    evidence_added = merged_evidence != (incident.evidence or {})
    incident.evidence = merged_evidence
    incident.truncated = incident.truncated or incoming_truncated or evidence_truncated

    current_services = list(incident.affected_services or [])
    incoming_services = list(signal.affected_services or (signal.primary_service,))
    merged_services = list(dict.fromkeys(current_services + incoming_services))[:100]
    services_added = merged_services != current_services
    incident.affected_services = merged_services
    if incident.fingerprint is None:
        incident.fingerprint = signal.fingerprint
    incident.baseline_value = signal.baseline_value if signal.baseline_value is not None else incident.baseline_value
    incident.observed_value = signal.observed_value if signal.observed_value is not None else incident.observed_value
    incident.anomaly_score = signal.anomaly_score if signal.anomaly_score is not None else incident.anomaly_score

    severity_changed = signal.severity is not incident.severity
    if severity_changed:
        previous_severity = incident.severity
        incident.severity = signal.severity
        bounded_reason, reason_truncated = bounded_json_object(
            signal.severity_reason,
            max_bytes=MAX_RULE_JSON_BYTES,
        )
        incident.severity_reason = bounded_reason
        incident.truncated = incident.truncated or reason_truncated
        _append_history(
            db,
            incident_id=incident.id,
            action="severity_changed",
            from_state=incident.status,
            to_state=incident.status,
            old_severity=previous_severity,
            new_severity=incident.severity,
            reason="severity changed according to the numeric severity policy decision",
            details={
                "severity_reason": bounded_reason,
                "signal_id": signal.signal_id,
                "direction": (
                    "escalated"
                    if _SEVERITY_RANK[incident.severity] < _SEVERITY_RANK[previous_severity]
                    else "downgraded"
                ),
            },
            now=now,
        )

    db.add(IncidentSignal(signal_id=signal.signal_id, incident_id=incident.id, applied_at=now))
    event_count, linked_count, overflow_count = _link_events(
        db,
        incident,
        signal.event_ids,
        max_linked_events=max_linked_events,
        now=now,
    )

    if created:
        action = "created_after_recurrence" if previous_id is not None else "created"
        _append_history(
            db,
            incident_id=incident.id,
            action=action,
            from_state=None,
            to_state=IncidentStatus.DETECTED,
            old_severity=None,
            new_severity=incident.severity,
            reason="incident created from a new detection signal",
            details={
                "signal_id": signal.signal_id,
                "previous_incident_id": previous_id,
                "match": "no active incident with this incident_key",
            },
            now=now,
        )
    else:
        if reopened:
            _append_history(
                db,
                incident_id=incident.id,
                action="auto_reopened",
                from_state=IncidentStatus.RESOLVED,
                to_state=IncidentStatus.DETECTED,
                old_severity=old_severity,
                new_severity=incident.severity,
                reason="same incident key recurred within the reopen window",
                details={"signal_id": signal.signal_id, "incident_key_match": True},
                now=now,
            )
        _append_history(
            db,
            incident_id=incident.id,
            action="signal_joined",
            from_state=old_state,
            to_state=incident.status,
            old_severity=old_severity,
            new_severity=incident.severity,
            reason="signal matched the same deterministic incident key",
            details={
                "match": "incident_key",
                "incident_key": signal.incident_key,
                "signal_id": signal.signal_id,
                "reason": "the same rule/service/scope/fingerprint key was already active or reopened",
                "evidence_added": evidence_added,
                "event_count_added": event_count,
                "linked_event_count_added": linked_count,
                "overflow_event_count_added": overflow_count,
            },
            now=now,
        )

    material_change = created or reopened or severity_changed or evidence_added or services_added or event_count > 0
    notify = should_notify(
        now=now,
        last_notified_at=incident.last_notified_at,
        material_change=material_change,
        interval_seconds=notify_interval_seconds,
    )
    if notify:
        incident.last_notified_at = now
    db.flush()
    return ApplySignalResult(
        incident.id,
        signal.signal_id,
        created,
        not created,
        False,
        reopened,
        severity_changed,
        evidence_added or services_added,
        notify,
        event_count,
        linked_count,
        overflow_count,
        incident.truncated,
    )


def add_related_incident_link_in_transaction(
    db: Session,
    *,
    incident_id: int,
    related_incident_id: int,
    confidence: CorrelationConfidence,
    method: str,
    evidence: Mapping[str, Any],
    now: datetime,
) -> bool:
    """Idempotently store one directional related-incident link."""
    if incident_id == related_incident_id:
        raise ValueError("an incident cannot be linked to itself")
    if len(method) > 64 or not method:
        raise ValueError("method must contain 1 to 64 characters")
    bounded, truncated = bounded_json_object(evidence, max_bytes=MAX_EVIDENCE_JSON_BYTES)
    inserted_id = db.execute(
        pg_insert(IncidentLink)
        .values(
            incident_id=incident_id,
            related_incident_id=related_incident_id,
            confidence=confidence,
            method=method,
            evidence=bounded,
            created_at=_utc(now),
        )
        .on_conflict_do_nothing(index_elements=[IncidentLink.incident_id, IncidentLink.related_incident_id])
        .returning(IncidentLink.incident_id)
    ).scalar_one_or_none()
    inserted = inserted_id is not None
    if inserted:
        _append_history(
            db,
            incident_id=incident_id,
            action="related_incident_linked",
            from_state=None,
            to_state=None,
            old_severity=None,
            new_severity=None,
            reason="related incident evidence recorded",
            details={
                "related_incident_id": related_incident_id,
                "confidence": confidence.value,
                "method": method,
                "truncated": truncated,
            },
            now=_utc(now),
        )
    return inserted
