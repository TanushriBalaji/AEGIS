"""RBAC-protected incident, service, and detection-rule APIs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
import math
import re
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import cast, func, or_, select, Text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import rate_limit_user_mutation, require_role
from app.core.config import get_settings
from app.database.connection import get_db
from app.detection.rules import DetectorType as PureDetectorType, Rule as PureRule
from app.detection.severity import SeverityPolicy
from app.models.detection import (
    CorrelationConfidence,
    CriticalityTier,
    DetectionRule,
    DetectionRuleVersion,
    DetectionWorkerStatus,
    DetectorType,
    HistoryActorType,
    Incident,
    IncidentCorrelation,
    IncidentEvent,
    IncidentHistory,
    IncidentLink,
    IncidentSeverity,
    IncidentStatus,
    ServiceDependency,
    ServiceRegistry,
)
from app.models.telemetry_event import TelemetryEvent
from app.models.user import User
from app.processing.redaction import build_default_redactor
from app.streaming.incident_live import IncidentLiveStream

audit_logger = logging.getLogger("aegis.audit")
router = APIRouter()

PageSort = Literal["last_seen_at", "first_seen_at", "detected_at", "severity", "status", "service", "title"]
RulePageSort = Literal["rule_id", "name", "detector_type", "updated_at"]
_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
_RULE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_DROPPED_EVIDENCE_KEYS = frozenset(
    {"message", "raw_message", "stack_trace", "sanitized_stack_trace", "metadata", "headers", "token", "secret", "password"}
)


class IncidentView(BaseModel):
    id: int
    rule_id: str
    title: str
    description: str
    primary_service: str
    affected_services: list[str]
    status: IncidentStatus
    severity: IncidentSeverity
    severity_reason: dict[str, Any]
    evidence: dict[str, Any]
    fingerprint: str | None
    baseline_value: float | None
    observed_value: float | None
    anomaly_score: float | None
    is_test: bool
    assignee_id: int | None
    event_count: int
    occurrence_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    detected_at: datetime


class IncidentPage(BaseModel):
    items: list[IncidentView]
    page: int
    page_size: int
    total: int
    has_more: bool


class IncidentAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(default=None, min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def reason_must_not_be_blank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("reason must not be blank")
        return value.strip() if value else value


class AssignAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assignee_id: int = Field(gt=0)
    reason: str | None = Field(default=None, min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def reason_must_not_be_blank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("reason must not be blank")
        return value.strip() if value else value


class SeverityAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    severity: IncidentSeverity
    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def reason_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("reason must not be blank")
        return value.strip()


class ServiceTierPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    criticality_tier: CriticalityTier


class RuleWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=512)
    detector_type: DetectorType
    enabled: bool = True
    applicable_services: list[str] = Field(default_factory=lambda: ["*"], min_length=1, max_length=100)
    window_minutes: int = Field(gt=0, le=1440)
    params: dict[str, Any] = Field(default_factory=dict)
    severity_mapping: dict[str, Any] = Field(default_factory=dict)
    cooldown_seconds: int = Field(default=300, ge=0, le=86_400)
    recovery_params: dict[str, Any] = Field(default_factory=dict)


class RuleCreate(RuleWrite):
    pass


class RulePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=512)
    detector_type: DetectorType | None = None
    enabled: bool | None = None
    applicable_services: list[str] | None = Field(default=None, min_length=1, max_length=100)
    window_minutes: int | None = Field(default=None, gt=0, le=1440)
    params: dict[str, Any] | None = None
    severity_mapping: dict[str, Any] | None = None
    cooldown_seconds: int | None = Field(default=None, ge=0, le=86_400)
    recovery_params: dict[str, Any] | None = None

    @model_validator(mode="after")
    def require_patch_field(self) -> "RulePatch":
        if not self.model_fields_set:
            raise ValueError("at least one mutable field is required")
        return self


def _safe_json(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:512]
    if isinstance(value, list):
        return [_safe_json(item, depth=depth + 1) for item in value[:50]]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in list(value.items())[:50]:
            normalized = str(key).lower()
            if normalized in _DROPPED_EVIDENCE_KEYS or any(part in normalized for part in ("secret", "token", "password")):
                continue
            cleaned[str(key)[:100]] = _safe_json(item, depth=depth + 1)
        return cleaned
    return str(value)[:512]


def _incident_view(row: Incident) -> IncidentView:
    return IncidentView(
        id=row.id,
        rule_id=row.rule_id,
        title=row.title,
        description=row.description,
        primary_service=row.primary_service,
        affected_services=list(row.affected_services or []),
        status=row.status,
        severity=row.severity,
        severity_reason=_safe_json(row.severity_reason or {}),
        evidence=_safe_json(row.evidence or {}),
        fingerprint=row.fingerprint,
        baseline_value=row.baseline_value,
        observed_value=row.observed_value,
        anomaly_score=row.anomaly_score,
        is_test=row.is_test,
        assignee_id=row.assignee_id,
        event_count=row.event_count,
        occurrence_count=row.occurrence_count,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        resolved_at=row.resolved_at,
        detected_at=row.detected_at,
    )


def _page_payload(items: list[Any], *, page: int, page_size: int, total: int) -> dict[str, Any]:
    return {
        "items": items,
        "page": page,
        "page_size": page_size,
        "total": total,
        "has_more": page * page_size < total,
    }


def _incident_summary(incident: Incident, action: str) -> dict[str, Any]:
    return {
        "incident_id": incident.id,
        "incident_key": incident.incident_key,
        "service": incident.primary_service,
        "rule_id": incident.rule_id,
        "status": incident.status.value,
        "severity": incident.severity.value,
        "action": action,
        "last_seen_at": incident.last_seen_at.isoformat(),
    }


async def _publish_live(request: Request, incident: Incident, action: str) -> None:
    stream = getattr(request.app.state, "incident_live_stream", None)
    if isinstance(stream, IncidentLiveStream):
        await stream.publish_summary(_incident_summary(incident, action))


def _event_excerpt(message: str) -> str:
    redactor = build_default_redactor()
    return str(redactor.redact_text(message[:2048]).value)[:500]


def _rule_json_size(value: dict[str, Any], label: str) -> None:
    try:
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"{label} must contain JSON values only") from exc
    if len(encoded) > 16_384:
        raise HTTPException(status_code=422, detail=f"{label} exceeds the 16384-byte limit")


def _finite_number(value: Any, name: str, *, optional: bool = False) -> float | None:
    if value is None and optional:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise HTTPException(status_code=422, detail=f"{name} must be a finite nonnegative number")
    return float(value)


def _integer(value: Any, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise HTTPException(status_code=422, detail=f"{name} must be an integer >= {minimum}")
    return value


def _validate_rule_payload(rule: RuleWrite, *, version: int) -> None:
    if not _RULE_RE.fullmatch(rule.rule_id):
        raise HTTPException(status_code=422, detail="rule_id is invalid")
    if not rule.applicable_services or any(
        service != "*" and not _SERVICE_RE.fullmatch(service) for service in rule.applicable_services
    ):
        raise HTTPException(status_code=422, detail="applicable_services contains an invalid service name")
    if len(set(rule.applicable_services)) != len(rule.applicable_services):
        raise HTTPException(status_code=422, detail="applicable_services must not contain duplicates")
    allowed_params = {
        "threshold", "min_requests", "consecutive_windows", "recovery_threshold",
        "recovery_consecutive", "recovery_window_seconds", "min_history_windows", "required_evidence",
        "percentile", "absolute_floor_ms", "baseline_floor_ms", "ratio_threshold", "recovery_ratio",
        "recovery_floor_ms", "stale_multiplier",
    }
    if set(rule.params) - allowed_params:
        raise HTTPException(status_code=422, detail="params contains fields unsupported by the detector schema")
    common_params = {
        "threshold", "min_requests", "consecutive_windows", "recovery_threshold",
        "recovery_consecutive", "recovery_window_seconds", "min_history_windows", "required_evidence",
    }
    extras_by_detector = {
        DetectorType.LATENCY_DEGRADATION: {
            "percentile", "absolute_floor_ms", "baseline_floor_ms", "ratio_threshold", "recovery_ratio", "recovery_floor_ms",
        },
        DetectorType.SERVICE_UNAVAILABLE: {"stale_multiplier"},
    }
    if set(rule.params) - common_params - extras_by_detector.get(rule.detector_type, set()):
        raise HTTPException(status_code=422, detail="params contains fields unsupported by this detector")
    allowed_recovery = {"threshold", "consecutive", "window_seconds"}
    if set(rule.recovery_params) - allowed_recovery:
        raise HTTPException(status_code=422, detail="recovery_params contains unsupported fields")
    allowed_severity = set(SeverityPolicy.__dataclass_fields__)
    if set(rule.severity_mapping) - allowed_severity:
        raise HTTPException(status_code=422, detail="severity_mapping contains unsupported fields")
    _rule_json_size(rule.params, "params")
    _rule_json_size(rule.recovery_params, "recovery_params")
    _rule_json_size(rule.severity_mapping, "severity_mapping")

    params = rule.params
    recovery = rule.recovery_params
    threshold = _finite_number(params.get("threshold", 1.0), "params.threshold")
    min_requests = _integer(params.get("min_requests", 0), "params.min_requests")
    consecutive = _integer(params.get("consecutive_windows", 1), "params.consecutive_windows", minimum=1)
    recovery_threshold = _finite_number(
        recovery.get("threshold", params.get("recovery_threshold")), "recovery threshold", optional=True
    )
    recovery_consecutive = _integer(
        recovery.get("consecutive", params.get("recovery_consecutive", 2)), "recovery consecutive", minimum=1
    )
    recovery_window = _integer(
        recovery.get("window_seconds", params.get("recovery_window_seconds", 0)), "recovery window"
    )
    history = _integer(params.get("min_history_windows", 0), "params.min_history_windows")
    required = params.get("required_evidence", [])
    if not isinstance(required, (list, tuple)) or len(required) > 32 or any(
        not isinstance(item, str) or not item or len(item) > 100 for item in required
    ):
        raise HTTPException(status_code=422, detail="params.required_evidence is invalid")
    if "percentile" in params and str(params["percentile"]).lower() not in {"p95", "p99"}:
        raise HTTPException(status_code=422, detail="params.percentile must be p95 or p99")
    if rule.detector_type in {DetectorType.ERROR_RATE_SPIKE, DetectorType.HTTP_5XX_SPIKE}:
        if threshold is not None and threshold > 1 or recovery_threshold is not None and recovery_threshold > 1:
            raise HTTPException(status_code=422, detail="rate detector thresholds must be in [0, 1]")
    for key in ("absolute_floor_ms", "baseline_floor_ms", "ratio_threshold", "recovery_ratio", "recovery_floor_ms", "stale_multiplier"):
        if key in params:
            _finite_number(params[key], f"params.{key}")
    try:
        SeverityPolicy(**rule.severity_mapping)
        PureRule(
            rule_id=rule.rule_id,
            name=rule.name,
            detector_type=PureDetectorType(rule.detector_type.value),
            window_minutes=rule.window_minutes,
            threshold=threshold if threshold is not None else 1.0,
            min_requests=min_requests,
            consecutive_windows=consecutive,
            cooldown_seconds=rule.cooldown_seconds,
            recovery_threshold=recovery_threshold,
            recovery_consecutive=recovery_consecutive,
            recovery_window_seconds=recovery_window,
            min_history_windows=history,
            params=params,
            required_evidence=tuple(required),
            version=version,
        )
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="rule configuration is invalid") from exc


def _rule_snapshot(row: DetectionRule) -> dict[str, Any]:
    return {
        "rule_id": row.rule_id,
        "name": row.name,
        "description": row.description,
        "detector_type": row.detector_type.value,
        "enabled": row.enabled,
        "applicable_services": list(row.applicable_services or []),
        "window_minutes": row.window_minutes,
        "params": row.params or {},
        "severity_mapping": row.severity_mapping or {},
        "cooldown_seconds": row.cooldown_seconds,
        "recovery_params": row.recovery_params or {},
        "version": row.version,
        "updated_by": row.updated_by,
    }


def _rule_view(row: DetectionRule) -> dict[str, Any]:
    return {**_rule_snapshot(row), "created_at": row.created_at, "updated_at": row.updated_at, "created_by": row.created_by}


def _service_health(db: Session, service: ServiceRegistry) -> dict[str, Any]:
    cfg = get_settings()
    is_heartbeat = service.expects_heartbeat
    event_type = "service.heartbeat" if is_heartbeat else None
    latest_stmt = select(func.max(TelemetryEvent.timestamp)).where(TelemetryEvent.service_name == service.service_name)
    if event_type is not None:
        latest_stmt = latest_stmt.where(TelemetryEvent.event_type == event_type)
    last_data = db.scalar(latest_stmt)
    now = datetime.now(timezone.utc)
    stale_seconds = max(60, service.heartbeat_interval_seconds * 3) if is_heartbeat else 300
    is_stale = last_data is None or (now - (last_data.replace(tzinfo=timezone.utc) if last_data.tzinfo is None else last_data)).total_seconds() > stale_seconds
    if is_stale:
        health = "unknown"
    else:
        active = db.scalars(
            select(Incident.severity).where(
                Incident.primary_service == service.service_name,
                Incident.is_test.is_(False),
                Incident.status.not_in([IncidentStatus.RESOLVED, IncidentStatus.CLOSED]),
            )
        ).all()
        if any(item in {IncidentSeverity.SEV_1, IncidentSeverity.SEV_2} for item in active):
            health = "unhealthy"
        elif active:
            health = "degraded"
        else:
            health = "healthy"
    return {
        "service_name": service.service_name,
        "health": health,
        "criticality_tier": service.criticality_tier.value,
        "expects_heartbeat": service.expects_heartbeat,
        "last_telemetry_at": last_data,
        "stale_after_seconds": stale_seconds,
    }


def _get_incident(db: Session, incident_id: int, *, lock: bool = False) -> Incident:
    statement = select(Incident).where(Incident.id == incident_id)
    if lock:
        statement = statement.with_for_update()
    incident = db.scalar(statement)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _history(
    incident: Incident,
    *,
    actor: User,
    action: str,
    reason: str,
    old_severity: IncidentSeverity | None = None,
    new_severity: IncidentSeverity | None = None,
    details: dict[str, Any] | None = None,
) -> IncidentHistory:
    return IncidentHistory(
        incident_id=incident.id,
        actor_type=HistoryActorType.USER,
        actor_id=actor.id,
        action=action,
        from_state=incident.status,
        to_state=incident.status,
        old_severity=old_severity,
        new_severity=new_severity,
        reason=reason,
        details=details or {},
        created_at=datetime.now(timezone.utc),
    )


def _utc_datetime(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _include_test_filter(statement: Any, include_test: bool) -> Any:
    return statement if include_test else statement.where(Incident.is_test.is_(False))


# Static incident routes are registered before /incidents/{incident_id}.
@router.get("/api/v1/incidents/statistics", dependencies=[Depends(require_role("analyst"))])
def incident_statistics(
    db: Annotated[Session, Depends(get_db)],
    include_test: bool = False,
) -> dict[str, Any]:
    base = select(Incident).where(Incident.status.not_in([IncidentStatus.RESOLVED, IncidentStatus.CLOSED]))
    if not include_test:
        base = base.where(Incident.is_test.is_(False))
    active_rows = db.scalars(base).all()
    active_by_severity: dict[str, int] = {}
    active_by_service: dict[str, int] = {}
    for incident in active_rows:
        active_by_severity[incident.severity.value] = active_by_severity.get(incident.severity.value, 0) + 1
        active_by_service[incident.primary_service] = active_by_service.get(incident.primary_service, 0) + 1

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=30)
    resolved_statement = select(Incident).where(Incident.resolved_at >= cutoff, Incident.resolved_at.is_not(None))
    if not include_test:
        resolved_statement = resolved_statement.where(Incident.is_test.is_(False))
    resolved = db.scalars(resolved_statement.order_by(Incident.resolved_at.desc()).limit(5000)).all()
    resolved_by_day: dict[str, int] = {}
    for incident in resolved:
        day = incident.resolved_at.date().isoformat()
        resolved_by_day[day] = resolved_by_day.get(day, 0) + 1

    ack_query = (
        select(IncidentHistory.incident_id, IncidentHistory.created_at, Incident.detected_at)
        .join(Incident, Incident.id == IncidentHistory.incident_id)
        .where(
            IncidentHistory.action.in_(["acknowledged", "assigned"]),
            IncidentHistory.created_at >= cutoff,
        )
        .order_by(IncidentHistory.created_at)
        .limit(5000)
    )
    if not include_test:
        ack_query = ack_query.where(Incident.is_test.is_(False))
    ack_durations: dict[int, float] = {}
    for incident_id, created_at, detected_at in db.execute(ack_query):
        ack_durations.setdefault(incident_id, max(0.0, (created_at - detected_at).total_seconds()))
    mttr = [max(0.0, (row.resolved_at - row.detected_at).total_seconds()) for row in resolved if row.detected_at]
    return {
        "active_by_severity": active_by_severity,
        "active_by_service": [{"service": name, "count": count} for name, count in sorted(active_by_service.items())[:200]],
        "resolved_over_time": [{"date": day, "count": count} for day, count in sorted(resolved_by_day.items())],
        "mtta_seconds": sum(ack_durations.values()) / len(ack_durations) if ack_durations else None,
        "mttr_seconds": sum(mttr) / len(mttr) if mttr else None,
        "window_days": 30,
    }


@router.get("/api/v1/incidents", response_model=IncidentPage, dependencies=[Depends(require_role("analyst"))])
def list_incidents(
    db: Annotated[Session, Depends(get_db)],
    start: datetime | None = None,
    end: datetime | None = None,
    service: str | None = Query(default=None, min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9._-]{0,99}$"),
    severity: IncidentSeverity | None = None,
    incident_status: Annotated[IncidentStatus | None, Query(alias="status")] = None,
    search: str | None = Query(default=None, max_length=200),
    include_test: bool = False,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    sort_by: PageSort = "last_seen_at",
    sort_order: Literal["asc", "desc"] = "desc",
) -> IncidentPage:
    if start is not None and end is not None and start > end:
        raise HTTPException(status_code=422, detail="start must not be after end")
    statement = select(Incident)
    if not include_test:
        statement = statement.where(Incident.is_test.is_(False))
    if start is not None:
        statement = statement.where(Incident.first_seen_at >= start)
    if end is not None:
        statement = statement.where(Incident.first_seen_at <= end)
    if service is not None:
        statement = statement.where(
            or_(Incident.primary_service == service, cast(Incident.affected_services, Text).like(f'%"{service}"%'))
        )
    if severity is not None:
        statement = statement.where(Incident.severity == severity)
    if incident_status is not None:
        statement = statement.where(Incident.status == incident_status)
    if search:
        needle = f"%{search.strip()}%"
        statement = statement.where(
            or_(Incident.title.ilike(needle), Incident.description.ilike(needle), Incident.primary_service.ilike(needle))
        )
    total = db.scalar(select(func.count()).select_from(statement.order_by(None).subquery())) or 0
    sort_columns = {
        "last_seen_at": Incident.last_seen_at,
        "first_seen_at": Incident.first_seen_at,
        "detected_at": Incident.detected_at,
        "severity": Incident.severity,
        "status": Incident.status,
        "service": Incident.primary_service,
        "title": Incident.title,
    }
    order_col = sort_columns[sort_by]
    order = order_col.asc() if sort_order == "asc" else order_col.desc()
    rows = db.scalars(
        statement.order_by(order, Incident.id.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return IncidentPage(**_page_payload([_incident_view(row) for row in rows], page=page, page_size=page_size, total=total))


@router.get("/api/v1/incidents/{incident_id}", response_model=IncidentView, dependencies=[Depends(require_role("analyst"))])
def get_incident(incident_id: int, db: Annotated[Session, Depends(get_db)]) -> IncidentView:
    return _incident_view(_get_incident(db, incident_id))


@router.get("/api/v1/incidents/{incident_id}/events", dependencies=[Depends(require_role("analyst"))])
def incident_events(
    incident_id: int,
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    _get_incident(db, incident_id)
    base = select(TelemetryEvent).join(IncidentEvent, IncidentEvent.event_id == TelemetryEvent.event_id).where(
        IncidentEvent.incident_id == incident_id
    )
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(TelemetryEvent.timestamp.desc(), TelemetryEvent.id.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    items = [
        {
            "event_id": str(row.event_id),
            "timestamp": row.timestamp,
            "service_name": row.service_name,
            "severity": row.severity,
            "event_type": row.event_type,
            "excerpt": _event_excerpt(row.message),
            "trace_id": row.trace_id,
            "fingerprint": row.fingerprint,
            "redaction_applied": row.redaction_applied,
        }
        for row in rows
    ]
    return _page_payload(items, page=page, page_size=page_size, total=total)


@router.get("/api/v1/incidents/{incident_id}/timeline", dependencies=[Depends(require_role("analyst"))])
def incident_timeline(
    incident_id: int,
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    _get_incident(db, incident_id)
    base = select(IncidentHistory).where(IncidentHistory.incident_id == incident_id)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(IncidentHistory.created_at.desc(), IncidentHistory.id.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    items = [
        {
            "id": row.id,
            "action": row.action,
            "actor_type": row.actor_type.value,
            "actor_id": row.actor_id,
            "from_state": row.from_state.value if row.from_state else None,
            "to_state": row.to_state.value if row.to_state else None,
            "old_severity": row.old_severity.value if row.old_severity else None,
            "new_severity": row.new_severity.value if row.new_severity else None,
            "reason": row.reason,
            "details": _safe_json(row.details or {}),
            "created_at": row.created_at,
        }
        for row in rows
    ]
    return _page_payload(items, page=page, page_size=page_size, total=total)


@router.get("/api/v1/incidents/{incident_id}/related", dependencies=[Depends(require_role("analyst"))])
def related_incidents(
    incident_id: int,
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    _get_incident(db, incident_id)
    base = select(IncidentLink).where(or_(IncidentLink.incident_id == incident_id, IncidentLink.related_incident_id == incident_id))
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(IncidentLink.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    items = []
    for link in rows:
        other_id = link.related_incident_id if link.incident_id == incident_id else link.incident_id
        other = db.get(Incident, other_id)
        if other is not None:
            items.append({
                "incident": _incident_view(other),
                "confidence": link.confidence.value,
                "method": link.method,
                "evidence": _safe_json(link.evidence or {}),
                "created_at": link.created_at,
            })
    return _page_payload(items, page=page, page_size=page_size, total=total)


async def _transition_endpoint(
    incident_id: int,
    target: IncidentStatus,
    request: Request,
    db: Session,
    user: User,
    body: IncidentAction,
    *,
    default_reason: str,
) -> IncidentView:
    incident = _get_incident(db, incident_id, lock=True)
    from app.incidents.lifecycle import ActorType, IncidentState, transition
    from app.detection.clock import FixedClock

    reason = body.reason or default_reason
    previous = incident.status
    try:
        result = transition(
            IncidentState(previous.value),
            IncidentState(target.value),
            actor_type=ActorType.USER,
            reason=reason,
            clock=FixedClock(datetime.now(timezone.utc)),
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail="Invalid incident state transition") from exc
    incident.status = IncidentStatus(result.state.value)
    now = result.history.changed_at
    incident.last_seen_at = max(_utc_datetime(incident.last_seen_at), now)
    incident.updated_at = now
    incident.last_notified_at = now
    incident.resolved_at = now if incident.status is IncidentStatus.RESOLVED else incident.resolved_at
    db.add(IncidentHistory(
        incident_id=incident.id, actor_type=HistoryActorType.USER, actor_id=user.id,
        action=result.history.action, from_state=previous, to_state=incident.status,
        reason=result.history.reason, details={"actor_type": "user"}, created_at=now,
    ))
    db.commit()
    db.refresh(incident)
    await _publish_live(request, incident, result.history.action)
    return _incident_view(incident)


@router.post("/api/v1/incidents/{incident_id}/acknowledge", response_model=IncidentView)
async def acknowledge_incident(
    incident_id: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(require_role("analyst"))],
    _limited: Annotated[User, Depends(rate_limit_user_mutation)],
    body: IncidentAction | None = None,
) -> IncidentView:
    return await _transition_endpoint(
        incident_id, IncidentStatus.ACKNOWLEDGED, request, db, user, body or IncidentAction(), default_reason="Acknowledged by analyst"
    )


@router.post("/api/v1/incidents/{incident_id}/resolve", response_model=IncidentView)
async def resolve_incident(
    incident_id: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(require_role("analyst"))],
    _limited: Annotated[User, Depends(rate_limit_user_mutation)],
    body: IncidentAction | None = None,
) -> IncidentView:
    return await _transition_endpoint(
        incident_id, IncidentStatus.RESOLVED, request, db, user, body or IncidentAction(), default_reason="Resolved by analyst"
    )


@router.post("/api/v1/incidents/{incident_id}/close", response_model=IncidentView)
async def close_incident(
    incident_id: int,
    request: Request,
    body: IncidentAction,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(require_role("admin"))],
    _limited: Annotated[User, Depends(rate_limit_user_mutation)],
) -> IncidentView:
    if not body.reason:
        raise HTTPException(status_code=422, detail="reason is required")
    return await _transition_endpoint(incident_id, IncidentStatus.CLOSED, request, db, user, body, default_reason="Closed by administrator")


@router.post("/api/v1/incidents/{incident_id}/assign", response_model=IncidentView)
async def assign_incident(
    incident_id: int,
    request: Request,
    body: AssignAction,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(require_role("analyst"))],
    _limited: Annotated[User, Depends(rate_limit_user_mutation)],
) -> IncidentView:
    assignee = db.get(User, body.assignee_id)
    if assignee is None or not assignee.is_active:
        raise HTTPException(status_code=422, detail="assignee must be an active user")
    incident = _get_incident(db, incident_id, lock=True)
    incident.assignee_id = assignee.id
    incident.updated_at = datetime.now(timezone.utc)
    db.add(_history(incident, actor=user, action="assigned", reason=body.reason or f"Assigned to user {assignee.id}", details={"assignee_id": assignee.id}))
    db.commit()
    db.refresh(incident)
    await _publish_live(request, incident, "assigned")
    return _incident_view(incident)


@router.post("/api/v1/incidents/{incident_id}/severity", response_model=IncidentView)
async def change_incident_severity(
    incident_id: int,
    request: Request,
    body: SeverityAction,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(require_role("admin"))],
    _limited: Annotated[User, Depends(rate_limit_user_mutation)],
) -> IncidentView:
    incident = _get_incident(db, incident_id, lock=True)
    old = incident.severity
    incident.severity = body.severity
    incident.severity_reason = {"manual": True, "reason": body.reason, "updated_by": user.id}
    incident.updated_at = datetime.now(timezone.utc)
    db.add(_history(incident, actor=user, action="severity_changed", reason=body.reason, old_severity=old, new_severity=body.severity, details={"manual": True}))
    db.commit()
    db.refresh(incident)
    await _publish_live(request, incident, "severity_changed")
    audit_logger.info("incident_severity_changed", extra={"audit_event": "incident_severity_changed", "user_id": user.id, "incident_id": incident.id, "old_severity": old.value, "new_severity": body.severity.value})
    return _incident_view(incident)


# Static service graph route precedes service-name parameter routes.
@router.get("/api/v1/services/dependencies", dependencies=[Depends(require_role("analyst"))])
def service_dependencies(
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    include_test: bool = False,
) -> dict[str, Any]:
    base = select(ServiceDependency)
    if not include_test:
        base = base.where(
            ~ServiceDependency.source_service.like("test-%"),
            ~ServiceDependency.source_service.like("e2e-%"),
            ~ServiceDependency.target_service.like("test-%"),
            ~ServiceDependency.target_service.like("e2e-%"),
        )
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(ServiceDependency.last_seen_at.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    items = [{
        "source_service": row.source_service,
        "target_service": row.target_service,
        "kind": row.kind.value,
        "directed": row.directed,
        "first_seen_at": row.first_seen_at,
        "last_seen_at": row.last_seen_at,
        "observation_count": row.observation_count,
        "evidence_type": row.evidence_type,
    } for row in rows]
    return _page_payload(items, page=page, page_size=page_size, total=total)


@router.get("/api/v1/services")
def list_services(
    db: Annotated[Session, Depends(get_db)],
    _user: Annotated[User, Depends(require_role("analyst"))],
    include_test: bool = False,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    sort_by: Literal["service_name", "last_seen_at", "criticality_tier"] = "service_name",
    sort_order: Literal["asc", "desc"] = "asc",
) -> dict[str, Any]:
    base = select(ServiceRegistry)
    if not include_test:
        base = base.where(ServiceRegistry.is_test.is_(False))
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    columns = {"service_name": ServiceRegistry.service_name, "last_seen_at": ServiceRegistry.last_seen_at, "criticality_tier": ServiceRegistry.criticality_tier}
    column = columns[sort_by]
    rows = db.scalars(base.order_by(column.asc() if sort_order == "asc" else column.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    items = [{
        "service_name": row.service_name,
        "criticality_tier": row.criticality_tier.value,
        "expects_heartbeat": row.expects_heartbeat,
        "heartbeat_interval_seconds": row.heartbeat_interval_seconds,
        "first_seen_at": row.first_seen_at,
        "last_seen_at": row.last_seen_at,
        "is_test": row.is_test,
    } for row in rows]
    return _page_payload(items, page=page, page_size=page_size, total=total)


@router.get("/api/v1/services/{service_name}/health", dependencies=[Depends(require_role("analyst"))])
def service_health(service_name: str, db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    if not _SERVICE_RE.fullmatch(service_name):
        raise HTTPException(status_code=404, detail="Service not found")
    service = db.get(ServiceRegistry, service_name)
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found")
    return _service_health(db, service)


@router.patch("/api/v1/services/{service_name}/tier")
def patch_service_tier(
    service_name: str,
    body: ServiceTierPatch,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(require_role("admin"))],
    _limited: Annotated[User, Depends(rate_limit_user_mutation)],
) -> dict[str, Any]:
    if not _SERVICE_RE.fullmatch(service_name):
        raise HTTPException(status_code=404, detail="Service not found")
    service = db.get(ServiceRegistry, service_name)
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found")
    old = service.criticality_tier
    service.criticality_tier = body.criticality_tier
    db.commit()
    audit_logger.info("service_tier_changed", extra={"audit_event": "service_tier_changed", "user_id": user.id, "service_name": service_name, "old_tier": old.value, "new_tier": body.criticality_tier.value})
    return {"service_name": service.service_name, "criticality_tier": service.criticality_tier.value}


# Detection status and rule collection endpoints precede /rules/{rule_id}.
@router.get("/api/v1/detection/status", dependencies=[Depends(require_role("analyst"))])
def detection_status(db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    row = db.get(DetectionWorkerStatus, "detection_worker")
    if row is None:
        return {"status": "unknown", "worker": None}
    age_seconds = None if row.last_tick_at is None else (
        datetime.now(timezone.utc) - _utc_datetime(row.last_tick_at)
    ).total_seconds()
    stale_after = max(120, get_settings().detection_eval_interval_seconds * 3)
    health = "unknown" if age_seconds is None else (
        "degraded" if row.last_error_class is not None or age_seconds > stale_after else "healthy"
    )
    return {"status": health, "worker": {
        "worker_name": row.worker_name,
        "last_tick_at": row.last_tick_at,
        "events_processed": row.events_processed,
        "signals_processed": row.signals_processed,
        "rejected_count": row.rejected_count,
        "evaluation_duration_ms": row.evaluation_duration_ms,
        "detection_latency_ms": row.detection_latency_ms,
        "incidents_created": row.incidents_created,
        "incidents_updated": row.incidents_updated,
        "duplicate_matches": row.duplicate_matches,
        "dlq_count": row.dlq_count,
        "last_error_class": row.last_error_class,
        "updated_at": row.updated_at,
    }}


@router.get("/api/v1/detection/rules", dependencies=[Depends(require_role("analyst"))])
def list_detection_rules(
    db: Annotated[Session, Depends(get_db)],
    enabled: bool | None = None,
    detector_type: DetectorType | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    sort_by: RulePageSort = "rule_id",
    sort_order: Literal["asc", "desc"] = "asc",
) -> dict[str, Any]:
    base = select(DetectionRule)
    if enabled is not None:
        base = base.where(DetectionRule.enabled.is_(enabled))
    if detector_type is not None:
        base = base.where(DetectionRule.detector_type == detector_type)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    columns = {"rule_id": DetectionRule.rule_id, "name": DetectionRule.name, "detector_type": DetectionRule.detector_type, "updated_at": DetectionRule.updated_at}
    column = columns[sort_by]
    rows = db.scalars(base.order_by(column.asc() if sort_order == "asc" else column.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    return _page_payload([_rule_view(row) for row in rows], page=page, page_size=page_size, total=total)


@router.post("/api/v1/detection/rules", status_code=status.HTTP_201_CREATED)
def create_detection_rule(
    body: RuleCreate,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(require_role("admin"))],
    _limited: Annotated[User, Depends(rate_limit_user_mutation)],
) -> dict[str, Any]:
    _validate_rule_payload(body, version=1)
    row = DetectionRule(**body.model_dump(), version=1, created_by=user.id, updated_by=user.id)
    db.add(row)
    try:
        db.flush()
        db.add(DetectionRuleVersion(rule_id=row.rule_id, version=1, snapshot=_rule_snapshot(row), updated_by=user.id))
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Rule ID already exists") from exc
    db.refresh(row)
    audit_logger.info("detection_rule_created", extra={"audit_event": "detection_rule_created", "user_id": user.id, "rule_id": row.rule_id, "version": row.version})
    return _rule_view(row)


@router.patch("/api/v1/detection/rules/{rule_id}")
def patch_detection_rule(
    rule_id: str,
    body: RulePatch,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(require_role("admin"))],
    _limited: Annotated[User, Depends(rate_limit_user_mutation)],
) -> dict[str, Any]:
    if not _RULE_RE.fullmatch(rule_id):
        raise HTTPException(status_code=404, detail="Rule not found")
    row = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == rule_id).with_for_update())
    if row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    merged = {
        "rule_id": row.rule_id,
        "name": row.name,
        "description": row.description,
        "detector_type": row.detector_type,
        "enabled": row.enabled,
        "applicable_services": row.applicable_services,
        "window_minutes": row.window_minutes,
        "params": row.params,
        "severity_mapping": row.severity_mapping,
        "cooldown_seconds": row.cooldown_seconds,
        "recovery_params": row.recovery_params,
    }
    merged.update(body.model_dump(exclude_unset=True))
    if any(value is None for value in body.model_dump(exclude_unset=True).values()):
        raise HTTPException(status_code=422, detail="mutable rule fields cannot be null")
    validated = RuleWrite.model_validate(merged)
    new_version = row.version + 1
    _validate_rule_payload(validated, version=new_version)
    for field in (
        "name", "description", "detector_type", "enabled", "applicable_services", "window_minutes",
        "params", "severity_mapping", "cooldown_seconds", "recovery_params",
    ):
        setattr(row, field, getattr(validated, field))
    row.version = new_version
    row.updated_by = user.id
    row.updated_at = datetime.now(timezone.utc)
    db.flush()
    db.add(DetectionRuleVersion(rule_id=row.rule_id, version=row.version, snapshot=_rule_snapshot(row), updated_by=user.id))
    db.commit()
    db.refresh(row)
    audit_logger.info("detection_rule_updated", extra={"audit_event": "detection_rule_updated", "user_id": user.id, "rule_id": row.rule_id, "version": row.version})
    return _rule_view(row)

