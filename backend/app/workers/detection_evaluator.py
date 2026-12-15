"""Bounded database evaluator for closed detection windows."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import statistics
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, sessionmaker

from app.correlation import (
    CorrelationEvent,
    ObservedDependencyEdge,
    correlate_events,
)
from app.core.config import Settings, settings
from app.detection.clock import Clock, FixedClock
from app.detection.metrics import WindowMetrics, get_window
from app.detection.rules import (
    DEFAULT_RULES,
    DetectionSample,
    DetectorType as PureDetectorType,
    Rule,
    RuleState,
    evaluate_rule,
)
from app.detection.severity import (
    Criticality,
    EvidenceStrength,
    SeverityInputs,
    SeverityPolicy,
    evaluate_severity,
)
from app.incidents.repository import IncidentSignalInput, make_incident_key
from app.models.detection import (
    DetectionRule,
    DetectionRuleVersion,
    DetectionWorkerStatus,
    DetectorType as ModelDetectorType,
    Incident,
    IncidentHistory,
    IncidentSeverity,
    IncidentStatus,
    HistoryActorType,
    MetricBucket,
    MetricExceptionCount,
    ServiceDependency,
    ServiceRegistry,
)
from app.models.telemetry_event import TelemetryEvent


@dataclass(frozen=True)
class EvaluatorTick:
    signals: tuple[IncidentSignalInput, ...]
    events_processed: int
    evaluation_duration_ms: float
    recovery_summaries: tuple[dict[str, Any], ...] = ()


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _minute(value: datetime) -> datetime:
    value = _utc(value)
    return value.replace(second=0, microsecond=0)


def _snapshot(rule: Rule) -> dict[str, Any]:
    return {
        "rule_id": rule.rule_id,
        "name": rule.name,
        "detector_type": rule.detector_type.value,
        "window_minutes": rule.window_minutes,
        "threshold": rule.threshold,
        "min_requests": rule.min_requests,
        "consecutive_windows": rule.consecutive_windows,
        "cooldown_seconds": rule.cooldown_seconds,
        "recovery_threshold": rule.recovery_threshold,
        "recovery_consecutive": rule.recovery_consecutive,
        "recovery_window_seconds": rule.recovery_window_seconds,
        "min_history_windows": rule.min_history_windows,
        "params": dict(rule.params),
        "required_evidence": list(rule.required_evidence),
        "version": rule.version,
    }


def _default_row(rule: Rule) -> dict[str, Any]:
    params = dict(rule.params)
    params.update(
        {
            "threshold": rule.threshold,
            "min_requests": rule.min_requests,
            "consecutive_windows": rule.consecutive_windows,
            "recovery_threshold": rule.recovery_threshold,
            "recovery_consecutive": rule.recovery_consecutive,
            "recovery_window_seconds": rule.recovery_window_seconds,
            "min_history_windows": rule.min_history_windows,
            "required_evidence": list(rule.required_evidence),
        }
    )
    return {
        "rule_id": rule.rule_id,
        "name": rule.name,
        "description": f"Built-in {rule.name.lower()} detector.",
        "detector_type": ModelDetectorType(rule.detector_type.value),
        "enabled": True,
        "applicable_services": ["*"],
        "window_minutes": rule.window_minutes,
        "params": params,
        "severity_mapping": {},
        "cooldown_seconds": rule.cooldown_seconds,
        "recovery_params": {
            "threshold": rule.recovery_threshold,
            "consecutive": rule.recovery_consecutive,
            "window_seconds": rule.recovery_window_seconds,
        },
        "version": rule.version,
    }


def seed_missing_default_rules(db: Session) -> int:
    """Insert absent built-ins and initial versions; existing rows are immutable here."""
    inserted = 0
    for rule in DEFAULT_RULES:
        values = _default_row(rule)
        stmt = (
            pg_insert(DetectionRule)
            .values(**values)
            .on_conflict_do_nothing(index_elements=[DetectionRule.rule_id])
            .returning(DetectionRule.rule_id)
        )
        created_id = db.scalar(stmt)
        if created_id is None:
            continue
        db.add(
            DetectionRuleVersion(
                rule_id=created_id,
                version=rule.version,
                snapshot=_snapshot(rule),
                updated_by=None,
            )
        )
        inserted += 1
    return inserted


def _stored_rule(row: DetectionRule) -> Rule:
    params = dict(row.params or {})
    recovery = dict(row.recovery_params or {})
    return Rule(
        rule_id=row.rule_id,
        name=row.name,
        detector_type=PureDetectorType(row.detector_type.value),
        window_minutes=row.window_minutes,
        threshold=float(params.get("threshold", 1.0)),
        min_requests=int(params.get("min_requests", 0)),
        consecutive_windows=int(params.get("consecutive_windows", 1)),
        cooldown_seconds=row.cooldown_seconds,
        recovery_threshold=(
            float(recovery["threshold"])
            if recovery.get("threshold") is not None
            else (float(params["recovery_threshold"]) if params.get("recovery_threshold") is not None else None)
        ),
        recovery_consecutive=int(recovery.get("consecutive", params.get("recovery_consecutive", 2))),
        recovery_window_seconds=int(recovery.get("window_seconds", params.get("recovery_window_seconds", 0))),
        min_history_windows=int(params.get("min_history_windows", 0)),
        params=params,
        required_evidence=tuple(str(item) for item in params.get("required_evidence", ())),
        version=row.version,
    )


def _window_sample(
    db: Session,
    *,
    service: ServiceRegistry,
    rule: Rule,
    end: datetime,
    cfg: Settings,
) -> tuple[DetectionSample, WindowMetrics, float | None, tuple[UUID, ...]]:
    end = _minute(end)
    start = end - timedelta(minutes=rule.window_minutes)
    metrics = get_window(db, service.service_name, end, rule.window_minutes)
    exceptions: dict[str, int] = {}
    for fingerprint, count in db.execute(
        select(MetricExceptionCount.fingerprint, func.sum(MetricExceptionCount.count))
        .where(
            MetricExceptionCount.service_name == service.service_name,
            MetricExceptionCount.bucket_start >= start,
            MetricExceptionCount.bucket_start < end,
        )
        .group_by(MetricExceptionCount.fingerprint)
        .order_by(func.sum(MetricExceptionCount.count).desc(), MetricExceptionCount.fingerprint)
        .limit(cfg.detection_exception_top_k)
    ):
        exceptions[str(fingerprint)] = int(count or 0)

    latest_heartbeat = db.scalar(
        select(TelemetryEvent.timestamp)
        .where(
            TelemetryEvent.service_name == service.service_name,
            TelemetryEvent.event_type == "service.heartbeat",
            TelemetryEvent.timestamp < end,
        )
        .order_by(TelemetryEvent.timestamp.desc())
        .limit(1)
    )
    history_windows = int(
        db.scalar(
            select(func.count())
            .select_from(MetricBucket)
            .where(
                MetricBucket.service_name == service.service_name,
                MetricBucket.bucket_start < end,
                MetricBucket.bucket_start >= end - timedelta(minutes=min(60, cfg.detection_baseline_lookback_windows)),
                MetricBucket.event_count > 0,
            )
        )
        or 0
    )

    typed_rows = db.execute(
        select(TelemetryEvent.event_type, TelemetryEvent.event_metadata)
        .where(
            TelemetryEvent.service_name == service.service_name,
            TelemetryEvent.timestamp >= start,
            TelemetryEvent.timestamp < end,
            TelemetryEvent.event_type.in_(
                ("db.error", "database.error", "database.failure", "dependency.error", "dependency.timeout")
            ),
        )
        .order_by(TelemetryEvent.timestamp.desc())
        .limit(cfg.detection_max_correlation_events)
    ).all()
    db_failures = 0
    dependency_counts: dict[str, int] = {}
    for event_type, metadata in typed_rows:
        metadata = metadata if isinstance(metadata, dict) else {}
        if event_type in {"db.error", "database.error", "database.failure"}:
            db_failures += 1
        peer = metadata.get("peer_service")
        if event_type.startswith("dependency.") and isinstance(peer, str) and peer.strip():
            dependency_counts[peer[:100]] = dependency_counts.get(peer[:100], 0) + 1

    baseline_values: list[float] = []
    baseline_p95: float | None = None
    baseline_p99: float | None = None
    if rule.detector_type is PureDetectorType.LATENCY_DEGRADATION:
        capacity = max(1, min(cfg.detection_baseline_lookback_windows, 60 // rule.window_minutes))
        baseline_start = end - timedelta(minutes=capacity * rule.window_minutes)
        incidents = list(
            db.scalars(
                select(Incident)
                .where(
                    Incident.primary_service == service.service_name,
                    Incident.detected_at < end,
                    Incident.detected_at >= baseline_start,
                )
                .order_by(Incident.detected_at.desc())
                .limit(100)
            ).all()
        )
        incident_intervals = tuple(
            (item.detected_at, item.resolved_at or end) for item in incidents
        )
        for index in range(capacity, 0, -1):
            # Every baseline interval ends strictly before the observation.
            sample_end = end - timedelta(minutes=index * rule.window_minutes)
            sample_start = sample_end - timedelta(minutes=rule.window_minutes)
            if any(sample_start < right and sample_end > left for left, right in incident_intervals):
                continue
            baseline_window = get_window(db, service.service_name, sample_start, rule.window_minutes)
            if baseline_window.request_count < cfg.detection_min_requests_per_window:
                continue
            if baseline_window.p95_latency_ms is not None:
                baseline_values.append(baseline_window.p95_latency_ms)
        if len(baseline_values) >= cfg.detection_min_baseline_windows:
            # The current window is intentionally excluded; the median dampens
            # outliers and keeps one abnormal window from moving its own baseline.
            baseline_p95 = statistics.median(baseline_values)
            baseline_p99 = baseline_p95

    request_count = metrics.request_count
    sample = DetectionSample(
        service_name=service.service_name,
        window_end=end,
        event_count=metrics.event_count,
        request_count=request_count,
        error_rate=metrics.error_rate,
        http_5xx_rate=metrics.status_5xx_rate,
        p95_latency_ms=metrics.p95_latency_ms,
        p99_latency_ms=metrics.p99_latency_ms,
        baseline_p95_ms=baseline_p95,
        baseline_p99_ms=baseline_p99,
        exception_counts=exceptions,
        expects_heartbeat=service.expects_heartbeat,
        service_history_windows=history_windows,
        last_heartbeat_at=latest_heartbeat,
        heartbeat_interval_seconds=service.heartbeat_interval_seconds,
        database_failure_count=db_failures,
        dependency_failure_counts=dependency_counts,
        critical_event_count=metrics.critical_count,
    )
    event_ids = tuple(
        db.scalars(
            select(TelemetryEvent.event_id)
            .where(
                TelemetryEvent.service_name == service.service_name,
                TelemetryEvent.timestamp >= start,
                TelemetryEvent.timestamp < end,
            )
            .order_by(TelemetryEvent.timestamp.desc())
            .limit(cfg.detection_max_linked_events_per_incident)
        ).all()
    )
    return sample, metrics, baseline_p95, event_ids


def _correlation_context(
    db: Session,
    *,
    end: datetime,
    cfg: Settings,
) -> tuple[dict[str, tuple[tuple[str, ...], EvidenceStrength, tuple[str, ...]]], int]:
    start = end - timedelta(minutes=5)
    event_rows = db.execute(
        select(
            TelemetryEvent.event_id,
            TelemetryEvent.timestamp,
            TelemetryEvent.service_name,
            TelemetryEvent.fingerprint,
            TelemetryEvent.trace_id,
            TelemetryEvent.request_id,
            TelemetryEvent.correlation_id,
        )
        .where(
            TelemetryEvent.timestamp >= start,
            TelemetryEvent.timestamp < end,
            or_(
                TelemetryEvent.severity.in_(("ERROR", "CRITICAL")),
                TelemetryEvent.event_type.in_(
                    (
                        "unhandled_exception",
                        "db.error",
                        "database.error",
                        "database.failure",
                        "dependency.error",
                        "dependency.timeout",
                    )
                ),
            ),
        )
        .order_by(TelemetryEvent.timestamp.desc())
        .limit(cfg.detection_max_correlation_events)
    ).all()
    events = [
        CorrelationEvent(
            event_id=str(event.event_id),
            occurred_at=event.timestamp,
            service_name=event.service_name,
            fingerprint=event.fingerprint,
            trace_id=event.trace_id,
            request_id=event.request_id,
            correlation_id=event.correlation_id,
        )
        for event in event_rows
    ]
    edges = tuple(
        ObservedDependencyEdge(
            source_service=edge.source_service,
            target_service=edge.target_service,
            kind=edge.kind.value,
            directed=edge.directed,
        )
        for edge in db.scalars(select(ServiceDependency).limit(2_000)).all()
    )
    batch = correlate_events(events, observed_edges=edges, max_results=5_000)
    by_id = {event.event_id: event for event in events}
    context: dict[str, tuple[tuple[str, ...], EvidenceStrength, tuple[str, ...]]] = {}
    rank = {"NONE": -1, "WEAK": 0, "STRONG": 1, "DIRECT": 2}
    for result in batch.results:
        for related_id in result.related_event_ids:
            related = by_id.get(related_id)
            source = by_id.get(result.source_event_id)
            if source is None or related is None:
                continue
            for event_id in (result.source_event_id, related_id):
                services, strength, evidence = context.get(
                    event_id, ((), EvidenceStrength.NONE, ())
                )
                new_strength = EvidenceStrength(result.confidence.value)
                if rank[result.confidence.value] > rank[strength.value]:
                    strength = new_strength
                updated_services = (
                    tuple(sorted(set(services) | {source.service_name, related.service_name}))
                    if new_strength in {EvidenceStrength.DIRECT, EvidenceStrength.STRONG}
                    else services
                )
                context[event_id] = (
                    updated_services,
                    strength,
                    tuple(dict.fromkeys((*evidence, *result.evidence)))[:32],
                )
    return context, len(event_rows)


def _severity(
    sample: DetectionSample,
    *,
    rule: Rule,
    service: ServiceRegistry,
    baseline: float | None,
    evidence_strength: EvidenceStrength,
    affected_services: tuple[str, ...],
    duration_seconds: float,
    clock: Clock,
    mapping: dict[str, Any] | None = None,
) -> tuple[IncidentSeverity, dict[str, Any]]:
    criticality = Criticality(service.criticality_tier.value)
    ratio = (
        (sample.p95_latency_ms / baseline)
        if (baseline is not None and baseline > 0 and sample.p95_latency_ms is not None)
        else 0.0
    )
    inputs = SeverityInputs(
        error_rate=sample.error_rate or 0.0,
        http_5xx_rate=sample.http_5xx_rate or 0.0,
        duration_seconds=max(0.0, duration_seconds),
        affected_service_count=len(affected_services),
        critical_event_count=sample.critical_event_count,
        latency_ratio=ratio,
        service_criticality=criticality,
        dependency_impact=len(affected_services) > 1,
        evidence_strength=evidence_strength,
    )
    policy_fields = SeverityPolicy.__dataclass_fields__
    policy = SeverityPolicy(**{key: value for key, value in (mapping or {}).items() if key in policy_fields})
    decision = evaluate_severity(inputs, policy=policy, clock=clock)
    return IncidentSeverity(decision.severity.value), {
        "candidate": decision.candidate_severity.value,
        "reason_factors": list(decision.reason_factors),
        "evaluated_at": decision.evaluated_at.isoformat(),
    }


def _build_signal(
    *,
    rule: Rule,
    stored: DetectionRule,
    service: ServiceRegistry,
    sample: DetectionSample,
    observed: float | None,
    baseline: float | None,
    scope: str | None,
    event_ids: tuple[UUID, ...],
    correlation: dict[str, tuple[tuple[str, ...], EvidenceStrength, tuple[str, ...]]],
    detector_evidence: tuple[str, ...],
    end: datetime,
    duration_seconds: float = 0.0,
) -> IncidentSignalInput:
    correlated: list[tuple[str, EvidenceStrength, tuple[str, ...]]] = []
    for event_id in event_ids:
        info = correlation.get(str(event_id))
        if info is not None:
            correlated.append(info)
    strength = max(
        (item[1] for item in correlated),
        key=lambda value: {EvidenceStrength.NONE: 0, EvidenceStrength.WEAK: 1, EvidenceStrength.STRONG: 2, EvidenceStrength.DIRECT: 3}[value],
        default=EvidenceStrength.DIRECT,
    )
    strong_services = {service.service_name}
    correlation_evidence: list[str] = []
    for services, item_strength, evidence in correlated:
        correlation_evidence.extend(evidence)
        if item_strength in {EvidenceStrength.DIRECT, EvidenceStrength.STRONG}:
            strong_services.update(services)
    affected = tuple(sorted(strong_services))
    severity, reason = _severity(
        sample,
        rule=rule,
        service=service,
        baseline=baseline,
        evidence_strength=strength,
        affected_services=affected,
        duration_seconds=duration_seconds,
        clock=FixedClock(end),
        mapping=dict(stored.severity_mapping or {}),
    )
    scope_value = scope or "*"
    key = make_incident_key(rule.rule_id, service.service_name, scope_value, scope if rule.detector_type in {PureDetectorType.EXCEPTION_FREQUENCY, PureDetectorType.DEPENDENCY_DEGRADATION} else None)
    signal_seed = f"{key}\x1f{end.isoformat()}\x1f{rule.version}"
    signal_id = hashlib.sha256(signal_seed.encode("utf-8")).hexdigest()
    evidence_object: dict[str, Any] = {
        "window_start": (end - timedelta(minutes=rule.window_minutes)).isoformat(),
        "window_end": end.isoformat(),
        "observed": observed,
        "baseline": baseline,
        "reason": "detector_threshold_met",
        "detector_evidence": list(detector_evidence),
    }
    if correlation_evidence:
        evidence_object["correlation"] = {
            "strength": strength.value,
            "services": list(affected),
            "evidence": list(dict.fromkeys(correlation_evidence))[:32],
        }
    return IncidentSignalInput(
        signal_id=signal_id,
        incident_key=key,
        rule_id=rule.rule_id,
        primary_service=service.service_name,
        title=rule.name[:255],
        detection_source="detection_worker",
        severity=severity,
        severity_reason=reason,
        scope=scope_value,
        description=f"{rule.name} detected for {service.service_name}.",
        fingerprint=scope if rule.detector_type is PureDetectorType.EXCEPTION_FREQUENCY else None,
        affected_services=affected,
        baseline_value=baseline,
        observed_value=observed,
        anomaly_score=None,
        evidence=evidence_object,
        event_ids=event_ids,
        is_test=service.is_test,
    )


def _candidate_windows(rule: Rule, latest_end: datetime) -> tuple[datetime, ...]:
    # One signal is emitted per finalized, non-overlapping rule window. Recent
    # history is re-evaluated only to reconstruct the pure consecutive guard.
    return tuple(
        latest_end - timedelta(minutes=step * rule.window_minutes)
        for step in range(rule.consecutive_windows - 1, -1, -1)
    )


def _should_skip_inactive_service(
    service: ServiceRegistry,
    *,
    rule_id: str,
    applicable_services: list[str],
    target_end: datetime,
    active_incident_pairs: set[tuple[str, str]],
    cfg: Settings,
) -> bool:
    """Skip services with no recent telemetry on wildcard rules unless this rule has an active incident."""
    if (rule_id, service.service_name) in active_incident_pairs:
        return False
    if service.service_name in applicable_services:
        return False
    cutoff_seconds = (
        cfg.detection_inactive_test_service_cutoff_seconds
        if service.is_test
        else cfg.detection_inactive_service_cutoff_seconds
    )
    if cutoff_seconds <= 0:
        return False
    age_seconds = (target_end - _utc(service.last_seen_at)).total_seconds()
    return age_seconds > cutoff_seconds


def _evaluate_tick_sync(
    session_factory: sessionmaker[Session],
    *,
    clock: Clock,
    cfg: Settings,
) -> EvaluatorTick:
    from time import perf_counter

    started = perf_counter()
    now = _utc(clock.now())
    closed_end = _minute(now - timedelta(seconds=cfg.detection_window_grace_seconds))
    signals: list[IncidentSignalInput] = []
    events_processed = 0
    recovery_summaries: list[dict[str, Any]] = []
    with session_factory() as db:
        with db.begin():
            seed_missing_default_rules(db)
            last_tick = db.scalar(
                select(DetectionWorkerStatus.last_tick_at).where(
                    DetectionWorkerStatus.worker_name == "detection_worker"
                )
            )
            previous_end = (
                _minute(_utc(last_tick) - timedelta(seconds=cfg.detection_window_grace_seconds))
                if last_tick is not None
                else closed_end - timedelta(minutes=1)
            )
            missed_minutes = max(0, int((closed_end - previous_end).total_seconds() // 60))
            # Catch up recent closed windows after outages. Signals use stable
            # IDs, so a publish followed by a crash is safely replayed.
            catchup_minutes = min(missed_minutes, 15)
            catchup_start = closed_end - timedelta(minutes=catchup_minutes)
            target_ends = tuple(
                catchup_start + timedelta(minutes=step)
                for step in range(1, catchup_minutes + 1)
            )
            rows = list(
                db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True)).order_by(DetectionRule.rule_id).limit(500)).all()
            )
            services = list(
                db.scalars(select(ServiceRegistry).order_by(ServiceRegistry.service_name).limit(500)).all()
            )
            active_incident_pairs = {
                (str(r_id), str(svc))
                for r_id, svc in db.execute(
                    select(Incident.rule_id, Incident.primary_service)
                    .where(
                        Incident.status.not_in(
                            (IncidentStatus.RESOLVED, IncidentStatus.CLOSED)
                        )
                    )
                    .distinct()
                ).all()
            }
            for target_end in target_ends:
                correlation, count = _correlation_context(db, end=target_end, cfg=cfg)
                events_processed += count
                for stored in rows:
                    rule = _stored_rule(stored)
                    for service in services:
                        applicable = list(stored.applicable_services or ["*"])
                        if "*" not in applicable and service.service_name not in applicable:
                            continue
                        if _should_skip_inactive_service(
                            service,
                            rule_id=rule.rule_id,
                            applicable_services=applicable,
                            target_end=target_end,
                            active_incident_pairs=active_incident_pairs,
                            cfg=cfg,
                        ):
                            continue
                        windows = _candidate_windows(rule, target_end)
                        state = RuleState()
                        last_incident = db.scalar(
                            select(Incident)
                            .where(
                                Incident.rule_id == rule.rule_id,
                                Incident.primary_service == service.service_name,
                            )
                            .order_by(Incident.detected_at.desc())
                            .limit(1)
                        )
                        if last_incident is not None:
                            state = RuleState(
                                active=last_incident.status not in {IncidentStatus.RESOLVED, IncidentStatus.CLOSED},
                                last_triggered_at=last_incident.detected_at,
                            )
                        latest = None
                        latest_metrics = None
                        latest_baseline = None
                        latest_ids: tuple[UUID, ...] = ()
                        for window_end in windows:
                            sample, metrics, baseline, event_ids = _window_sample(
                                db, service=service, rule=rule, end=window_end, cfg=cfg
                            )
                            events_processed += metrics.event_count
                            latest = evaluate_rule(rule, sample, state, clock=FixedClock(window_end))
                            state = latest.state
                            latest_metrics = sample
                            latest_baseline = baseline
                            latest_ids = event_ids
                        if (
                            latest is not None
                            and (latest.triggered or latest.reason == "trigger_condition_persists")
                            and latest_metrics is not None
                        ):
                            active_incident = (
                                last_incident
                                if last_incident is not None
                                and last_incident.status not in {IncidentStatus.RESOLVED, IncidentStatus.CLOSED}
                                else None
                            )
                            incident_duration_seconds = (
                                max(0.0, (target_end - _utc(active_incident.first_seen_at)).total_seconds())
                                if active_incident is not None
                                else 0.0
                            )
                            signals.append(
                                _build_signal(
                                    rule=rule,
                                    stored=stored,
                                    service=service,
                                    sample=latest_metrics,
                                    observed=latest.observed,
                                    baseline=latest_baseline,
                                    scope=latest.scope,
                                    event_ids=latest_ids,
                                    correlation=correlation,
                                    detector_evidence=latest.evidence,
                                    end=target_end,
                                    duration_seconds=incident_duration_seconds,
                                )
                            )
                _recover_active_incidents(
                    db,
                    rows=rows,
                    services={service.service_name: service for service in services},
                    clock=clock,
                    window_end=target_end,
                    cfg=cfg,
                    summaries=recovery_summaries,
                )
            duration_ms = max(0.0, (perf_counter() - started) * 1000.0)
    return EvaluatorTick(tuple(signals), events_processed, duration_ms, tuple(recovery_summaries))


def _recover_active_incidents(
    db: Session,
    *,
    rows: list[DetectionRule],
    services: dict[str, ServiceRegistry],
    clock: Clock,
    window_end: datetime,
    cfg: Settings,
    summaries: list[dict[str, Any]],
) -> None:
    from app.incidents.lifecycle import ActorType, IncidentState, transition

    rules_by_id = {row.rule_id: row for row in rows}
    active = list(
        db.scalars(
            select(Incident)
            .where(Incident.status.notin_((IncidentStatus.RESOLVED, IncidentStatus.CLOSED)))
            .order_by(Incident.id)
            .limit(5_000)
            .with_for_update()
        ).all()
    )
    for incident in active:
        if _utc(incident.updated_at) >= window_end:
            # This closed sample has already been applied; don't count another
            # scheduler tick in the same minute toward recovery hysteresis.
            continue
        stored = rules_by_id.get(incident.rule_id)
        service = services.get(incident.primary_service)
        if stored is None or service is None:
            continue
        rule = _stored_rule(stored)
        sample, metrics, _, _ = _window_sample(
            db, service=service, rule=rule, end=window_end, cfg=cfg
        )
        # These detectors count a named exception/peer. A clean data-bearing
        # window contributes zero for this incident's scope; an empty window
        # remains ineligible so no-data cannot auto-resolve an incident.
        if metrics.event_count > 0 and rule.detector_type is PureDetectorType.EXCEPTION_FREQUENCY:
            if incident.fingerprint:
                count = sample.exception_counts.get(incident.fingerprint, 0)
                sample = replace(sample, exception_counts={incident.fingerprint: count})
        elif metrics.event_count > 0 and rule.detector_type is PureDetectorType.DEPENDENCY_DEGRADATION:
            peer = incident.scope
            count = sample.dependency_failure_counts.get(peer, 0)
            sample = replace(sample, dependency_failure_counts={peer: count})
        state = RuleState(
            active=True,
            consecutive_recovery_count=incident.recovery_streak,
            recovery_started_at=incident.recovery_started_at,
            last_triggered_at=incident.detected_at,
        )
        evaluation = evaluate_rule(rule, sample, state, clock=FixedClock(window_end))
        incident.recovery_streak = evaluation.state.consecutive_recovery_count
        incident.recovery_started_at = evaluation.state.recovery_started_at
        incident.updated_at = window_end
        if not evaluation.recovered:
            continue
        changed = transition(
            IncidentState(incident.status.value),
            IncidentState.RESOLVED,
            actor_type=ActorType.SYSTEM,
            reason="recovery condition held for the configured consecutive windows",
            clock=FixedClock(window_end),
        )
        old_status = incident.status
        incident.status = IncidentStatus.RESOLVED
        incident.resolved_at = window_end
        incident.recovery_streak = 0
        incident.recovery_started_at = None
        incident.last_seen_at = max(_utc(incident.last_seen_at), window_end)
        db.add(
            IncidentHistory(
                incident_id=incident.id,
                actor_type=HistoryActorType.SYSTEM,
                actor_id=None,
                action=changed.history.action,
                from_state=old_status,
                to_state=IncidentStatus.RESOLVED,
                old_severity=incident.severity,
                new_severity=incident.severity,
                reason=changed.history.reason,
                details={"recovery_reason": evaluation.reason, "window_end": window_end.isoformat()},
                created_at=window_end,
            )
        )
        summaries.append(
            {
                "incident_id": incident.id,
                "incident_key": incident.incident_key,
                "service": incident.primary_service,
                "rule_id": incident.rule_id,
                "status": IncidentStatus.RESOLVED.value,
                "severity": incident.severity.value,
                "action": "resolved",
                "last_seen_at": window_end.isoformat(),
            }
        )


def evaluate_tick(
    session_factory: sessionmaker[Session],
    *,
    clock: Clock,
    cfg: Settings = settings,
) -> EvaluatorTick:
    return _evaluate_tick_sync(session_factory, clock=clock, cfg=cfg)


def publish_status(
    session_factory: sessionmaker[Session],
    *,
    clock: Clock,
    delta: dict[str, int | float] | None = None,
    last_error_class: str | None = None,
    tick_success: bool = False,
) -> None:
    """Atomically maintain worker counters without touching telemetry rows."""
    now = _utc(clock.now())
    delta = delta or {}
    values = {
        "worker_name": "detection_worker",
        "last_tick_at": now if tick_success else None,
        "events_processed": int(delta.get("events_processed", 0)),
        "signals_processed": int(delta.get("signals_processed", 0)),
        "rejected_count": int(delta.get("rejected_count", 0)),
        "evaluation_duration_ms": float(delta.get("evaluation_duration_ms", 0.0)),
        "detection_latency_ms": float(delta.get("detection_latency_ms", 0.0)),
        "incidents_created": int(delta.get("incidents_created", 0)),
        "incidents_updated": int(delta.get("incidents_updated", 0)),
        "duplicate_matches": int(delta.get("duplicate_matches", 0)),
        "dlq_count": int(delta.get("dlq_count", 0)),
        "last_error_class": last_error_class,
        "updated_at": now,
    }
    counters = (
        "events_processed", "signals_processed", "rejected_count", "incidents_created",
        "incidents_updated", "duplicate_matches", "dlq_count",
    )
    set_values: dict[str, Any] = {
        "last_tick_at": now if tick_success else DetectionWorkerStatus.last_tick_at,
        "evaluation_duration_ms": values["evaluation_duration_ms"],
        "detection_latency_ms": values["detection_latency_ms"],
        "last_error_class": last_error_class,
        "updated_at": now,
    }
    for name in counters:
        set_values[name] = getattr(DetectionWorkerStatus, name) + getattr(pg_insert(DetectionWorkerStatus).excluded, name)
    stmt = pg_insert(DetectionWorkerStatus).values(**values).on_conflict_do_update(
        index_elements=[DetectionWorkerStatus.worker_name], set_=set_values
    )
    with session_factory() as db:
        with db.begin():
            db.execute(stmt)
