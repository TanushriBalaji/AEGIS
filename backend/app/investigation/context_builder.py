"""Bounded, read-only incident context builder using Phase 1-3 repositories (Milestone 6)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.detection.clock import Clock
from app.detection.metrics import WindowMetrics, get_window
from app.investigation.evidence import EvidenceBuilder, sanitize_plain_text
from app.models.detection import (
    Incident,
    IncidentCorrelation,
    IncidentEvent,
    IncidentLink,
    ServiceDependency,
)
from app.models.investigation import InvestigationEvidenceType
from app.models.telemetry_event import TelemetryEvent


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


@dataclass(frozen=True)
class EventReferenceSummary:
    """Bounded reference to a linked telemetry event (no raw metadata duplication)."""

    event_id: str
    timestamp: datetime
    service_name: str
    severity: str
    event_type: str
    exception_type: str | None
    fingerprint: str
    trace_id: str | None
    request_id: str | None
    message: str


@dataclass(frozen=True)
class MetricWindowComparison:
    """Baseline vs observed metric summary across bounded windows."""

    healthy_baseline: WindowMetrics | None
    before_window: WindowMetrics | None
    during_window: WindowMetrics | None
    after_window: WindowMetrics | None
    error_rate_delta: float | None
    p95_latency_delta_ms: float | None


@dataclass(frozen=True)
class CorrelationSummary:
    method: str
    confidence: str
    source_service: str | None
    related_service: str | None
    score: float | None


@dataclass(frozen=True)
class DependencyEdgeSummary:
    source_service: str
    target_service: str
    kind: str
    observation_count: int
    evidence_type: str


@dataclass(frozen=True)
class BoundedIncidentContext:
    """Read-only, budget-capped incident context for downstream investigation nodes."""

    incident_id: int
    title: str
    description: str
    primary_service: str
    affected_services: tuple[str, ...]
    severity: str
    status: str
    rule_id: str
    detection_source: str
    fingerprint: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    detected_at: datetime
    baseline_value: float | None
    observed_value: float | None
    anomaly_score: float | None
    event_count: int
    occurrence_count: int
    linked_events: tuple[EventReferenceSummary, ...]
    sanitized_stack_traces: tuple[str, ...]
    fingerprints: tuple[str, ...]
    trace_ids: tuple[str, ...]
    request_ids: tuple[str, ...]
    metrics: MetricWindowComparison
    correlations: tuple[CorrelationSummary, ...]
    related_incident_ids: tuple[int, ...]
    dependencies: tuple[DependencyEdgeSummary, ...]
    context_chars_used: int
    truncated: bool = False
    truncation_notes: tuple[str, ...] = field(default_factory=tuple)
    missing_signals: tuple[str, ...] = field(default_factory=tuple)


class IncidentContextBuilder:
    """Builds a bounded, read-only context snapshot for an Incident.

    Never mutates incidents or telemetry_events. Uses an injected Clock for all
    time-window calculations (Rule 11).
    """

    def __init__(
        self,
        *,
        clock: Clock,
        max_events: int = 25,
        max_stack_traces: int = 5,
        max_correlations: int = 20,
        max_dependencies: int = 25,
        max_context_chars: int | None = None,
        window_minutes: int = 15,
    ) -> None:
        self._clock = clock
        self._max_events = max(1, min(int(max_events), 100))
        self._max_stack_traces = max(1, min(int(max_stack_traces), 20))
        self._max_correlations = max(1, min(int(max_correlations), 50))
        self._max_dependencies = max(1, min(int(max_dependencies), 100))
        self._max_context_chars = max(
            1024,
            int(max_context_chars if max_context_chars is not None else settings.investigation_max_context_bytes),
        )
        self._window_minutes = max(1, min(int(window_minutes), 60))

    def build(self, db: Session, incident_id: int) -> BoundedIncidentContext:
        incident = db.get(Incident, incident_id)
        if incident is None:
            raise ValueError(f"Incident {incident_id} not found")

        now = _utc(self._clock.now())
        first_seen = _utc(incident.first_seen_at)
        last_seen = _utc(incident.last_seen_at)
        detected_at = _utc(incident.detected_at)

        truncation_notes: list[str] = []
        missing_signals: list[str] = []
        chars_used = 0

        # 1. Capped linked telemetry events (via incident_events join).
        rows = list(
            db.scalars(
                select(TelemetryEvent)
                .join(IncidentEvent, IncidentEvent.event_id == TelemetryEvent.event_id)
                .where(IncidentEvent.incident_id == incident.id)
                .order_by(TelemetryEvent.timestamp.desc())
                .limit(self._max_events + 1)
            ).all()
        )
        events_truncated = len(rows) > self._max_events
        if events_truncated:
            rows = rows[: self._max_events]
            truncation_notes.append(f"Linked events capped at {self._max_events}")

        linked_events: list[EventReferenceSummary] = []
        stack_traces: list[str] = []
        seen_traces: set[str] = set()
        fingerprints: list[str] = []
        trace_ids: list[str] = []
        request_ids: list[str] = []

        if incident.fingerprint:
            fingerprints.append(incident.fingerprint)

        for ev in rows:
            msg = sanitize_plain_text(ev.message, max_length=320)
            if chars_used + len(msg) > self._max_context_chars:
                truncation_notes.append(f"Context char budget ({self._max_context_chars}) reached while collecting events")
                events_truncated = True
                break
            chars_used += len(msg)
            linked_events.append(
                EventReferenceSummary(
                    event_id=str(ev.event_id),
                    timestamp=_utc(ev.timestamp),
                    service_name=ev.service_name,
                    severity=ev.severity,
                    event_type=ev.event_type,
                    exception_type=ev.exception_type,
                    fingerprint=ev.fingerprint,
                    trace_id=ev.trace_id,
                    request_id=ev.request_id,
                    message=msg,
                )
            )
            if ev.fingerprint and ev.fingerprint not in fingerprints:
                fingerprints.append(ev.fingerprint)
            if ev.trace_id and ev.trace_id not in trace_ids:
                trace_ids.append(ev.trace_id)
            if ev.request_id and ev.request_id not in request_ids:
                request_ids.append(ev.request_id)

            if ev.sanitized_stack_trace and len(stack_traces) < self._max_stack_traces:
                cleaned_st = sanitize_plain_text(
                    ev.sanitized_stack_trace,
                    max_length=2400,
                    allow_newlines=True,
                )
                if cleaned_st and cleaned_st not in seen_traces:
                    if chars_used + len(cleaned_st) <= self._max_context_chars:
                        seen_traces.add(cleaned_st)
                        stack_traces.append(cleaned_st)
                        chars_used += len(cleaned_st)
                    else:
                        truncation_notes.append("Stack trace omitted due to context char budget")
                        events_truncated = True

        if not linked_events:
            missing_signals.append("No linked telemetry events found for incident")
        if not stack_traces:
            missing_signals.append("No sanitized stack traces present in linked events")
        if not trace_ids and not request_ids:
            missing_signals.append("No distributed trace_id or request_id present in linked events")

        # 2. Metric windows via existing Phase 3 get_window() (never raw events).
        w = self._window_minutes
        before_end = first_seen
        healthy_end = first_seen - timedelta(minutes=w)
        during_duration = max(1, min(60, int((last_seen - first_seen).total_seconds() // 60) + 1))
        during_end = first_seen + timedelta(minutes=during_duration)

        healthy_baseline = get_window(db, incident.primary_service, healthy_end, min(60, w * 2))
        before_window = get_window(db, incident.primary_service, before_end, w)
        during_window = get_window(db, incident.primary_service, during_end, during_duration)
        after_window: WindowMetrics | None = None
        if now > during_end + timedelta(minutes=1):
            after_mins = max(1, min(w, int((now - during_end).total_seconds() // 60)))
            after_window = get_window(db, incident.primary_service, during_end + timedelta(minutes=after_mins), after_mins)

        error_rate_delta: float | None = None
        if during_window.error_rate is not None and healthy_baseline.error_rate is not None:
            error_rate_delta = round(during_window.error_rate - healthy_baseline.error_rate, 6)
        p95_delta: float | None = None
        if during_window.p95_latency_ms is not None and healthy_baseline.p95_latency_ms is not None:
            p95_delta = round(during_window.p95_latency_ms - healthy_baseline.p95_latency_ms, 2)

        if during_window.bucket_count == 0 and incident.observed_value is None:
            missing_signals.append("No metric buckets recorded for primary service during incident window")

        metrics = MetricWindowComparison(
            healthy_baseline=healthy_baseline,
            before_window=before_window,
            during_window=during_window,
            after_window=after_window,
            error_rate_delta=error_rate_delta,
            p95_latency_delta_ms=p95_delta,
        )

        # 3. Capped correlations & related incident links.
        corr_rows = list(
            db.scalars(
                select(IncidentCorrelation)
                .where(IncidentCorrelation.incident_id == incident.id)
                .order_by(IncidentCorrelation.created_at.desc())
                .limit(self._max_correlations)
            ).all()
        )
        correlations = tuple(
            CorrelationSummary(
                method=c.method,
                confidence=c.confidence.value if hasattr(c.confidence, "value") else str(c.confidence),
                source_service=c.source_service,
                related_service=c.related_service,
                score=c.score,
            )
            for c in corr_rows
        )

        link_rows = list(
            db.scalars(
                select(IncidentLink)
                .where(
                    or_(
                        IncidentLink.incident_id == incident.id,
                        IncidentLink.related_incident_id == incident.id,
                    )
                )
                .limit(20)
            ).all()
        )
        related_ids = tuple(
            sorted(
                {
                    row.related_incident_id if row.incident_id == incident.id else row.incident_id
                    for row in link_rows
                }
            )
        )

        # 4. Capped service dependency edges (incoming + outgoing for primary service).
        dep_rows = list(
            db.scalars(
                select(ServiceDependency)
                .where(
                    or_(
                        ServiceDependency.source_service == incident.primary_service,
                        ServiceDependency.target_service == incident.primary_service,
                    )
                )
                .order_by(ServiceDependency.observation_count.desc())
                .limit(self._max_dependencies)
            ).all()
        )
        dependencies = tuple(
            DependencyEdgeSummary(
                source_service=d.source_service,
                target_service=d.target_service,
                kind=d.kind.value if hasattr(d.kind, "value") else str(d.kind),
                observation_count=d.observation_count,
                evidence_type=d.evidence_type,
            )
            for d in dep_rows
        )

        affected = tuple(str(s) for s in (incident.affected_services or [])[:25])

        return BoundedIncidentContext(
            incident_id=incident.id,
            title=sanitize_plain_text(incident.title, max_length=255),
            description=sanitize_plain_text(incident.description, max_length=512),
            primary_service=incident.primary_service,
            affected_services=affected,
            severity=incident.severity.value if hasattr(incident.severity, "value") else str(incident.severity),
            status=incident.status.value if hasattr(incident.status, "value") else str(incident.status),
            rule_id=incident.rule_id,
            detection_source=incident.detection_source,
            fingerprint=incident.fingerprint,
            first_seen_at=first_seen,
            last_seen_at=last_seen,
            detected_at=detected_at,
            baseline_value=incident.baseline_value,
            observed_value=incident.observed_value,
            anomaly_score=incident.anomaly_score,
            event_count=incident.event_count,
            occurrence_count=incident.occurrence_count,
            linked_events=tuple(linked_events),
            sanitized_stack_traces=tuple(stack_traces),
            fingerprints=tuple(fingerprints[:20]),
            trace_ids=tuple(trace_ids[:20]),
            request_ids=tuple(request_ids[:20]),
            metrics=metrics,
            correlations=correlations,
            related_incident_ids=related_ids,
            dependencies=dependencies,
            context_chars_used=chars_used,
            truncated=events_truncated or bool(truncation_notes),
            truncation_notes=tuple(truncation_notes),
            missing_signals=tuple(missing_signals),
        )


def populate_telemetry_evidence(
    context: BoundedIncidentContext,
    builder: EvidenceBuilder,
    *,
    max_log_items: int = 8,
) -> None:
    """Convert a BoundedIncidentContext into provenance-hashed EvidenceRecords (no raw event copy)."""
    for ev in context.linked_events[:max_log_items]:
        builder.add(
            evidence_type=InvestigationEvidenceType.LOG,
            source_reference=f"telemetry_event:{ev.event_id}",
            timestamp=ev.timestamp,
            relevance_score=0.85 if ev.severity in {"ERROR", "CRITICAL"} else 0.55,
            explanation=(
                f"{ev.severity} event on {ev.service_name} ({ev.event_type})"
                + (f" exception={ev.exception_type}" if ev.exception_type else "")
            ),
            excerpt=ev.message,
        )

    for idx, trace_id in enumerate(context.trace_ids[:5]):
        builder.add(
            evidence_type=InvestigationEvidenceType.TRACE,
            source_reference=f"trace:{trace_id}",
            timestamp=context.first_seen_at,
            relevance_score=0.75,
            explanation=f"Correlated distributed trace_id {trace_id} observed across incident events",
            excerpt=f"trace_id={trace_id} (index {idx + 1})",
        )

    for idx, st in enumerate(context.sanitized_stack_traces):
        builder.add(
            evidence_type=InvestigationEvidenceType.STACK_TRACE,
            source_reference=f"incident:{context.incident_id}:stack_trace:{idx + 1}",
            timestamp=context.first_seen_at,
            relevance_score=0.90,
            explanation=f"Sanitized stack trace #{idx + 1} captured from linked incident telemetry",
            excerpt=st[:1200],
        )

    during = context.metrics.during_window
    if (during is not None and during.bucket_count > 0) or context.observed_value is not None:
        parts: list[str] = []
        if context.baseline_value is not None and context.observed_value is not None:
            parts.append(f"detector baseline={context.baseline_value} observed={context.observed_value}")
        if during is not None and during.bucket_count > 0:
            parts.append(
                f"during_window errors={during.error_count}/{during.event_count} "
                f"5xx={during.status_5xx} timeouts={during.timeout_count} p95_ms={during.p95_latency_ms}"
            )
        if context.metrics.error_rate_delta is not None:
            parts.append(f"error_rate_delta={context.metrics.error_rate_delta:+.4f}")
        builder.add(
            evidence_type=InvestigationEvidenceType.METRIC,
            source_reference=f"metric_window:{context.primary_service}:{context.first_seen_at.isoformat()}",
            timestamp=context.first_seen_at,
            relevance_score=0.80,
            explanation=f"Metric window comparison for {context.primary_service}: " + "; ".join(parts),
        )

    for dep in context.dependencies[:10]:
        builder.add(
            evidence_type=InvestigationEvidenceType.SERVICE_DEPENDENCY,
            source_reference=f"service_dependency:{dep.source_service}->{dep.target_service}:{dep.kind}",
            timestamp=context.first_seen_at,
            relevance_score=0.65,
            explanation=(
                f"Observed {dep.kind} dependency {dep.source_service} -> {dep.target_service} "
                f"({dep.observation_count} observations via {dep.evidence_type})"
            ),
        )
