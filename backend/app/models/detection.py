"""Phase 3 detection and incident persistence models.

JSON payload checks are PostgreSQL-only so the existing in-memory SQLite unit
test schema remains portable. Runtime schemas will validate the same byte caps.
"""

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum as SAEnum,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base

JSON_TYPE = JSON().with_variant(JSONB(astext_type=Text()), "postgresql")
MAX_RULE_JSON_BYTES = 16_384
MAX_EVIDENCE_JSON_BYTES = 32_768


class CriticalityTier(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class DependencyKind(str, Enum):
    SERVICE = "service"
    DATABASE = "database"
    EXTERNAL = "external"


class DetectorType(str, Enum):
    ERROR_RATE_SPIKE = "error_rate_spike"
    HTTP_5XX_SPIKE = "http_5xx_spike"
    LATENCY_DEGRADATION = "latency_degradation"
    EXCEPTION_FREQUENCY = "exception_frequency"
    SERVICE_UNAVAILABLE = "service_unavailable"
    DATABASE_FAILURE_PATTERN = "database_failure_pattern"
    DEPENDENCY_DEGRADATION = "dependency_degradation"
    REPEATED_CRITICAL_EVENTS = "repeated_critical_events"


class IncidentSeverity(str, Enum):
    SEV_1 = "SEV-1"
    SEV_2 = "SEV-2"
    SEV_3 = "SEV-3"
    SEV_4 = "SEV-4"
    INFORMATIONAL = "INFORMATIONAL"


class IncidentStatus(str, Enum):
    DETECTED = "DETECTED"
    INVESTIGATING = "INVESTIGATING"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    MITIGATING = "MITIGATING"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class CorrelationConfidence(str, Enum):
    DIRECT = "DIRECT"
    STRONG = "STRONG"
    WEAK = "WEAK"


class HistoryActorType(str, Enum):
    SYSTEM = "system"
    USER = "user"


def _enum_type(enum_class: type[Enum], *, name: str) -> SAEnum:
    return SAEnum(
        enum_class,
        name=name,
        native_enum=False,
        create_constraint=True,
        values_callable=lambda members: [member.value for member in members],
    )


def _json_size_check(column_name: str, max_bytes: int, *, name: str) -> CheckConstraint:
    # PostgreSQL checks serialized JSONB bytes. Keep these out of SQLite's
    # in-memory create_all test schema; runtime validation also enforces them.
    return CheckConstraint(
        f"octet_length({column_name}::text) <= {max_bytes}",
        name=name,
    ).ddl_if(dialect="postgresql")


class MetricBucket(Base):
    __tablename__ = "metric_buckets"
    __table_args__ = (
        CheckConstraint(
            "event_count >= 0 AND error_count >= 0 AND warning_count >= 0 "
            "AND critical_count >= 0 AND request_count >= 0 AND status_4xx >= 0 "
            "AND status_5xx >= 0 AND timeout_count >= 0 AND late_dropped_count >= 0 "
            "AND other_count >= 0 AND latency_count >= 0 AND latency_sum_ms >= 0",
            name="ck_metric_buckets_nonnegative_counters",
        ),
        _json_size_check("latency_histogram", MAX_RULE_JSON_BYTES, name="ck_metric_buckets_histogram_bytes"),
    )

    # Composite primary key supports the service + closed-window range reads
    # and the idempotent bucket upsert without a redundant index.
    service_name: Mapped[str] = mapped_column(String(100), primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    error_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    warning_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    request_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    status_4xx: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    status_5xx: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    timeout_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    late_dropped_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    other_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    latency_sum_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    latency_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    latency_histogram: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=dict,
        server_default=text("'{}'"),
    )


class MetricExceptionCount(Base):
    __tablename__ = "metric_exception_counts"
    __table_args__ = (
        CheckConstraint("count >= 0", name="ck_metric_exception_counts_nonnegative"),
    )

    # Composite primary key supports per-service/per-minute top-K reads.
    service_name: Mapped[str] = mapped_column(String(100), primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    exception_type: Mapped[str] = mapped_column(
        String(255), primary_key=True, default="__unknown__", server_default="__unknown__"
    )
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


class ServiceRegistry(Base):
    __tablename__ = "service_registry"

    service_name: Mapped[str] = mapped_column(String(100), primary_key=True)
    criticality_tier: Mapped[CriticalityTier] = mapped_column(
        _enum_type(CriticalityTier, name="service_criticality_tier"),
        nullable=False,
        default=CriticalityTier.MEDIUM,
        server_default=CriticalityTier.MEDIUM.value,
    )
    expects_heartbeat: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    heartbeat_interval_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=30, server_default="30"
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    is_test: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")

    __table_args__ = (
        CheckConstraint("heartbeat_interval_seconds > 0", name="ck_service_registry_heartbeat_interval"),
    )


class ServiceDependency(Base):
    __tablename__ = "service_dependencies"
    __table_args__ = (
        CheckConstraint("source_service <> target_service", name="ck_service_dependencies_not_self"),
        CheckConstraint("observation_count > 0", name="ck_service_dependencies_observations"),
        # Incoming-edge lookup supports dependency impact traversal by callee.
        Index("ix_service_dependencies_target", "target_service"),
    )

    source_service: Mapped[str] = mapped_column(String(100), primary_key=True)
    target_service: Mapped[str] = mapped_column(String(100), primary_key=True)
    kind: Mapped[DependencyKind] = mapped_column(
        _enum_type(DependencyKind, name="service_dependency_kind"), primary_key=True
    )
    directed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    observation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("rule_id", name="uq_detection_rules_rule_id"),
        CheckConstraint("window_minutes > 0", name="ck_detection_rules_window_minutes"),
        CheckConstraint("cooldown_seconds >= 0", name="ck_detection_rules_cooldown_seconds"),
        CheckConstraint("version > 0", name="ck_detection_rules_version"),
        _json_size_check("applicable_services", MAX_RULE_JSON_BYTES, name="ck_detection_rules_services_bytes"),
        _json_size_check("params", MAX_RULE_JSON_BYTES, name="ck_detection_rules_params_bytes"),
        _json_size_check("severity_mapping", MAX_RULE_JSON_BYTES, name="ck_detection_rules_severity_bytes"),
        _json_size_check("recovery_params", MAX_RULE_JSON_BYTES, name="ck_detection_rules_recovery_bytes"),
        # The evaluator scans enabled rules grouped by detector type.
        Index("ix_detection_rules_enabled_detector", "enabled", "detector_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(100), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    detector_type: Mapped[DetectorType] = mapped_column(
        _enum_type(DetectorType, name="detection_detector_type"), nullable=False
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    applicable_services: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=lambda: ["*"], server_default=text("'[\"*\"]'")
    )
    window_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    severity_mapping: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    cooldown_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    recovery_params: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class DetectionRuleVersion(Base):
    __tablename__ = "detection_rule_versions"
    __table_args__ = (
        CheckConstraint("version > 0", name="ck_detection_rule_versions_version"),
        _json_size_check("snapshot", MAX_EVIDENCE_JSON_BYTES, name="ck_detection_rule_versions_snapshot_bytes"),
    )

    rule_id: Mapped[str] = mapped_column(
        ForeignKey("detection_rules.rule_id", ondelete="RESTRICT"), primary_key=True
    )
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSON_TYPE, nullable=False)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(
            "event_count >= 0 AND occurrence_count >= 0 AND recovery_streak >= 0 "
            "AND linked_event_overflow_count >= 0",
            name="ck_incidents_nonnegative_counts",
        ),
        CheckConstraint("length(incident_key) = 64", name="ck_incidents_key_sha256_length"),
        _json_size_check("severity_reason", MAX_RULE_JSON_BYTES, name="ck_incidents_severity_reason_bytes"),
        _json_size_check("affected_services", MAX_EVIDENCE_JSON_BYTES, name="ck_incidents_affected_services_bytes"),
        _json_size_check("evidence", MAX_EVIDENCE_JSON_BYTES, name="ck_incidents_evidence_bytes"),
        # One active incident per key; resolved/closed history remains queryable.
        Index(
            "uq_incidents_active_key",
            "incident_key",
            unique=True,
            postgresql_where=text("status NOT IN ('RESOLVED', 'CLOSED')"),
            sqlite_where=text("status NOT IN ('RESOLVED', 'CLOSED')"),
        ),
        # List filters sort newest activity first, by state or primary service.
        Index("ix_incidents_status_last_seen", "status", "last_seen_at"),
        Index("ix_incidents_service_last_seen", "primary_service", "last_seen_at"),
        # Severity-filtered incident lists sort by newest activity first.
        Index("ix_incidents_severity_last_seen", "severity", "last_seen_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_key: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(ForeignKey("detection_rules.rule_id", ondelete="RESTRICT"), nullable=False)
    primary_service: Mapped[str] = mapped_column(String(100), nullable=False)
    scope: Mapped[str] = mapped_column(String(255), nullable=False, default="*", server_default="*")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(String(512), nullable=False, default="", server_default="")
    detection_source: Mapped[str] = mapped_column(String(100), nullable=False)
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    affected_services: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    baseline_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    observed_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    status: Mapped[IncidentStatus] = mapped_column(
        _enum_type(IncidentStatus, name="incident_status"), nullable=False,
        default=IncidentStatus.DETECTED, server_default=IncidentStatus.DETECTED.value,
    )
    severity: Mapped[IncidentSeverity] = mapped_column(
        _enum_type(IncidentSeverity, name="incident_severity"), nullable=False,
        default=IncidentSeverity.SEV_4, server_default=IncidentSeverity.SEV_4.value,
    )
    severity_reason: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    is_test: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    previous_incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True)
    assignee_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    linked_event_overflow_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    recovery_streak: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    recovery_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class IncidentSignal(Base):
    __tablename__ = "incident_signals"

    # signal_id is the idempotency key generated by the deterministic evaluator.
    signal_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False)
    applied_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        # Incident timeline lookup by application time.
        Index("ix_incident_signals_incident_applied", "incident_id", "applied_at"),
    )


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    __table_args__ = (
        # Reverse lookup is used to find incidents linked to one telemetry event.
        Index("ix_incident_events_event", "event_id"),
    )

    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"), primary_key=True)
    event_id: Mapped[UUID] = mapped_column(
        ForeignKey("telemetry_events.event_id", ondelete="RESTRICT"), primary_key=True
    )
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IncidentLink(Base):
    __tablename__ = "incident_links"
    __table_args__ = (
        CheckConstraint("incident_id <> related_incident_id", name="ck_incident_links_not_self"),
        _json_size_check("evidence", MAX_EVIDENCE_JSON_BYTES, name="ck_incident_links_evidence_bytes"),
        # Reverse incident-link traversal supports related-incident lookups.
        Index("ix_incident_links_related", "related_incident_id"),
    )

    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"), primary_key=True)
    related_incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="RESTRICT"), primary_key=True
    )
    confidence: Mapped[CorrelationConfidence] = mapped_column(
        _enum_type(CorrelationConfidence, name="incident_correlation_confidence"), nullable=False
    )
    method: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IncidentCorrelation(Base):
    __tablename__ = "incident_correlations"
    __table_args__ = (
        CheckConstraint("score IS NULL OR (score >= 0 AND score <= 1)", name="ck_incident_correlations_score"),
        CheckConstraint(
            "interval_end IS NULL OR interval_start IS NULL OR interval_end >= interval_start",
            name="ck_incident_correlations_interval",
        ),
        _json_size_check("evidence", MAX_EVIDENCE_JSON_BYTES, name="ck_incident_correlations_evidence_bytes"),
        _json_size_check("services", MAX_RULE_JSON_BYTES, name="ck_incident_correlations_services_bytes"),
        # Incident evidence is retrieved in creation order and bounded by D6.
        Index("ix_incident_correlations_incident_created", "incident_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False)
    source_event_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("telemetry_events.event_id", ondelete="RESTRICT"), nullable=True
    )
    related_event_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("telemetry_events.event_id", ondelete="RESTRICT"), nullable=True
    )
    source_service: Mapped[str | None] = mapped_column(String(100), nullable=True)
    related_service: Mapped[str | None] = mapped_column(String(100), nullable=True)
    method: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[CorrelationConfidence] = mapped_column(
        _enum_type(CorrelationConfidence, name="incident_correlation_confidence"), nullable=False
    )
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    services: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    interval_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    interval_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IncidentHistory(Base):
    __tablename__ = "incident_history"
    __table_args__ = (
        CheckConstraint(
            "(actor_type = 'system' AND actor_id IS NULL) OR "
            "(actor_type = 'user' AND actor_id IS NOT NULL)",
            name="ck_incident_history_actor",
        ),
        _json_size_check("details", MAX_EVIDENCE_JSON_BYTES, name="ck_incident_history_details_bytes"),
        # Incident timeline is ordered by audit creation time.
        Index("ix_incident_history_incident_created", "incident_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False)
    actor_type: Mapped[HistoryActorType] = mapped_column(
        _enum_type(HistoryActorType, name="incident_history_actor_type"), nullable=False
    )
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    from_state: Mapped[IncidentStatus | None] = mapped_column(
        _enum_type(IncidentStatus, name="incident_history_from_state"), nullable=True
    )
    to_state: Mapped[IncidentStatus | None] = mapped_column(
        _enum_type(IncidentStatus, name="incident_history_to_state"), nullable=True
    )
    old_severity: Mapped[IncidentSeverity | None] = mapped_column(
        _enum_type(IncidentSeverity, name="incident_history_old_severity"), nullable=True
    )
    new_severity: Mapped[IncidentSeverity | None] = mapped_column(
        _enum_type(IncidentSeverity, name="incident_history_new_severity"), nullable=True
    )
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DetectionWorkerStatus(Base):
    __tablename__ = "detection_worker_status"
    __table_args__ = (
        CheckConstraint(
            "events_processed >= 0 AND signals_processed >= 0 AND rejected_count >= 0 "
            "AND evaluation_duration_ms >= 0 AND detection_latency_ms >= 0 "
            "AND incidents_created >= 0 AND incidents_updated >= 0 "
            "AND duplicate_matches >= 0 AND dlq_count >= 0",
            name="ck_detection_worker_status_nonnegative_counters",
        ),
    )

    worker_name: Mapped[str] = mapped_column(String(100), primary_key=True)
    last_tick_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    events_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    signals_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    rejected_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    evaluation_duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    detection_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    incidents_created: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    incidents_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    duplicate_matches: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    dlq_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_error_class: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
