import type {
  AuthUser,
  CriticalityTier,
  DetectionRuleView,
  DetectionStatusResponse,
  DetectorType,
  IncidentEventExcerpt,
  IncidentSeverity,
  IncidentStatistics,
  IncidentStatus,
  IncidentTimelineEntry,
  IncidentView,
  PageResponse,
  RelatedIncidentItem,
  ServiceDependencyEdge,
  ServiceHealth,
  ServiceHealthState,
  ServiceRegistryItem,
  TelemetryEventItem,
  TelemetryEventsPage,
  TokenResponse,
  UserRole,
} from "./types";

export class ResponseParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ResponseParseError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function expectRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new ResponseParseError(`Expected object for ${label}`);
  }
  return value;
}

function expectString(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new ResponseParseError(`Expected string for ${label}`);
  }
  return value;
}

function expectNullableString(value: unknown, label: string): string | null {
  if (value === null || value === undefined) return null;
  return expectString(value, label);
}

function expectNumber(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new ResponseParseError(`Expected finite number for ${label}`);
  }
  return value;
}

function expectNullableNumber(value: unknown, label: string): number | null {
  if (value === null || value === undefined) return null;
  return expectNumber(value, label);
}

function expectBoolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") {
    throw new ResponseParseError(`Expected boolean for ${label}`);
  }
  return value;
}

function expectStringArray(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new ResponseParseError(`Expected string[] for ${label}`);
  }
  return value;
}

function expectObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || value === undefined) return {};
  return expectRecord(value, label);
}

const VALID_ROLES: ReadonlySet<string> = new Set(["analyst", "admin"]);
const VALID_STATUSES: ReadonlySet<string> = new Set([
  "DETECTED",
  "INVESTIGATING",
  "ACKNOWLEDGED",
  "MITIGATING",
  "RESOLVED",
  "CLOSED",
]);
const VALID_SEVERITIES: ReadonlySet<string> = new Set([
  "SEV-1",
  "SEV-2",
  "SEV-3",
  "SEV-4",
  "INFORMATIONAL",
]);
const VALID_TIERS: ReadonlySet<string> = new Set([
  "critical",
  "high",
  "medium",
  "low",
]);
const VALID_HEALTH: ReadonlySet<string> = new Set([
  "healthy",
  "degraded",
  "unhealthy",
  "unknown",
]);
const VALID_DETECTORS: ReadonlySet<string> = new Set([
  "error_rate_spike",
  "http_5xx_spike",
  "latency_degradation",
  "exception_frequency",
  "service_unavailable",
  "database_failure_pattern",
  "dependency_degradation",
  "repeated_critical_events",
]);

export function parseTokenResponse(raw: unknown): TokenResponse {
  const obj = expectRecord(raw, "TokenResponse");
  return {
    access_token: expectString(obj.access_token, "access_token"),
    token_type: expectString(obj.token_type, "token_type"),
  };
}

export function parseAuthUser(raw: unknown): AuthUser {
  const obj = expectRecord(raw, "AuthUser");
  const role = expectString(obj.role, "role");
  if (!VALID_ROLES.has(role)) {
    throw new ResponseParseError("Unexpected user role");
  }
  return {
    id: expectNumber(obj.id, "id"),
    email: expectString(obj.email, "email"),
    role: role as UserRole,
    is_active: expectBoolean(obj.is_active, "is_active"),
    created_at: expectString(obj.created_at, "created_at"),
  };
}

export function parseIncidentView(raw: unknown): IncidentView {
  const obj = expectRecord(raw, "IncidentView");
  const status = expectString(obj.status, "incident.status");
  const severity = expectString(obj.severity, "incident.severity");
  if (!VALID_STATUSES.has(status)) {
    throw new ResponseParseError("Unexpected incident status");
  }
  if (!VALID_SEVERITIES.has(severity)) {
    throw new ResponseParseError("Unexpected incident severity");
  }
  return {
    id: expectNumber(obj.id, "incident.id"),
    rule_id: expectString(obj.rule_id, "incident.rule_id"),
    title: expectString(obj.title, "incident.title"),
    description: expectString(obj.description, "incident.description"),
    primary_service: expectString(obj.primary_service, "incident.primary_service"),
    affected_services: expectStringArray(obj.affected_services, "incident.affected_services"),
    status: status as IncidentStatus,
    severity: severity as IncidentSeverity,
    severity_reason: expectObject(obj.severity_reason, "incident.severity_reason"),
    evidence: expectObject(obj.evidence, "incident.evidence"),
    fingerprint: expectNullableString(obj.fingerprint, "incident.fingerprint"),
    baseline_value: expectNullableNumber(obj.baseline_value, "incident.baseline_value"),
    observed_value: expectNullableNumber(obj.observed_value, "incident.observed_value"),
    anomaly_score: expectNullableNumber(obj.anomaly_score, "incident.anomaly_score"),
    is_test: expectBoolean(obj.is_test, "incident.is_test"),
    assignee_id: expectNullableNumber(obj.assignee_id, "incident.assignee_id"),
    event_count: expectNumber(obj.event_count, "incident.event_count"),
    occurrence_count: expectNumber(obj.occurrence_count, "incident.occurrence_count"),
    first_seen_at: expectString(obj.first_seen_at, "incident.first_seen_at"),
    last_seen_at: expectString(obj.last_seen_at, "incident.last_seen_at"),
    resolved_at: expectNullableString(obj.resolved_at, "incident.resolved_at"),
    detected_at: expectString(obj.detected_at, "incident.detected_at"),
  };
}

export function parsePage<T>(
  raw: unknown,
  itemParser: (item: unknown) => T,
  label: string
): PageResponse<T> {
  const obj = expectRecord(raw, label);
  if (!Array.isArray(obj.items)) {
    throw new ResponseParseError(`Expected items array in ${label}`);
  }
  return {
    items: obj.items.map((item) => itemParser(item)),
    page: expectNumber(obj.page, `${label}.page`),
    page_size: expectNumber(obj.page_size, `${label}.page_size`),
    total: expectNumber(obj.total, `${label}.total`),
    has_more: expectBoolean(obj.has_more, `${label}.has_more`),
  };
}

export function parseIncidentStatistics(raw: unknown): IncidentStatistics {
  const obj = expectRecord(raw, "IncidentStatistics");
  const sevMap = expectObject(obj.active_by_severity, "active_by_severity");
  const active_by_severity: Record<string, number> = {};
  for (const [key, val] of Object.entries(sevMap)) {
    active_by_severity[key] = expectNumber(val, `active_by_severity.${key}`);
  }
  if (!Array.isArray(obj.active_by_service)) {
    throw new ResponseParseError("Expected array for active_by_service");
  }
  const active_by_service = obj.active_by_service.map((entry) => {
    const rec = expectRecord(entry, "active_by_service[]");
    return {
      service: expectString(rec.service, "active_by_service[].service"),
      count: expectNumber(rec.count, "active_by_service[].count"),
    };
  });
  if (!Array.isArray(obj.resolved_over_time)) {
    throw new ResponseParseError("Expected array for resolved_over_time");
  }
  const resolved_over_time = obj.resolved_over_time.map((entry) => {
    const rec = expectRecord(entry, "resolved_over_time[]");
    return {
      date: expectString(rec.date, "resolved_over_time[].date"),
      count: expectNumber(rec.count, "resolved_over_time[].count"),
    };
  });
  return {
    active_by_severity,
    active_by_service,
    resolved_over_time,
    mtta_seconds: expectNullableNumber(obj.mtta_seconds, "mtta_seconds"),
    mttr_seconds: expectNullableNumber(obj.mttr_seconds, "mttr_seconds"),
    window_days: expectNumber(obj.window_days, "window_days"),
  };
}

export function parseIncidentEventExcerpt(raw: unknown): IncidentEventExcerpt {
  const obj = expectRecord(raw, "IncidentEventExcerpt");
  return {
    event_id: expectString(obj.event_id, "event_id"),
    timestamp: expectString(obj.timestamp, "timestamp"),
    service_name: expectString(obj.service_name, "service_name"),
    severity: expectString(obj.severity, "severity"),
    event_type: expectString(obj.event_type, "event_type"),
    excerpt: expectString(obj.excerpt, "excerpt"),
    trace_id: expectNullableString(obj.trace_id, "trace_id"),
    fingerprint: expectString(obj.fingerprint, "fingerprint"),
    redaction_applied: expectBoolean(obj.redaction_applied, "redaction_applied"),
  };
}

export function parseIncidentTimelineEntry(raw: unknown): IncidentTimelineEntry {
  const obj = expectRecord(raw, "IncidentTimelineEntry");
  return {
    id: expectNumber(obj.id, "timeline.id"),
    action: expectString(obj.action, "timeline.action"),
    actor_type: expectString(obj.actor_type, "timeline.actor_type"),
    actor_id: expectNullableNumber(obj.actor_id, "timeline.actor_id"),
    from_state: expectNullableString(obj.from_state, "timeline.from_state"),
    to_state: expectNullableString(obj.to_state, "timeline.to_state"),
    old_severity: expectNullableString(obj.old_severity, "timeline.old_severity"),
    new_severity: expectNullableString(obj.new_severity, "timeline.new_severity"),
    reason: expectString(obj.reason, "timeline.reason"),
    details: expectObject(obj.details, "timeline.details"),
    created_at: expectString(obj.created_at, "timeline.created_at"),
  };
}

export function parseRelatedIncidentItem(raw: unknown): RelatedIncidentItem {
  const obj = expectRecord(raw, "RelatedIncidentItem");
  const confidence = expectString(obj.confidence, "related.confidence");
  if (confidence !== "DIRECT" && confidence !== "STRONG" && confidence !== "WEAK") {
    throw new ResponseParseError("Unexpected correlation confidence");
  }
  return {
    incident: parseIncidentView(obj.incident),
    confidence,
    method: expectString(obj.method, "related.method"),
    evidence: expectObject(obj.evidence, "related.evidence"),
    created_at: expectString(obj.created_at, "related.created_at"),
  };
}

export function parseServiceRegistryItem(raw: unknown): ServiceRegistryItem {
  const obj = expectRecord(raw, "ServiceRegistryItem");
  const tier = expectString(obj.criticality_tier, "service.criticality_tier");
  if (!VALID_TIERS.has(tier)) {
    throw new ResponseParseError("Unexpected criticality_tier");
  }
  return {
    service_name: expectString(obj.service_name, "service_name"),
    criticality_tier: tier as CriticalityTier,
    expects_heartbeat: expectBoolean(obj.expects_heartbeat, "expects_heartbeat"),
    heartbeat_interval_seconds: expectNumber(
      obj.heartbeat_interval_seconds,
      "heartbeat_interval_seconds"
    ),
    first_seen_at: expectString(obj.first_seen_at, "first_seen_at"),
    last_seen_at: expectString(obj.last_seen_at, "last_seen_at"),
    is_test: expectBoolean(obj.is_test, "is_test"),
  };
}

export function parseServiceHealth(raw: unknown): ServiceHealth {
  const obj = expectRecord(raw, "ServiceHealth");
  const health = expectString(obj.health, "health");
  const tier = expectString(obj.criticality_tier, "criticality_tier");
  if (!VALID_HEALTH.has(health)) {
    throw new ResponseParseError("Unexpected service health state");
  }
  if (!VALID_TIERS.has(tier)) {
    throw new ResponseParseError("Unexpected criticality_tier");
  }
  return {
    service_name: expectString(obj.service_name, "service_name"),
    health: health as ServiceHealthState,
    criticality_tier: tier as CriticalityTier,
    expects_heartbeat: expectBoolean(obj.expects_heartbeat, "expects_heartbeat"),
    last_telemetry_at: expectNullableString(obj.last_telemetry_at, "last_telemetry_at"),
    stale_after_seconds: expectNumber(obj.stale_after_seconds, "stale_after_seconds"),
  };
}

export function parseServiceDependencyEdge(raw: unknown): ServiceDependencyEdge {
  const obj = expectRecord(raw, "ServiceDependencyEdge");
  return {
    source_service: expectString(obj.source_service, "source_service"),
    target_service: expectString(obj.target_service, "target_service"),
    kind: expectString(obj.kind, "kind"),
    directed: expectBoolean(obj.directed, "directed"),
    first_seen_at: expectString(obj.first_seen_at, "first_seen_at"),
    last_seen_at: expectString(obj.last_seen_at, "last_seen_at"),
    observation_count: expectNumber(obj.observation_count, "observation_count"),
    evidence_type: expectString(obj.evidence_type, "evidence_type"),
  };
}

export function parseDetectionRule(raw: unknown): DetectionRuleView {
  const obj = expectRecord(raw, "DetectionRuleView");
  const detector = expectString(obj.detector_type, "rule.detector_type");
  if (!VALID_DETECTORS.has(detector)) {
    throw new ResponseParseError("Unexpected detector_type");
  }
  return {
    rule_id: expectString(obj.rule_id, "rule.rule_id"),
    name: expectString(obj.name, "rule.name"),
    description: expectString(obj.description, "rule.description"),
    detector_type: detector as DetectorType,
    enabled: expectBoolean(obj.enabled, "rule.enabled"),
    applicable_services: expectStringArray(obj.applicable_services, "rule.applicable_services"),
    window_minutes: expectNumber(obj.window_minutes, "rule.window_minutes"),
    params: expectObject(obj.params, "rule.params"),
    severity_mapping: expectObject(obj.severity_mapping, "rule.severity_mapping"),
    cooldown_seconds: expectNumber(obj.cooldown_seconds, "rule.cooldown_seconds"),
    recovery_params: expectObject(obj.recovery_params, "rule.recovery_params"),
    version: expectNumber(obj.version, "rule.version"),
    updated_by: expectNullableNumber(obj.updated_by, "rule.updated_by"),
    created_by: expectNullableNumber(obj.created_by, "rule.created_by"),
    created_at: expectString(obj.created_at, "rule.created_at"),
    updated_at: expectString(obj.updated_at, "rule.updated_at"),
  };
}

export function parseDetectionStatus(raw: unknown): DetectionStatusResponse {
  const obj = expectRecord(raw, "DetectionStatusResponse");
  const workerRaw = obj.worker;
  let worker: DetectionStatusResponse["worker"] = null;
  if (workerRaw !== null && workerRaw !== undefined) {
    const w = expectRecord(workerRaw, "DetectionStatus.worker");
    worker = {
      worker_name: expectString(w.worker_name, "worker.worker_name"),
      last_tick_at: expectNullableString(w.last_tick_at, "worker.last_tick_at"),
      events_processed: expectNumber(w.events_processed, "worker.events_processed"),
      signals_processed: expectNumber(w.signals_processed, "worker.signals_processed"),
      rejected_count: expectNumber(w.rejected_count, "worker.rejected_count"),
      evaluation_duration_ms: expectNumber(w.evaluation_duration_ms, "worker.evaluation_duration_ms"),
      detection_latency_ms: expectNumber(w.detection_latency_ms, "worker.detection_latency_ms"),
      incidents_created: expectNumber(w.incidents_created, "worker.incidents_created"),
      incidents_updated: expectNumber(w.incidents_updated, "worker.incidents_updated"),
      duplicate_matches: expectNumber(w.duplicate_matches, "worker.duplicate_matches"),
      dlq_count: expectNumber(w.dlq_count, "worker.dlq_count"),
      last_error_class: expectNullableString(w.last_error_class, "worker.last_error_class"),
      updated_at: expectString(w.updated_at, "worker.updated_at"),
    };
  }
  return {
    status: expectString(obj.status, "status"),
    worker,
  };
}

export function parseTelemetryEvent(raw: unknown): TelemetryEventItem {
  const obj = expectRecord(raw, "TelemetryEventItem");
  const redactionSummaryRaw = expectObject(obj.redaction_summary, "redaction_summary");
  const redaction_summary: Record<string, number> = {};
  for (const [k, v] of Object.entries(redactionSummaryRaw)) {
    redaction_summary[k] = expectNumber(v, `redaction_summary.${k}`);
  }
  return {
    id: expectNumber(obj.id, "telemetry.id"),
    event_id: expectString(obj.event_id, "telemetry.event_id"),
    timestamp: expectString(obj.timestamp, "telemetry.timestamp"),
    ingested_at: expectString(obj.ingested_at, "telemetry.ingested_at"),
    service_name: expectString(obj.service_name, "telemetry.service_name"),
    environment: expectString(obj.environment, "telemetry.environment"),
    severity: expectString(obj.severity, "telemetry.severity"),
    message: expectString(obj.message, "telemetry.message"),
    logger_name: expectNullableString(obj.logger_name, "telemetry.logger_name"),
    event_type: expectString(obj.event_type, "telemetry.event_type"),
    trace_id: expectNullableString(obj.trace_id, "telemetry.trace_id"),
    span_id: expectNullableString(obj.span_id, "telemetry.span_id"),
    correlation_id: expectNullableString(obj.correlation_id, "telemetry.correlation_id"),
    request_id: expectNullableString(obj.request_id, "telemetry.request_id"),
    exception_type: expectNullableString(obj.exception_type, "telemetry.exception_type"),
    sanitized_stack_trace: expectNullableString(
      obj.sanitized_stack_trace,
      "telemetry.sanitized_stack_trace"
    ),
    source: expectNullableString(obj.source, "telemetry.source"),
    fingerprint: expectString(obj.fingerprint, "telemetry.fingerprint"),
    grouping_key: expectNullableString(obj.grouping_key, "telemetry.grouping_key"),
    schema_version: expectNumber(obj.schema_version, "telemetry.schema_version"),
    redaction_applied: expectBoolean(obj.redaction_applied, "telemetry.redaction_applied"),
    redaction_summary,
    metadata: expectObject(obj.metadata, "telemetry.metadata"),
  };
}

export function parseTelemetryEventsPage(raw: unknown): TelemetryEventsPage {
  const obj = expectRecord(raw, "TelemetryEventsPage");
  if (!Array.isArray(obj.items)) {
    throw new ResponseParseError("Expected items array in TelemetryEventsPage");
  }
  return {
    items: obj.items.map((item) => parseTelemetryEvent(item)),
    limit: expectNumber(obj.limit, "telemetryPage.limit"),
    offset: expectNumber(obj.offset, "telemetryPage.offset"),
    has_more: expectBoolean(obj.has_more, "telemetryPage.has_more"),
  };
}
