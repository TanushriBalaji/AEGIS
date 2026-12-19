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
  IndexRunStatus,
  InvestigationCodeReference,
  InvestigationConfidence,
  InvestigationEvidenceType,
  InvestigationEvidenceView,
  InvestigationFeedbackType,
  InvestigationFeedbackView,
  InvestigationHandoffResponse,
  InvestigationHypothesisView,
  InvestigationReportBody,
  InvestigationReportResponse,
  InvestigationStatus,
  InvestigationSummary,
  OffsetPageResponse,
  PageResponse,
  RelatedIncidentItem,
  RepositoryIndexRunView,
  RepositoryIndexStatus,
  RepositoryIndexStatusResponse,
  RepositoryIndexTriggerResponse,
  RepositoryView,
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

// --- Phase 4: Investigation & Repository Parsers ---

const VALID_INV_STATUSES: ReadonlySet<string> = new Set([
  "QUEUED",
  "RUNNING",
  "COMPLETED",
  "FAILED",
  "CANCELLED",
]);
const VALID_INV_CONFIDENCES: ReadonlySet<string> = new Set([
  "HIGH",
  "MEDIUM",
  "LOW",
  "INSUFFICIENT",
]);
const VALID_EVIDENCE_TYPES: ReadonlySet<string> = new Set([
  "LOG",
  "TRACE",
  "METRIC",
  "SOURCE_CODE",
  "STACK_TRACE",
  "GIT_COMMIT",
  "GIT_DIFF",
  "SERVICE_DEPENDENCY",
  "DOCUMENTATION",
]);
const VALID_FEEDBACK_TYPES: ReadonlySet<string> = new Set([
  "USEFUL",
  "INCORRECT",
  "NEEDS_MORE_INVESTIGATION",
  "CONFIRM_ROOT_CAUSE",
]);
const VALID_REPO_STATUSES: ReadonlySet<string> = new Set([
  "PENDING",
  "INDEXING",
  "READY",
  "FAILED",
]);
const VALID_INDEX_RUN_STATUSES: ReadonlySet<string> = new Set([
  "QUEUED",
  "RUNNING",
  "COMPLETED",
  "FAILED",
]);

function expectEnum<T extends string>(
  value: unknown,
  allowed: ReadonlySet<string>,
  label: string
): T {
  const str = expectString(value, label);
  if (!allowed.has(str)) {
    throw new ResponseParseError(`Unexpected enum value '${str}' for ${label}`);
  }
  return str as T;
}

function expectNullableEnum<T extends string>(
  value: unknown,
  allowed: ReadonlySet<string>,
  label: string
): T | null {
  if (value === null || value === undefined) return null;
  return expectEnum<T>(value, allowed, label);
}

export function parseOffsetPage<T>(
  raw: unknown,
  parseItem: (item: unknown) => T,
  label: string
): OffsetPageResponse<T> {
  const obj = expectRecord(raw, label);
  if (!Array.isArray(obj.items)) {
    throw new ResponseParseError(`Expected items array in ${label}`);
  }
  return {
    items: obj.items.map((item) => parseItem(item)),
    total: expectNumber(obj.total, `${label}.total`),
    limit: expectNumber(obj.limit, `${label}.limit`),
    offset: expectNumber(obj.offset, `${label}.offset`),
  };
}

export function parseInvestigationSummary(raw: unknown): InvestigationSummary {
  const obj = expectRecord(raw, "InvestigationSummary");
  return {
    id: expectNumber(obj.id, "investigation.id"),
    incident_id: expectNumber(obj.incident_id, "investigation.incident_id"),
    repository_id: expectNullableNumber(obj.repository_id, "investigation.repository_id"),
    status: expectEnum<InvestigationStatus>(obj.status, VALID_INV_STATUSES, "investigation.status"),
    completed_without_llm: expectBoolean(
      obj.completed_without_llm,
      "investigation.completed_without_llm"
    ),
    cancel_requested: expectBoolean(obj.cancel_requested, "investigation.cancel_requested"),
    trigger_reason: expectString(obj.trigger_reason, "investigation.trigger_reason"),
    triggered_by: expectNullableNumber(obj.triggered_by, "investigation.triggered_by"),
    provider_name: expectNullableString(obj.provider_name, "investigation.provider_name"),
    model_name: expectNullableString(obj.model_name, "investigation.model_name"),
    prompt_version: expectNullableString(obj.prompt_version, "investigation.prompt_version"),
    graph_version: expectString(obj.graph_version, "investigation.graph_version"),
    prompt_tokens: expectNumber(obj.prompt_tokens, "investigation.prompt_tokens"),
    completion_tokens: expectNumber(obj.completion_tokens, "investigation.completion_tokens"),
    total_tokens: expectNumber(obj.total_tokens, "investigation.total_tokens"),
    llm_calls: expectNumber(obj.llm_calls, "investigation.llm_calls"),
    graph_steps: expectNumber(obj.graph_steps, "investigation.graph_steps"),
    estimated_cost_usd: expectNumber(obj.estimated_cost_usd, "investigation.estimated_cost_usd"),
    confidence: expectNullableEnum<InvestigationConfidence>(
      obj.confidence,
      VALID_INV_CONFIDENCES,
      "investigation.confidence"
    ),
    summary: expectNullableString(obj.summary, "investigation.summary"),
    error_class: expectNullableString(obj.error_class, "investigation.error_class"),
    started_at: expectNullableString(obj.started_at, "investigation.started_at"),
    finished_at: expectNullableString(obj.finished_at, "investigation.finished_at"),
    created_at: expectNullableString(obj.created_at, "investigation.created_at"),
  };
}

function parseCodeReference(raw: unknown): InvestigationCodeReference {
  const obj = expectRecord(raw, "InvestigationCodeReference");
  return {
    path: expectString(obj.path, "code_ref.path"),
    start_line: expectNumber(obj.start_line, "code_ref.start_line"),
    end_line: expectNumber(obj.end_line, "code_ref.end_line"),
    symbol_name: expectNullableString(obj.symbol_name, "code_ref.symbol_name"),
    commit_hash: expectNullableString(obj.commit_hash, "code_ref.commit_hash"),
  };
}

export function parseInvestigationHypothesis(raw: unknown): InvestigationHypothesisView {
  const obj = expectRecord(raw, "InvestigationHypothesisView");
  const breakdownRaw = expectObject(obj.confidence_breakdown, "hypothesis.confidence_breakdown");
  const confidence_breakdown: Record<string, number> = {};
  for (const [k, v] of Object.entries(breakdownRaw)) {
    if (typeof v === "number" && Number.isFinite(v)) {
      confidence_breakdown[k] = v;
    }
  }
  const refsRaw = Array.isArray(obj.code_references) ? obj.code_references : [];
  return {
    id: expectNumber(obj.id, "hypothesis.id"),
    investigation_id: expectNumber(obj.investigation_id, "hypothesis.investigation_id"),
    rank: expectNumber(obj.rank, "hypothesis.rank"),
    title: expectString(obj.title, "hypothesis.title"),
    summary: expectString(obj.summary, "hypothesis.summary"),
    confidence: expectEnum<InvestigationConfidence>(
      obj.confidence,
      VALID_INV_CONFIDENCES,
      "hypothesis.confidence"
    ),
    confidence_score: expectNumber(obj.confidence_score, "hypothesis.confidence_score"),
    confidence_breakdown,
    model_self_certainty: expectNullableString(
      obj.model_self_certainty,
      "hypothesis.model_self_certainty"
    ),
    supporting_evidence_ids: expectStringArray(
      obj.supporting_evidence_ids,
      "hypothesis.supporting_evidence_ids"
    ),
    contradicting_evidence_ids: expectStringArray(
      obj.contradicting_evidence_ids,
      "hypothesis.contradicting_evidence_ids"
    ),
    code_references: refsRaw.map(parseCodeReference),
    commit_hashes: expectStringArray(obj.commit_hashes, "hypothesis.commit_hashes"),
    recommended_actions: expectStringArray(
      obj.recommended_actions,
      "hypothesis.recommended_actions"
    ),
    recommended_tests: expectStringArray(obj.recommended_tests, "hypothesis.recommended_tests"),
    created_at: expectNullableString(obj.created_at, "hypothesis.created_at"),
  };
}

export function parseInvestigationEvidence(raw: unknown): InvestigationEvidenceView {
  const obj = expectRecord(raw, "InvestigationEvidenceView");
  return {
    id: expectNumber(obj.id, "evidence.id"),
    investigation_id: expectNumber(obj.investigation_id, "evidence.investigation_id"),
    evidence_id: expectString(obj.evidence_id, "evidence.evidence_id"),
    evidence_type: expectEnum<InvestigationEvidenceType>(
      obj.evidence_type,
      VALID_EVIDENCE_TYPES,
      "evidence.evidence_type"
    ),
    source_reference: expectString(obj.source_reference, "evidence.source_reference"),
    observed_at: expectNullableString(obj.observed_at, "evidence.observed_at"),
    repository_id: expectNullableNumber(obj.repository_id, "evidence.repository_id"),
    file_path: expectNullableString(obj.file_path, "evidence.file_path"),
    start_line: expectNullableNumber(obj.start_line, "evidence.start_line"),
    end_line: expectNullableNumber(obj.end_line, "evidence.end_line"),
    relevance_score: expectNumber(obj.relevance_score, "evidence.relevance_score"),
    provenance_hash: expectString(obj.provenance_hash, "evidence.provenance_hash"),
    explanation: expectString(obj.explanation, "evidence.explanation"),
    symbol_name: expectNullableString(obj.symbol_name, "evidence.symbol_name"),
    commit_hash: expectNullableString(obj.commit_hash, "evidence.commit_hash"),
    excerpt: typeof obj.excerpt === "string" ? obj.excerpt : "",
  };
}

function parseReportBody(raw: unknown): InvestigationReportBody {
  const obj = expectObject(raw, "InvestigationReportBody");
  const rejectedRaw = Array.isArray(obj.rejected_hypotheses) ? obj.rejected_hypotheses : [];
  const rejected_hypotheses = rejectedRaw
    .filter((item): item is Record<string, unknown> => isRecord(item))
    .map((item) => ({
      title: typeof item.title === "string" ? item.title : "Rejected hypothesis",
      reasons: Array.isArray(item.reasons)
        ? item.reasons.filter((r): r is string => typeof r === "string")
        : [],
    }));

  let git_summary: InvestigationReportBody["git_summary"] = null;
  if (isRecord(obj.git_summary)) {
    const topRaw = Array.isArray(obj.git_summary.top_commits) ? obj.git_summary.top_commits : [];
    git_summary = {
      head_commit: expectNullableString(obj.git_summary.head_commit, "git_summary.head_commit"),
      commits_analyzed:
        typeof obj.git_summary.commits_analyzed === "number" ? obj.git_summary.commits_analyzed : 0,
      top_commits: topRaw
        .filter((c): c is Record<string, unknown> => isRecord(c))
        .map((c) => ({
          commit_hash: typeof c.commit_hash === "string" ? c.commit_hash : "",
          short_hash: typeof c.short_hash === "string" ? c.short_hash : "",
          suspicion_score: typeof c.suspicion_score === "number" ? c.suspicion_score : 0,
          is_causal_assertion: Boolean(c.is_causal_assertion),
          subject: typeof c.subject === "string" ? c.subject : "",
        })),
    };
  }

  const stringList = (v: unknown): string[] =>
    Array.isArray(v) ? v.filter((item): item is string => typeof item === "string") : [];

  return {
    schema_version: typeof obj.schema_version === "number" ? obj.schema_version : null,
    graph_version: typeof obj.graph_version === "string" ? obj.graph_version : null,
    prompt_version: typeof obj.prompt_version === "string" ? obj.prompt_version : null,
    completed_without_llm: Boolean(obj.completed_without_llm),
    incident_id: typeof obj.incident_id === "number" ? obj.incident_id : null,
    primary_service: typeof obj.primary_service === "string" ? obj.primary_service : null,
    overall_confidence:
      typeof obj.overall_confidence === "string" && VALID_INV_CONFIDENCES.has(obj.overall_confidence)
        ? (obj.overall_confidence as InvestigationConfidence)
        : null,
    summary: typeof obj.summary === "string" ? obj.summary : null,
    insufficient_evidence: Boolean(obj.insufficient_evidence),
    observed_facts: stringList(obj.observed_facts),
    unknowns: stringList(obj.unknowns),
    security_notes: stringList(obj.security_notes),
    rejected_hypotheses,
    dependency_context: stringList(obj.dependency_context),
    git_summary,
    truncation_notes: stringList(obj.truncation_notes),
  };
}

export function parseInvestigationReport(raw: unknown): InvestigationReportResponse {
  const obj = expectRecord(raw, "InvestigationReportResponse");
  return {
    investigation_id: expectNumber(obj.investigation_id, "report.investigation_id"),
    incident_id: expectNumber(obj.incident_id, "report.incident_id"),
    status: expectEnum<InvestigationStatus>(obj.status, VALID_INV_STATUSES, "report.status"),
    confidence: expectNullableEnum<InvestigationConfidence>(
      obj.confidence,
      VALID_INV_CONFIDENCES,
      "report.confidence"
    ),
    completed_without_llm: expectBoolean(
      obj.completed_without_llm,
      "report.completed_without_llm"
    ),
    summary: expectNullableString(obj.summary, "report.summary"),
    report: parseReportBody(obj.report),
  };
}

export function parseInvestigationHandoff(raw: unknown): InvestigationHandoffResponse {
  const obj = expectRecord(raw, "InvestigationHandoffResponse");
  const evRefsRaw = Array.isArray(obj.evidence_refs) ? obj.evidence_refs : [];
  const excerptsRaw = Array.isArray(obj.excerpts) ? obj.excerpts : [];
  const repoObj = isRecord(obj.repository)
    ? {
        id: expectNumber(obj.repository.id, "handoff.repository.id"),
        name: expectString(obj.repository.name, "handoff.repository.name"),
        default_branch: expectString(
          obj.repository.default_branch,
          "handoff.repository.default_branch"
        ),
        indexed_commit: expectNullableString(
          obj.repository.indexed_commit,
          "handoff.repository.indexed_commit"
        ),
      }
    : null;

  return {
    schema_version: expectNumber(obj.schema_version, "handoff.schema_version"),
    read_only: expectBoolean(obj.read_only, "handoff.read_only"),
    phase5_execution_enabled: expectBoolean(
      obj.phase5_execution_enabled,
      "handoff.phase5_execution_enabled"
    ),
    investigation_id: expectNumber(obj.investigation_id, "handoff.investigation_id"),
    incident_id: expectNumber(obj.incident_id, "handoff.incident_id"),
    status: expectEnum<InvestigationStatus>(obj.status, VALID_INV_STATUSES, "handoff.status"),
    confidence: expectEnum<InvestigationConfidence>(
      obj.confidence,
      VALID_INV_CONFIDENCES,
      "handoff.confidence"
    ),
    selected_hypothesis:
      obj.selected_hypothesis !== null && obj.selected_hypothesis !== undefined
        ? parseInvestigationHypothesis(obj.selected_hypothesis)
        : null,
    evidence_refs: evRefsRaw.map((ref) => {
      const rec = expectRecord(ref, "handoff.evidence_ref");
      return {
        evidence_id: expectString(rec.evidence_id, "handoff.evidence_ref.evidence_id"),
        evidence_type: expectEnum<InvestigationEvidenceType>(
          rec.evidence_type,
          VALID_EVIDENCE_TYPES,
          "handoff.evidence_ref.evidence_type"
        ),
        source_reference: expectString(
          rec.source_reference,
          "handoff.evidence_ref.source_reference"
        ),
        provenance_hash: expectString(rec.provenance_hash, "handoff.evidence_ref.provenance_hash"),
      };
    }),
    repository: repoObj,
    files: expectStringArray(obj.files, "handoff.files"),
    symbols: expectStringArray(obj.symbols, "handoff.symbols"),
    excerpts: excerptsRaw.map((ex) => {
      const rec = expectRecord(ex, "handoff.excerpt");
      return {
        evidence_id: expectString(rec.evidence_id, "handoff.excerpt.evidence_id"),
        evidence_type: expectEnum<InvestigationEvidenceType>(
          rec.evidence_type,
          VALID_EVIDENCE_TYPES,
          "handoff.excerpt.evidence_type"
        ),
        file_path: expectNullableString(rec.file_path, "handoff.excerpt.file_path"),
        start_line: expectNullableNumber(rec.start_line, "handoff.excerpt.start_line"),
        end_line: expectNullableNumber(rec.end_line, "handoff.excerpt.end_line"),
        excerpt: expectString(rec.excerpt, "handoff.excerpt.excerpt"),
      };
    }),
    commits: expectStringArray(obj.commits, "handoff.commits"),
    recommended_actions: expectStringArray(obj.recommended_actions, "handoff.recommended_actions"),
    recommended_tests: expectStringArray(obj.recommended_tests, "handoff.recommended_tests"),
    uncertainties: expectStringArray(obj.uncertainties, "handoff.uncertainties"),
    security_notes: expectStringArray(obj.security_notes, "handoff.security_notes"),
  };
}

export function parseInvestigationFeedback(raw: unknown): InvestigationFeedbackView {
  const obj = expectRecord(raw, "InvestigationFeedbackView");
  return {
    id: expectNumber(obj.id, "feedback.id"),
    investigation_id: expectNumber(obj.investigation_id, "feedback.investigation_id"),
    hypothesis_id: expectNullableNumber(obj.hypothesis_id, "feedback.hypothesis_id"),
    user_id: expectNumber(obj.user_id, "feedback.user_id"),
    feedback_type: expectEnum<InvestigationFeedbackType>(
      obj.feedback_type,
      VALID_FEEDBACK_TYPES,
      "feedback.feedback_type"
    ),
    comment: expectNullableString(obj.comment, "feedback.comment"),
    created_at: expectNullableString(obj.created_at, "feedback.created_at"),
  };
}

export function parseRepositoryView(raw: unknown): RepositoryView {
  const obj = expectRecord(raw, "RepositoryView");
  const pmRaw = expectObject(obj.path_mappings, "repository.path_mappings");
  const path_mappings: Record<string, string> = {};
  for (const [k, v] of Object.entries(pmRaw)) {
    if (typeof v === "string") {
      path_mappings[k] = v;
    }
  }
  return {
    id: expectNumber(obj.id, "repository.id"),
    name: expectString(obj.name, "repository.name"),
    provider: expectString(obj.provider, "repository.provider"),
    default_branch: expectString(obj.default_branch, "repository.default_branch"),
    indexed_commit: expectNullableString(obj.indexed_commit, "repository.indexed_commit"),
    languages: expectStringArray(obj.languages, "repository.languages"),
    index_status: expectEnum<RepositoryIndexStatus>(
      obj.index_status,
      VALID_REPO_STATUSES,
      "repository.index_status"
    ),
    path_mappings,
    last_indexed_at: expectNullableString(obj.last_indexed_at, "repository.last_indexed_at"),
    last_error_class: expectNullableString(obj.last_error_class, "repository.last_error_class"),
    created_by: expectNullableNumber(obj.created_by, "repository.created_by"),
    created_at: expectNullableString(obj.created_at, "repository.created_at"),
  };
}

export function parseRepositoryIndexTrigger(raw: unknown): RepositoryIndexTriggerResponse {
  const obj = expectRecord(raw, "RepositoryIndexTriggerResponse");
  return {
    index_run_id: expectNumber(obj.index_run_id, "indexTrigger.index_run_id"),
    repository_id: expectNumber(obj.repository_id, "indexTrigger.repository_id"),
    commit_hash: expectString(obj.commit_hash, "indexTrigger.commit_hash"),
    status: expectEnum<IndexRunStatus>(obj.status, VALID_INDEX_RUN_STATUSES, "indexTrigger.status"),
  };
}

function parseIndexRun(raw: unknown): RepositoryIndexRunView {
  const obj = expectRecord(raw, "RepositoryIndexRunView");
  return {
    id: expectNumber(obj.id, "indexRun.id"),
    commit_hash: expectString(obj.commit_hash, "indexRun.commit_hash"),
    status: expectEnum<IndexRunStatus>(obj.status, VALID_INDEX_RUN_STATUSES, "indexRun.status"),
    files_scanned: expectNumber(obj.files_scanned, "indexRun.files_scanned"),
    files_indexed: expectNumber(obj.files_indexed, "indexRun.files_indexed"),
    files_skipped: expectNumber(obj.files_skipped, "indexRun.files_skipped"),
    files_deleted: expectNumber(obj.files_deleted, "indexRun.files_deleted"),
    chunks_upserted: expectNumber(obj.chunks_upserted, "indexRun.chunks_upserted"),
    chunks_deleted: expectNumber(obj.chunks_deleted, "indexRun.chunks_deleted"),
    error_class: expectNullableString(obj.error_class, "indexRun.error_class"),
    started_at: expectNullableString(obj.started_at, "indexRun.started_at"),
    finished_at: expectNullableString(obj.finished_at, "indexRun.finished_at"),
  };
}

export function parseRepositoryIndexStatus(raw: unknown): RepositoryIndexStatusResponse {
  const obj = expectRecord(raw, "RepositoryIndexStatusResponse");
  return {
    repository_id: expectNumber(obj.repository_id, "indexStatus.repository_id"),
    name: expectString(obj.name, "indexStatus.name"),
    index_status: expectEnum<RepositoryIndexStatus>(
      obj.index_status,
      VALID_REPO_STATUSES,
      "indexStatus.index_status"
    ),
    indexed_commit: expectNullableString(obj.indexed_commit, "indexStatus.indexed_commit"),
    last_indexed_at: expectNullableString(obj.last_indexed_at, "indexStatus.last_indexed_at"),
    last_error_class: expectNullableString(obj.last_error_class, "indexStatus.last_error_class"),
    latest_run:
      obj.latest_run !== null && obj.latest_run !== undefined
        ? parseIndexRun(obj.latest_run)
        : null,
  };
}
