export type UserRole = "analyst" | "admin";

export interface AuthUser {
  id: number;
  email: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
}

export type IncidentStatus =
  | "DETECTED"
  | "INVESTIGATING"
  | "ACKNOWLEDGED"
  | "MITIGATING"
  | "RESOLVED"
  | "CLOSED";

export type IncidentSeverity =
  | "SEV-1"
  | "SEV-2"
  | "SEV-3"
  | "SEV-4"
  | "INFORMATIONAL";

export type CriticalityTier = "critical" | "high" | "medium" | "low";
export type ServiceHealthState = "healthy" | "degraded" | "unhealthy" | "unknown";

export type DetectorType =
  | "error_rate_spike"
  | "http_5xx_spike"
  | "latency_degradation"
  | "exception_frequency"
  | "service_unavailable"
  | "database_failure_pattern"
  | "dependency_degradation"
  | "repeated_critical_events";

export interface IncidentView {
  id: number;
  rule_id: string;
  title: string;
  description: string;
  primary_service: string;
  affected_services: string[];
  status: IncidentStatus;
  severity: IncidentSeverity;
  severity_reason: Record<string, unknown>;
  evidence: Record<string, unknown>;
  fingerprint: string | null;
  baseline_value: number | null;
  observed_value: number | null;
  anomaly_score: number | null;
  is_test: boolean;
  assignee_id: number | null;
  event_count: number;
  occurrence_count: number;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  detected_at: string;
}

export interface PageResponse<T> {
  items: T[];
  page: number;
  page_size: number;
  total: number;
  has_more: boolean;
}

export interface IncidentStatistics {
  active_by_severity: Record<string, number>;
  active_by_service: Array<{ service: string; count: number }>;
  resolved_over_time: Array<{ date: string; count: number }>;
  mtta_seconds: number | null;
  mttr_seconds: number | null;
  window_days: number;
}

export interface IncidentEventExcerpt {
  event_id: string;
  timestamp: string;
  service_name: string;
  severity: string;
  event_type: string;
  excerpt: string;
  trace_id: string | null;
  fingerprint: string;
  redaction_applied: boolean;
}

export interface IncidentTimelineEntry {
  id: number;
  action: string;
  actor_type: string;
  actor_id: number | null;
  from_state: string | null;
  to_state: string | null;
  old_severity: string | null;
  new_severity: string | null;
  reason: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface RelatedIncidentItem {
  incident: IncidentView;
  confidence: "DIRECT" | "STRONG" | "WEAK";
  method: string;
  evidence: Record<string, unknown>;
  created_at: string;
}

export interface ServiceRegistryItem {
  service_name: string;
  criticality_tier: CriticalityTier;
  expects_heartbeat: boolean;
  heartbeat_interval_seconds: number;
  first_seen_at: string;
  last_seen_at: string;
  is_test: boolean;
}

export interface ServiceHealth {
  service_name: string;
  health: ServiceHealthState;
  criticality_tier: CriticalityTier;
  expects_heartbeat: boolean;
  last_telemetry_at: string | null;
  stale_after_seconds: number;
}

export interface ServiceDependencyEdge {
  source_service: string;
  target_service: string;
  kind: string;
  directed: boolean;
  first_seen_at: string;
  last_seen_at: string;
  observation_count: number;
  evidence_type: string;
}

export interface DetectionRuleView {
  rule_id: string;
  name: string;
  description: string;
  detector_type: DetectorType;
  enabled: boolean;
  applicable_services: string[];
  window_minutes: number;
  params: Record<string, unknown>;
  severity_mapping: Record<string, unknown>;
  cooldown_seconds: number;
  recovery_params: Record<string, unknown>;
  version: number;
  updated_by: number | null;
  created_by: number | null;
  created_at: string;
  updated_at: string;
}

export interface DetectionStatusResponse {
  status: string;
  worker: {
    worker_name: string;
    last_tick_at: string | null;
    events_processed: number;
    signals_processed: number;
    rejected_count: number;
    evaluation_duration_ms: number;
    detection_latency_ms: number;
    incidents_created: number;
    incidents_updated: number;
    duplicate_matches: number;
    dlq_count: number;
    last_error_class: string | null;
    updated_at: string;
  } | null;
}

export interface TelemetryEventItem {
  id: number;
  event_id: string;
  timestamp: string;
  ingested_at: string;
  service_name: string;
  environment: string;
  severity: string;
  message: string;
  logger_name: string | null;
  event_type: string;
  trace_id: string | null;
  span_id: string | null;
  correlation_id: string | null;
  request_id: string | null;
  exception_type: string | null;
  sanitized_stack_trace: string | null;
  source: string | null;
  fingerprint: string;
  grouping_key: string | null;
  schema_version: number;
  redaction_applied: boolean;
  redaction_summary: Record<string, number>;
  metadata: Record<string, unknown>;
}

export interface TelemetryEventsPage {
  items: TelemetryEventItem[];
  limit: number;
  offset: number;
  has_more: boolean;
}
