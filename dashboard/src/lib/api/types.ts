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

// --- Phase 4: AI Investigation Engine & Repositories ---

export type InvestigationStatus =
  | "QUEUED"
  | "RUNNING"
  | "COMPLETED"
  | "FAILED"
  | "CANCELLED";

export type InvestigationConfidence =
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INSUFFICIENT";

export type InvestigationEvidenceType =
  | "LOG"
  | "TRACE"
  | "METRIC"
  | "SOURCE_CODE"
  | "STACK_TRACE"
  | "GIT_COMMIT"
  | "GIT_DIFF"
  | "SERVICE_DEPENDENCY"
  | "DOCUMENTATION";

export type InvestigationFeedbackType =
  | "USEFUL"
  | "INCORRECT"
  | "NEEDS_MORE_INVESTIGATION"
  | "CONFIRM_ROOT_CAUSE";

export type RepositoryIndexStatus = "PENDING" | "INDEXING" | "READY" | "FAILED";
export type IndexRunStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED";

export interface OffsetPageResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface InvestigationSummary {
  id: number;
  incident_id: number;
  repository_id: number | null;
  status: InvestigationStatus;
  completed_without_llm: boolean;
  cancel_requested: boolean;
  trigger_reason: string;
  triggered_by: number | null;
  provider_name: string | null;
  model_name: string | null;
  prompt_version: string | null;
  graph_version: string;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  llm_calls: number;
  graph_steps: number;
  estimated_cost_usd: number;
  confidence: InvestigationConfidence | null;
  summary: string | null;
  error_class: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string | null;
}

export interface InvestigationCodeReference {
  path: string;
  start_line: number;
  end_line: number;
  symbol_name: string | null;
  commit_hash: string | null;
}

export interface InvestigationHypothesisView {
  id: number;
  investigation_id: number;
  rank: number;
  title: string;
  summary: string;
  confidence: InvestigationConfidence;
  confidence_score: number;
  confidence_breakdown: Record<string, number>;
  model_self_certainty: string | null;
  supporting_evidence_ids: string[];
  contradicting_evidence_ids: string[];
  code_references: InvestigationCodeReference[];
  commit_hashes: string[];
  recommended_actions: string[];
  recommended_tests: string[];
  created_at: string | null;
}

export interface InvestigationEvidenceView {
  id: number;
  investigation_id: number;
  evidence_id: string;
  evidence_type: InvestigationEvidenceType;
  source_reference: string;
  observed_at: string | null;
  repository_id: number | null;
  file_path: string | null;
  start_line: number | null;
  end_line: number | null;
  relevance_score: number;
  provenance_hash: string;
  explanation: string;
  symbol_name: string | null;
  commit_hash: string | null;
  excerpt: string;
}

export interface GitTopCommitSummary {
  commit_hash: string;
  short_hash: string;
  suspicion_score: number;
  is_causal_assertion: boolean;
  subject: string;
}

export interface InvestigationReportBody {
  schema_version: number | null;
  graph_version: string | null;
  prompt_version: string | null;
  completed_without_llm: boolean;
  incident_id: number | null;
  primary_service: string | null;
  overall_confidence: InvestigationConfidence | null;
  summary: string | null;
  insufficient_evidence: boolean;
  observed_facts: string[];
  unknowns: string[];
  security_notes: string[];
  rejected_hypotheses: Array<{ title: string; reasons: string[] }>;
  dependency_context: string[];
  git_summary: {
    head_commit: string | null;
    commits_analyzed: number;
    top_commits: GitTopCommitSummary[];
  } | null;
  truncation_notes: string[];
}

export interface InvestigationReportResponse {
  investigation_id: number;
  incident_id: number;
  status: InvestigationStatus;
  confidence: InvestigationConfidence | null;
  completed_without_llm: boolean;
  summary: string | null;
  report: InvestigationReportBody;
}

export interface InvestigationHandoffResponse {
  schema_version: number;
  read_only: boolean;
  phase5_execution_enabled: boolean;
  investigation_id: number;
  incident_id: number;
  status: InvestigationStatus;
  confidence: InvestigationConfidence;
  selected_hypothesis: InvestigationHypothesisView | null;
  evidence_refs: Array<{
    evidence_id: string;
    evidence_type: InvestigationEvidenceType;
    source_reference: string;
    provenance_hash: string;
  }>;
  repository: {
    id: number;
    name: string;
    default_branch: string;
    indexed_commit: string | null;
  } | null;
  files: string[];
  symbols: string[];
  excerpts: Array<{
    evidence_id: string;
    evidence_type: InvestigationEvidenceType;
    file_path: string | null;
    start_line: number | null;
    end_line: number | null;
    excerpt: string;
  }>;
  commits: string[];
  recommended_actions: string[];
  recommended_tests: string[];
  uncertainties: string[];
  security_notes: string[];
}

export interface InvestigationFeedbackView {
  id: number;
  investigation_id: number;
  hypothesis_id: number | null;
  user_id: number;
  feedback_type: InvestigationFeedbackType;
  comment: string | null;
  created_at: string | null;
}

export interface RepositoryView {
  id: number;
  name: string;
  provider: string;
  default_branch: string;
  indexed_commit: string | null;
  languages: string[];
  index_status: RepositoryIndexStatus;
  path_mappings: Record<string, string>;
  last_indexed_at: string | null;
  last_error_class: string | null;
  created_by: number | null;
  created_at: string | null;
}

export interface RepositoryIndexTriggerResponse {
  index_run_id: number;
  repository_id: number;
  commit_hash: string;
  status: IndexRunStatus;
}

export interface RepositoryIndexRunView {
  id: number;
  commit_hash: string;
  status: IndexRunStatus;
  files_scanned: number;
  files_indexed: number;
  files_skipped: number;
  files_deleted: number;
  chunks_upserted: number;
  chunks_deleted: number;
  error_class: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface RepositoryIndexStatusResponse {
  repository_id: number;
  name: string;
  index_status: RepositoryIndexStatus;
  indexed_commit: string | null;
  last_indexed_at: string | null;
  last_error_class: string | null;
  latest_run: RepositoryIndexRunView | null;
}
