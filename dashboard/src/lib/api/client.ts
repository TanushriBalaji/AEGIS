import {
  ResponseParseError,
  parseAuthUser,
  parseDetectionRule,
  parseDetectionStatus,
  parseIncidentEventExcerpt,
  parseIncidentStatistics,
  parseIncidentTimelineEntry,
  parseIncidentView,
  parseInvestigationEvidence,
  parseInvestigationFeedback,
  parseInvestigationHandoff,
  parseInvestigationHypothesis,
  parseInvestigationReport,
  parseInvestigationSummary,
  parseOffsetPage,
  parsePage,
  parseRelatedIncidentItem,
  parseRepositoryIndexStatus,
  parseRepositoryIndexTrigger,
  parseRepositoryView,
  parseServiceDependencyEdge,
  parseServiceHealth,
  parseServiceRegistryItem,
  parseTelemetryEventsPage,
  parseTokenResponse,
} from "./parsers";
import type {
  AuthUser,
  CriticalityTier,
  DetectionRuleView,
  DetectionStatusResponse,
  IncidentEventExcerpt,
  IncidentSeverity,
  IncidentStatistics,
  IncidentTimelineEntry,
  IncidentView,
  InvestigationEvidenceView,
  InvestigationFeedbackType,
  InvestigationFeedbackView,
  InvestigationHandoffResponse,
  InvestigationHypothesisView,
  InvestigationReportResponse,
  InvestigationSummary,
  OffsetPageResponse,
  PageResponse,
  RelatedIncidentItem,
  RepositoryIndexStatusResponse,
  RepositoryIndexTriggerResponse,
  RepositoryView,
  ServiceDependencyEdge,
  ServiceHealth,
  ServiceRegistryItem,
  TelemetryEventsPage,
  TokenResponse,
} from "./types";

export interface FieldValidationError {
  loc: string[];
  msg: string;
  type: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code:
    | "UNAUTHORIZED"
    | "FORBIDDEN"
    | "NOT_FOUND"
    | "CONFLICT"
    | "VALIDATION"
    | "RATE_LIMITED"
    | "SERVICE_UNAVAILABLE"
    | "NETWORK"
    | "TIMEOUT"
    | "INVALID_RESPONSE"
    | "UNKNOWN";
  readonly retryAfterSeconds: number | null;
  readonly fieldErrors: FieldValidationError[];

  constructor(
    message: string,
    status: number,
    code: ApiError["code"],
    options?: {
      retryAfterSeconds?: number | null;
      fieldErrors?: FieldValidationError[];
    }
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = options?.retryAfterSeconds ?? null;
    this.fieldErrors = options?.fieldErrors ?? [];
  }
}

type UnauthorizedListener = () => void;

const DEFAULT_TIMEOUT_MS = 15_000;

let tokenProvider: () => string | null = () => null;
let unauthorizedListener: UnauthorizedListener | null = null;

export function configureApiAuth(options: {
  getToken: () => string | null;
  onUnauthorized: UnauthorizedListener;
}): void {
  tokenProvider = options.getToken;
  unauthorizedListener = options.onUnauthorized;
}

function extractRetryAfter(headers: Headers): number | null {
  const raw = headers.get("retry-after");
  if (!raw) return null;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

function parseErrorBody(body: unknown): {
  detailText: string | null;
  fieldErrors: FieldValidationError[];
} {
  if (typeof body !== "object" || body === null) {
    return { detailText: null, fieldErrors: [] };
  }
  const detail = (body as Record<string, unknown>).detail;
  if (typeof detail === "string" && detail.trim()) {
    return { detailText: detail.trim(), fieldErrors: [] };
  }
  if (Array.isArray(detail)) {
    const fieldErrors: FieldValidationError[] = [];
    for (const item of detail) {
      if (typeof item === "object" && item !== null) {
        const rec = item as Record<string, unknown>;
        const loc = Array.isArray(rec.loc)
          ? rec.loc.map((part) => String(part))
          : [];
        const msg = typeof rec.msg === "string" ? rec.msg : "Invalid value";
        const type = typeof rec.type === "string" ? rec.type : "validation_error";
        fieldErrors.push({ loc, msg, type });
      }
    }
    const summary =
      fieldErrors.length > 0
        ? fieldErrors.map((e) => e.msg).join("; ")
        : "Validation failed";
    return { detailText: summary, fieldErrors };
  }
  return { detailText: null, fieldErrors: [] };
}

function normalizeHttpError(
  status: number,
  body: unknown,
  headers: Headers,
  skipUnauthorizedHook: boolean
): ApiError {
  const { detailText, fieldErrors } = parseErrorBody(body);
  const retryAfter = extractRetryAfter(headers);

  if (status === 401) {
    if (!skipUnauthorizedHook && unauthorizedListener) {
      unauthorizedListener();
    }
    return new ApiError(
      detailText ?? "Authentication required.",
      401,
      "UNAUTHORIZED"
    );
  }
  if (status === 403) {
    return new ApiError(
      detailText ?? "You do not have permission to perform this action.",
      403,
      "FORBIDDEN"
    );
  }
  if (status === 404) {
    return new ApiError(detailText ?? "Resource not found.", 404, "NOT_FOUND");
  }
  if (status === 409) {
    return new ApiError(
      detailText ?? "Action conflicts with the current resource state.",
      409,
      "CONFLICT"
    );
  }
  if (status === 422) {
    return new ApiError(
      detailText ?? "Request validation failed.",
      422,
      "VALIDATION",
      { fieldErrors }
    );
  }
  if (status === 429) {
    const suffix = retryAfter ? ` Retry after ${retryAfter}s.` : "";
    return new ApiError(
      `Too many requests.${suffix}`,
      429,
      "RATE_LIMITED",
      { retryAfterSeconds: retryAfter }
    );
  }
  if (status === 503) {
    return new ApiError(
      detailText ?? "Service temporarily unavailable.",
      503,
      "SERVICE_UNAVAILABLE",
      { retryAfterSeconds: retryAfter }
    );
  }
  return new ApiError(
    detailText ?? `Request failed with status ${status}.`,
    status,
    "UNKNOWN"
  );
}

interface RequestOptions<T> {
  method?: "GET" | "POST" | "PATCH";
  body?: unknown;
  formBody?: URLSearchParams;
  signal?: AbortSignal;
  timeoutMs?: number;
  authenticated?: boolean;
  skipUnauthorizedHook?: boolean;
  parse: (raw: unknown) => T;
}

async function apiRequest<T>(
  path: string,
  options: RequestOptions<T>
): Promise<T> {
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  const onExternalAbort = () => controller.abort();
  if (options.signal) {
    if (options.signal.aborted) {
      clearTimeout(timeoutId);
      throw new ApiError("Request aborted.", 0, "NETWORK");
    }
    options.signal.addEventListener("abort", onExternalAbort, { once: true });
  }

  const headers = new Headers();
  headers.set("Accept", "application/json");
  if (options.authenticated !== false) {
    const token = tokenProvider();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  let fetchBody: BodyInit | undefined;
  if (options.formBody) {
    headers.set("Content-Type", "application/x-www-form-urlencoded");
    fetchBody = options.formBody.toString();
  } else if (options.body !== undefined) {
    headers.set("Content-Type", "application/json");
    fetchBody = JSON.stringify(options.body);
  }

  try {
    const response = await fetch(path, {
      method: options.method ?? "GET",
      headers,
      body: fetchBody,
      signal: controller.signal,
      cache: "no-store",
    });

    const contentType = response.headers.get("content-type") ?? "";
    let payload: unknown = null;
    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
    }

    if (!response.ok) {
      throw normalizeHttpError(
        response.status,
        payload,
        response.headers,
        Boolean(options.skipUnauthorizedHook)
      );
    }

    try {
      return options.parse(payload);
    } catch (err) {
      if (err instanceof ResponseParseError) {
        throw new ApiError(
          `Unexpected response shape from server (${err.message}).`,
          response.status,
          "INVALID_RESPONSE"
        );
      }
      throw err;
    }
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      if (options.signal?.aborted) {
        throw new ApiError("Request cancelled.", 0, "NETWORK");
      }
      throw new ApiError("Request timed out.", 0, "TIMEOUT");
    }
    throw new ApiError(
      "Unable to reach the AEGIS API. Please check your connection.",
      0,
      "NETWORK"
    );
  } finally {
    clearTimeout(timeoutId);
    if (options.signal) {
      options.signal.removeEventListener("abort", onExternalAbort);
    }
  }
}

export const apiClient = {
  login(email: string, password: string, signal?: AbortSignal): Promise<TokenResponse> {
    const form = new URLSearchParams();
    form.set("username", email.trim());
    form.set("password", password);
    return apiRequest("/auth/login", {
      method: "POST",
      formBody: form,
      authenticated: false,
      skipUnauthorizedHook: true,
      signal,
      parse: parseTokenResponse,
    });
  },

  getMe(signal?: AbortSignal, tokenOverride?: string): Promise<AuthUser> {
    if (tokenOverride) {
      const prev = tokenProvider;
      tokenProvider = () => tokenOverride;
      return apiRequest("/auth/me", {
        signal,
        skipUnauthorizedHook: true,
        parse: parseAuthUser,
      }).finally(() => {
        tokenProvider = prev;
      });
    }
    return apiRequest("/auth/me", {
      signal,
      parse: parseAuthUser,
    });
  },

  listIncidents(
    params: URLSearchParams,
    signal?: AbortSignal
  ): Promise<PageResponse<IncidentView>> {
    const qs = params.toString();
    return apiRequest(`/api/v1/incidents${qs ? `?${qs}` : ""}`, {
      signal,
      parse: (raw) => parsePage(raw, parseIncidentView, "IncidentPage"),
    });
  },

  getIncidentStatistics(
    includeTest: boolean,
    signal?: AbortSignal
  ): Promise<IncidentStatistics> {
    const qs = includeTest ? "?include_test=true" : "";
    return apiRequest(`/api/v1/incidents/statistics${qs}`, {
      signal,
      parse: parseIncidentStatistics,
    });
  },

  getIncident(id: number, signal?: AbortSignal): Promise<IncidentView> {
    return apiRequest(`/api/v1/incidents/${encodeURIComponent(String(id))}`, {
      signal,
      parse: parseIncidentView,
    });
  },

  getIncidentEvents(
    id: number,
    page = 1,
    pageSize = 50,
    signal?: AbortSignal
  ): Promise<PageResponse<IncidentEventExcerpt>> {
    const qs = new URLSearchParams({
      page: String(page),
      page_size: String(pageSize),
    });
    return apiRequest(
      `/api/v1/incidents/${encodeURIComponent(String(id))}/events?${qs.toString()}`,
      {
        signal,
        parse: (raw) =>
          parsePage(raw, parseIncidentEventExcerpt, "IncidentEventsPage"),
      }
    );
  },

  getIncidentTimeline(
    id: number,
    page = 1,
    pageSize = 50,
    signal?: AbortSignal
  ): Promise<PageResponse<IncidentTimelineEntry>> {
    const qs = new URLSearchParams({
      page: String(page),
      page_size: String(pageSize),
    });
    return apiRequest(
      `/api/v1/incidents/${encodeURIComponent(String(id))}/timeline?${qs.toString()}`,
      {
        signal,
        parse: (raw) =>
          parsePage(raw, parseIncidentTimelineEntry, "IncidentTimelinePage"),
      }
    );
  },

  getRelatedIncidents(
    id: number,
    page = 1,
    pageSize = 50,
    signal?: AbortSignal
  ): Promise<PageResponse<RelatedIncidentItem>> {
    const qs = new URLSearchParams({
      page: String(page),
      page_size: String(pageSize),
    });
    return apiRequest(
      `/api/v1/incidents/${encodeURIComponent(String(id))}/related?${qs.toString()}`,
      {
        signal,
        parse: (raw) =>
          parsePage(raw, parseRelatedIncidentItem, "RelatedIncidentsPage"),
      }
    );
  },

  acknowledgeIncident(
    id: number,
    reason?: string,
    signal?: AbortSignal
  ): Promise<IncidentView> {
    return apiRequest(
      `/api/v1/incidents/${encodeURIComponent(String(id))}/acknowledge`,
      {
        method: "POST",
        body: reason && reason.trim() ? { reason: reason.trim() } : {},
        signal,
        parse: parseIncidentView,
      }
    );
  },

  assignIncident(
    id: number,
    assigneeId: number,
    reason?: string,
    signal?: AbortSignal
  ): Promise<IncidentView> {
    return apiRequest(
      `/api/v1/incidents/${encodeURIComponent(String(id))}/assign`,
      {
        method: "POST",
        body: {
          assignee_id: assigneeId,
          ...(reason && reason.trim() ? { reason: reason.trim() } : {}),
        },
        signal,
        parse: parseIncidentView,
      }
    );
  },

  resolveIncident(
    id: number,
    reason?: string,
    signal?: AbortSignal
  ): Promise<IncidentView> {
    return apiRequest(
      `/api/v1/incidents/${encodeURIComponent(String(id))}/resolve`,
      {
        method: "POST",
        body: reason && reason.trim() ? { reason: reason.trim() } : {},
        signal,
        parse: parseIncidentView,
      }
    );
  },

  closeIncident(
    id: number,
    reason: string,
    signal?: AbortSignal
  ): Promise<IncidentView> {
    return apiRequest(
      `/api/v1/incidents/${encodeURIComponent(String(id))}/close`,
      {
        method: "POST",
        body: { reason: reason.trim() },
        signal,
        parse: parseIncidentView,
      }
    );
  },

  overrideIncidentSeverity(
    id: number,
    severity: IncidentSeverity,
    reason: string,
    signal?: AbortSignal
  ): Promise<IncidentView> {
    return apiRequest(
      `/api/v1/incidents/${encodeURIComponent(String(id))}/severity`,
      {
        method: "POST",
        body: { severity, reason: reason.trim() },
        signal,
        parse: parseIncidentView,
      }
    );
  },

  listServices(
    params: URLSearchParams,
    signal?: AbortSignal
  ): Promise<PageResponse<ServiceRegistryItem>> {
    const qs = params.toString();
    return apiRequest(`/api/v1/services${qs ? `?${qs}` : ""}`, {
      signal,
      parse: (raw) => parsePage(raw, parseServiceRegistryItem, "ServicesPage"),
    });
  },

  getServiceHealth(
    serviceName: string,
    signal?: AbortSignal
  ): Promise<ServiceHealth> {
    return apiRequest(
      `/api/v1/services/${encodeURIComponent(serviceName)}/health`,
      {
        signal,
        parse: parseServiceHealth,
      }
    );
  },

  listServiceDependencies(
    includeTest: boolean,
    page = 1,
    pageSize = 200,
    signal?: AbortSignal
  ): Promise<PageResponse<ServiceDependencyEdge>> {
    const qs = new URLSearchParams({
      page: String(page),
      page_size: String(pageSize),
      ...(includeTest ? { include_test: "true" } : {}),
    });
    return apiRequest(`/api/v1/services/dependencies?${qs.toString()}`, {
      signal,
      parse: (raw) =>
        parsePage(raw, parseServiceDependencyEdge, "ServiceDependenciesPage"),
    });
  },

  patchServiceTier(
    serviceName: string,
    tier: CriticalityTier,
    signal?: AbortSignal
  ): Promise<{ service_name: string; criticality_tier: CriticalityTier }> {
    return apiRequest(
      `/api/v1/services/${encodeURIComponent(serviceName)}/tier`,
      {
        method: "PATCH",
        body: { criticality_tier: tier },
        signal,
        parse: (raw) => {
          if (typeof raw !== "object" || raw === null) {
            throw new ResponseParseError("Expected object for tier patch");
          }
          const rec = raw as Record<string, unknown>;
          return {
            service_name: String(rec.service_name ?? ""),
            criticality_tier: rec.criticality_tier as CriticalityTier,
          };
        },
      }
    );
  },

  getDetectionStatus(signal?: AbortSignal): Promise<DetectionStatusResponse> {
    return apiRequest("/api/v1/detection/status", {
      signal,
      parse: parseDetectionStatus,
    });
  },

  listDetectionRules(
    params: URLSearchParams,
    signal?: AbortSignal
  ): Promise<PageResponse<DetectionRuleView>> {
    const qs = params.toString();
    return apiRequest(`/api/v1/detection/rules${qs ? `?${qs}` : ""}`, {
      signal,
      parse: (raw) => parsePage(raw, parseDetectionRule, "DetectionRulesPage"),
    });
  },

  patchDetectionRule(
    ruleId: string,
    body: Record<string, unknown>,
    signal?: AbortSignal
  ): Promise<DetectionRuleView> {
    return apiRequest(
      `/api/v1/detection/rules/${encodeURIComponent(ruleId)}`,
      {
        method: "PATCH",
        body,
        signal,
        parse: parseDetectionRule,
      }
    );
  },

  listTelemetryEvents(
    params: URLSearchParams,
    signal?: AbortSignal
  ): Promise<TelemetryEventsPage> {
    const qs = params.toString();
    return apiRequest(`/api/v1/telemetry/events${qs ? `?${qs}` : ""}`, {
      signal,
      parse: parseTelemetryEventsPage,
    });
  },

  // --- Phase 4: Investigations & Repositories ---

  triggerInvestigation(
    incidentId: number,
    body?: { repository_id?: number; trigger_reason?: string; force?: boolean },
    signal?: AbortSignal
  ): Promise<InvestigationSummary> {
    return apiRequest(`/api/v1/incidents/${encodeURIComponent(String(incidentId))}/investigate`, {
      method: "POST",
      body: body ?? { trigger_reason: "manual" },
      signal,
      parse: parseInvestigationSummary,
    });
  },

  listInvestigations(
    params: URLSearchParams,
    signal?: AbortSignal
  ): Promise<OffsetPageResponse<InvestigationSummary>> {
    const qs = params.toString();
    return apiRequest(`/api/v1/investigations${qs ? `?${qs}` : ""}`, {
      signal,
      parse: (raw) => parseOffsetPage(raw, parseInvestigationSummary, "InvestigationsPage"),
    });
  },

  getInvestigation(investigationId: number, signal?: AbortSignal): Promise<InvestigationSummary> {
    return apiRequest(`/api/v1/investigations/${encodeURIComponent(String(investigationId))}`, {
      signal,
      parse: parseInvestigationSummary,
    });
  },

  getInvestigationHypotheses(
    investigationId: number,
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<OffsetPageResponse<InvestigationHypothesisView>> {
    const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) }).toString();
    return apiRequest(
      `/api/v1/investigations/${encodeURIComponent(String(investigationId))}/hypotheses?${qs}`,
      {
        signal,
        parse: (raw) => parseOffsetPage(raw, parseInvestigationHypothesis, "HypothesesPage"),
      }
    );
  },

  getInvestigationEvidence(
    investigationId: number,
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<OffsetPageResponse<InvestigationEvidenceView>> {
    const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) }).toString();
    return apiRequest(
      `/api/v1/investigations/${encodeURIComponent(String(investigationId))}/evidence?${qs}`,
      {
        signal,
        parse: (raw) => parseOffsetPage(raw, parseInvestigationEvidence, "EvidencePage"),
      }
    );
  },

  getInvestigationReport(
    investigationId: number,
    signal?: AbortSignal
  ): Promise<InvestigationReportResponse> {
    return apiRequest(
      `/api/v1/investigations/${encodeURIComponent(String(investigationId))}/report`,
      {
        signal,
        parse: parseInvestigationReport,
      }
    );
  },

  getInvestigationHandoff(
    investigationId: number,
    signal?: AbortSignal
  ): Promise<InvestigationHandoffResponse> {
    return apiRequest(
      `/api/v1/investigations/${encodeURIComponent(String(investigationId))}/handoff`,
      {
        signal,
        parse: parseInvestigationHandoff,
      }
    );
  },

  submitInvestigationFeedback(
    investigationId: number,
    body: {
      feedback_type: InvestigationFeedbackType;
      hypothesis_id?: number | null;
      comment?: string | null;
    },
    signal?: AbortSignal
  ): Promise<InvestigationFeedbackView> {
    return apiRequest(
      `/api/v1/investigations/${encodeURIComponent(String(investigationId))}/feedback`,
      {
        method: "POST",
        body,
        signal,
        parse: parseInvestigationFeedback,
      }
    );
  },

  cancelInvestigation(
    investigationId: number,
    signal?: AbortSignal
  ): Promise<InvestigationSummary> {
    return apiRequest(
      `/api/v1/investigations/${encodeURIComponent(String(investigationId))}/cancel`,
      {
        method: "POST",
        signal,
        parse: parseInvestigationSummary,
      }
    );
  },

  listRepositories(
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<OffsetPageResponse<RepositoryView>> {
    const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) }).toString();
    return apiRequest(`/api/v1/repositories?${qs}`, {
      signal,
      parse: (raw) => parseOffsetPage(raw, parseRepositoryView, "RepositoriesPage"),
    });
  },

  registerRepository(
    body: { name: string; default_branch?: string; path_mappings?: Record<string, string> },
    signal?: AbortSignal
  ): Promise<RepositoryView> {
    return apiRequest("/api/v1/repositories", {
      method: "POST",
      body,
      signal,
      parse: parseRepositoryView,
    });
  },

  getRepository(repositoryId: number, signal?: AbortSignal): Promise<RepositoryView> {
    return apiRequest(`/api/v1/repositories/${encodeURIComponent(String(repositoryId))}`, {
      signal,
      parse: parseRepositoryView,
    });
  },

  triggerRepositoryIndex(
    repositoryId: number,
    signal?: AbortSignal
  ): Promise<RepositoryIndexTriggerResponse> {
    return apiRequest(
      `/api/v1/repositories/${encodeURIComponent(String(repositoryId))}/index`,
      {
        method: "POST",
        signal,
        parse: parseRepositoryIndexTrigger,
      }
    );
  },

  getRepositoryIndexStatus(
    repositoryId: number,
    signal?: AbortSignal
  ): Promise<RepositoryIndexStatusResponse> {
    return apiRequest(
      `/api/v1/repositories/${encodeURIComponent(String(repositoryId))}/index-status`,
      {
        signal,
        parse: parseRepositoryIndexStatus,
      }
    );
  },
};
