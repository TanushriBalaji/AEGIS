import type { IncidentSeverity, IncidentStatus } from "./types";

export const ALLOWED_INCIDENT_SORT_FIELDS = [
  "last_seen_at",
  "first_seen_at",
  "detected_at",
  "severity",
  "status",
  "service",
  "title",
] as const;

export type IncidentSortField = (typeof ALLOWED_INCIDENT_SORT_FIELDS)[number];
export type SortOrder = "asc" | "desc";

export interface IncidentFilterState {
  status: IncidentStatus | "";
  severity: IncidentSeverity | "";
  service: string;
  search: string;
  start: string;
  end: string;
  includeTest: boolean;
  page: number;
  pageSize: number;
  sortBy: IncidentSortField;
  sortOrder: SortOrder;
}

export const DEFAULT_INCIDENT_FILTERS: IncidentFilterState = {
  status: "",
  severity: "",
  service: "",
  search: "",
  start: "",
  end: "",
  includeTest: false,
  page: 1,
  pageSize: 50,
  sortBy: "last_seen_at",
  sortOrder: "desc",
};

const SORT_FIELD_SET: ReadonlySet<string> = new Set(ALLOWED_INCIDENT_SORT_FIELDS);

export function buildIncidentQueryParams(
  filters: IncidentFilterState
): URLSearchParams {
  const params = new URLSearchParams();
  const safePage = Number.isFinite(filters.page) && filters.page >= 1 ? Math.floor(filters.page) : 1;
  const safePageSize = Number.isFinite(filters.pageSize)
    ? Math.min(200, Math.max(1, Math.floor(filters.pageSize)))
    : 50;
  const safeSortBy = SORT_FIELD_SET.has(filters.sortBy)
    ? filters.sortBy
    : "last_seen_at";
  const safeSortOrder: SortOrder = filters.sortOrder === "asc" ? "asc" : "desc";

  params.set("page", String(safePage));
  params.set("page_size", String(safePageSize));
  params.set("sort_by", safeSortBy);
  params.set("sort_order", safeSortOrder);

  if (filters.includeTest) {
    params.set("include_test", "true");
  }
  if (filters.status) {
    params.set("status", filters.status);
  }
  if (filters.severity) {
    params.set("severity", filters.severity);
  }
  const trimmedService = filters.service.trim().toLowerCase();
  if (trimmedService) {
    params.set("service", trimmedService);
  }
  const trimmedSearch = filters.search.trim();
  if (trimmedSearch) {
    params.set("search", trimmedSearch);
  }
  if (filters.start) {
    const dt = new Date(filters.start);
    if (!Number.isNaN(dt.getTime())) {
      params.set("start", dt.toISOString());
    }
  }
  if (filters.end) {
    const dt = new Date(filters.end);
    if (!Number.isNaN(dt.getTime())) {
      params.set("end", dt.toISOString());
    }
  }

  return params;
}
