"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { ProtectedRoute } from "@/components/protected-route";
import { SeverityBadge } from "@/components/severity-badge";
import { StatusBadge } from "@/components/status-badge";
import { Timestamp } from "@/components/timestamp";
import { ApiError, apiClient } from "@/lib/api/client";
import { useIncidentStream } from "@/lib/ws/incident-stream-context";
import {
  ALLOWED_INCIDENT_SORT_FIELDS,
  DEFAULT_INCIDENT_FILTERS,
  buildIncidentQueryParams,
  type IncidentFilterState,
  type IncidentSortField,
  type SortOrder,
} from "@/lib/api/incident-query";
import type {
  IncidentSeverity,
  IncidentStatus,
  IncidentView,
  PageResponse,
} from "@/lib/api/types";

const STATUS_OPTIONS: readonly IncidentStatus[] = [
  "DETECTED",
  "INVESTIGATING",
  "ACKNOWLEDGED",
  "MITIGATING",
  "RESOLVED",
  "CLOSED",
];

const SEVERITY_OPTIONS: readonly IncidentSeverity[] = [
  "SEV-1",
  "SEV-2",
  "SEV-3",
  "SEV-4",
  "INFORMATIONAL",
];

const SORT_LABELS: Record<IncidentSortField, string> = {
  last_seen_at: "Last observed",
  first_seen_at: "First seen",
  detected_at: "First detected",
  severity: "Severity",
  status: "Status",
  service: "Primary service",
  title: "Title",
};

function IncidentsContent() {
  const { subscribe, reconnectGeneration, lastEventAt } = useIncidentStream();
  const [filters, setFilters] = useState<IncidentFilterState>(
    DEFAULT_INCIDENT_FILTERS
  );
  const filtersRef = useRef(filters);
  filtersRef.current = filters;
  const [data, setData] = useState<PageResponse<IncidentView> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchIncidents = useCallback(
    async (
      activeFilters: IncidentFilterState,
      signal?: AbortSignal,
      silent = false
    ) => {
      if (!silent) {
        setLoading(true);
      }
      setError(null);
      try {
        const params = buildIncidentQueryParams(activeFilters);
        const page = await apiClient.listIncidents(params, signal);
        if (!signal?.aborted) {
          setData(page);
        }
      } catch (err: unknown) {
        if (signal?.aborted) return;
        if (err instanceof ApiError) {
          setError(err.message);
        } else {
          setError("Failed to load incidents.");
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    []
  );

  useEffect(() => {
    const controller = new AbortController();
    void fetchIncidents(filters, controller.signal);
    return () => controller.abort();
  }, [filters, fetchIncidents]);

  // Refetch live on WebSocket incident events (debounced 300ms).
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const unsubscribe = subscribe(() => {
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        void fetchIncidents(filtersRef.current, undefined, true);
      }, 300);
    });
    return () => {
      unsubscribe();
      if (timer !== null) clearTimeout(timer);
    };
  }, [subscribe, fetchIncidents]);

  // Refetch after WebSocket reconnect.
  useEffect(() => {
    if (reconnectGeneration > 0) {
      void fetchIncidents(filtersRef.current, undefined, true);
    }
  }, [reconnectGeneration, fetchIncidents]);

  // 30s REST fallback polling.
  useEffect(() => {
    const interval = setInterval(() => {
      void fetchIncidents(filtersRef.current, undefined, true);
    }, 30_000);
    return () => clearInterval(interval);
  }, [fetchIncidents]);

  function updateFilter<K extends keyof IncidentFilterState>(
    key: K,
    value: IncidentFilterState[K]
  ) {
    setFilters((prev) => ({
      ...prev,
      [key]: value,
      page: key === "page" ? (value as number) : 1,
    }));
  }

  function resetFilters() {
    setFilters(DEFAULT_INCIDENT_FILTERS);
  }

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
            Incidents
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Detected anomalies and lifecycle state from the live AEGIS database.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {lastEventAt ? (
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Last live update: <Timestamp value={lastEventAt} />
            </span>
          ) : null}
          <button
            type="button"
            onClick={() => void fetchIncidents(filters)}
            disabled={loading}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <section
        aria-label="Incident filters"
        className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900"
      >
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label
              htmlFor="filter-search"
              className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
            >
              Search
            </label>
            <input
              id="filter-search"
              type="search"
              value={filters.search}
              onChange={(e) => updateFilter("search", e.target.value)}
              placeholder="Title, description, or service"
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            />
          </div>

          <div>
            <label
              htmlFor="filter-service"
              className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
            >
              Service
            </label>
            <input
              id="filter-service"
              type="text"
              value={filters.service}
              onChange={(e) => updateFilter("service", e.target.value)}
              placeholder="e.g. demo-app"
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            />
          </div>

          <div>
            <label
              htmlFor="filter-status"
              className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
            >
              Status
            </label>
            <select
              id="filter-status"
              value={filters.status}
              onChange={(e) =>
                updateFilter("status", e.target.value as IncidentStatus | "")
              }
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            >
              <option value="">All statuses</option>
              {STATUS_OPTIONS.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="filter-severity"
              className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
            >
              Severity
            </label>
            <select
              id="filter-severity"
              value={filters.severity}
              onChange={(e) =>
                updateFilter(
                  "severity",
                  e.target.value as IncidentSeverity | ""
                )
              }
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            >
              <option value="">All severities</option>
              {SEVERITY_OPTIONS.map((sev) => (
                <option key={sev} value={sev}>
                  {sev}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="filter-start"
              className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
            >
              Start time
            </label>
            <input
              id="filter-start"
              type="datetime-local"
              value={filters.start}
              onChange={(e) => updateFilter("start", e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            />
          </div>

          <div>
            <label
              htmlFor="filter-end"
              className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
            >
              End time
            </label>
            <input
              id="filter-end"
              type="datetime-local"
              value={filters.end}
              onChange={(e) => updateFilter("end", e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
            />
          </div>

          <div>
            <label
              htmlFor="filter-sort-by"
              className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300"
            >
              Sort by
            </label>
            <div className="flex gap-2">
              <select
                id="filter-sort-by"
                value={filters.sortBy}
                onChange={(e) =>
                  updateFilter("sortBy", e.target.value as IncidentSortField)
                }
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              >
                {ALLOWED_INCIDENT_SORT_FIELDS.map((field) => (
                  <option key={field} value={field}>
                    {SORT_LABELS[field]}
                  </option>
                ))}
              </select>
              <select
                aria-label="Sort order"
                value={filters.sortOrder}
                onChange={(e) =>
                  updateFilter("sortOrder", e.target.value as SortOrder)
                }
                className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm text-slate-900 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              >
                <option value="desc">Desc</option>
                <option value="asc">Asc</option>
              </select>
            </div>
          </div>

          <div className="flex flex-col justify-end gap-2">
            <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-700 dark:text-slate-200">
              <input
                type="checkbox"
                checked={filters.includeTest}
                onChange={(e) => updateFilter("includeTest", e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
              />
              <span>Include test incidents</span>
            </label>
            <button
              type="button"
              onClick={resetFilters}
              className="self-start text-xs font-medium text-sky-600 hover:underline dark:text-sky-400"
            >
              Reset filters
            </button>
          </div>
        </div>
      </section>

      {error ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
        >
          {error}
        </div>
      ) : null}

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:bg-slate-800/70 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">ID</th>
                <th className="px-4 py-3">Title</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Services</th>
                <th className="px-4 py-3">First Detected</th>
                <th className="px-4 py-3">Last Observed</th>
                <th className="px-4 py-3 text-right">Occurrences</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading && !data ? (
                Array.from({ length: 5 }).map((_, idx) => (
                  <tr key={idx}>
                    <td colSpan={8} className="px-4 py-3">
                      <div className="h-5 w-full animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                    </td>
                  </tr>
                ))
              ) : data && data.items.length > 0 ? (
                data.items.map((inc) => (
                  <tr
                    key={inc.id}
                    className="transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-400">
                      <Link
                        href={`/incidents/${encodeURIComponent(String(inc.id))}`}
                        className="font-semibold text-sky-600 hover:underline dark:text-sky-400"
                      >
                        #{inc.id}
                      </Link>
                    </td>
                    <td className="max-w-xs px-4 py-3">
                      <Link
                        href={`/incidents/${encodeURIComponent(String(inc.id))}`}
                        className="font-medium text-slate-900 hover:text-sky-600 dark:text-white dark:hover:text-sky-400"
                      >
                        {inc.title}
                      </Link>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
                        <span className="font-mono">{inc.rule_id}</span>
                        {inc.is_test ? (
                          <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-slate-700 dark:bg-slate-700 dark:text-slate-200">
                            Test
                          </span>
                        ) : null}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={inc.severity} compact />
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-800 dark:text-slate-200">
                        {inc.primary_service}
                      </div>
                      {inc.affected_services.length > 1 ? (
                        <div className="text-xs text-slate-500 dark:text-slate-400">
                          +{inc.affected_services.length - 1} related
                        </div>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                      <Timestamp value={inc.detected_at} />
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                      <Timestamp value={inc.last_seen_at} />
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs text-slate-700 dark:text-slate-200">
                      {inc.occurrence_count}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td
                    colSpan={8}
                    className="px-4 py-10 text-center text-sm text-slate-500 dark:text-slate-400"
                  >
                    <p className="font-medium text-slate-700 dark:text-slate-200">
                      No incidents match the current filters.
                    </p>
                    {!filters.includeTest ? (
                      <p className="mt-1 text-xs">
                        Test incidents are hidden by default. Enable{" "}
                        <span className="font-semibold">Include test incidents</span>{" "}
                        to inspect E2E or resilience test records.
                      </p>
                    ) : null}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-400">
          <div>
            {data ? (
              <span>
                Showing{" "}
                <span className="font-semibold text-slate-900 dark:text-white">
                  {data.items.length}
                </span>{" "}
                of{" "}
                <span className="font-semibold text-slate-900 dark:text-white">
                  {data.total}
                </span>{" "}
                incidents (page {data.page} of {totalPages})
              </span>
            ) : (
              <span>Loading pagination...</span>
            )}
          </div>
          <div className="flex items-center gap-3">
            <label className="inline-flex items-center gap-1.5">
              <span>Per page:</span>
              <select
                aria-label="Page size"
                value={filters.pageSize}
                onChange={(e) =>
                  updateFilter("pageSize", Number.parseInt(e.target.value, 10))
                }
                className="rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              >
                {[25, 50, 100, 200].map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </select>
            </label>
            <div className="flex items-center gap-1">
              <button
                type="button"
                disabled={filters.page <= 1 || loading}
                onClick={() => updateFilter("page", Math.max(1, filters.page - 1))}
                className="rounded border border-slate-300 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={!data?.has_more || loading}
                onClick={() => updateFilter("page", filters.page + 1)}
                className="rounded border border-slate-300 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function IncidentsPage() {
  return (
    <ProtectedRoute>
      <AppShell>
        <IncidentsContent />
      </AppShell>
    </ProtectedRoute>
  );
}
