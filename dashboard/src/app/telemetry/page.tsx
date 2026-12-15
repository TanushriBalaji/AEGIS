"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { ProtectedRoute } from "@/components/protected-route";
import { Timestamp } from "@/components/timestamp";
import { TruncatableText } from "@/components/truncatable-text";
import { ApiError, apiClient } from "@/lib/api/client";
import type { TelemetryEventItem, TelemetryEventsPage } from "@/lib/api/types";
import { useAuth } from "@/lib/auth/auth-context";
import {
  MAX_LIVE_BUFFER,
  TelemetryStreamClient,
  type StreamConnectionStatus,
} from "@/lib/ws/telemetry-stream";

const TELEMETRY_SEVERITIES = [
  "TRACE",
  "DEBUG",
  "INFO",
  "WARNING",
  "ERROR",
  "CRITICAL",
] as const;

const ALLOWED_LIMITS = [50, 100, 200] as const;

function severityBadgeClass(severity: string): string {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
      return "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200";
    case "ERROR":
      return "border-orange-300 bg-orange-50 text-orange-800 dark:border-orange-800 dark:bg-orange-950/60 dark:text-orange-200";
    case "WARNING":
      return "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-200";
    case "INFO":
      return "border-sky-300 bg-sky-50 text-sky-800 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-200";
    default:
      return "border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300";
  }
}

function streamStatusBadge(status: StreamConnectionStatus): {
  label: string;
  dotClass: string;
} {
  switch (status) {
    case "connected":
      return { label: "Telemetry Stream: Connected", dotClass: "bg-emerald-500" };
    case "connecting":
      return { label: "Telemetry Stream: Connecting", dotClass: "bg-amber-500" };
    case "reconnecting":
      return { label: "Telemetry Stream: Reconnecting", dotClass: "bg-amber-500" };
    case "disconnected":
      return { label: "Telemetry Stream: Disconnected", dotClass: "bg-rose-500" };
    default:
      return { label: "Telemetry Stream: Standby", dotClass: "bg-slate-400" };
  }
}

interface TelemetryFilters {
  serviceName: string;
  severity: string;
  start: string;
  end: string;
  fingerprint: string;
  limit: number;
  offset: number;
}

const DEFAULT_FILTERS: TelemetryFilters = {
  serviceName: "",
  severity: "",
  start: "",
  end: "",
  fingerprint: "",
  limit: 50,
  offset: 0,
};

function buildTelemetryQuery(filters: TelemetryFilters): URLSearchParams {
  const params = new URLSearchParams();
  const clampedLimit = Math.min(200, Math.max(1, filters.limit));
  params.set("limit", String(clampedLimit));
  params.set("offset", String(Math.max(0, filters.offset)));
  if (filters.serviceName.trim()) {
    params.set("service_name", filters.serviceName.trim());
  }
  if (filters.severity.trim()) {
    params.set("severity", filters.severity.trim());
  }
  if (filters.fingerprint.trim()) {
    params.set("fingerprint", filters.fingerprint.trim());
  }
  if (filters.start) {
    const parsed = new Date(filters.start);
    if (!Number.isNaN(parsed.getTime())) {
      params.set("start", parsed.toISOString());
    }
  }
  if (filters.end) {
    const parsed = new Date(filters.end);
    if (!Number.isNaN(parsed.getTime())) {
      params.set("end", parsed.toISOString());
    }
  }
  return params;
}

function TelemetryTableRows({
  events,
  selectedId,
  onSelect,
  emptyMessage,
  loading,
}: {
  events: TelemetryEventItem[];
  selectedId: string | null;
  onSelect: (ev: TelemetryEventItem) => void;
  emptyMessage: string;
  loading?: boolean;
}) {
  if (loading && events.length === 0) {
    return (
      <>
        {Array.from({ length: 5 }).map((_, idx) => (
          <tr key={idx}>
            <td colSpan={7} className="px-4 py-3">
              <div className="h-5 w-full animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            </td>
          </tr>
        ))}
      </>
    );
  }
  if (events.length === 0) {
    return (
      <tr>
        <td colSpan={7} className="px-4 py-8 text-center text-sm text-slate-500">
          {emptyMessage}
        </td>
      </tr>
    );
  }
  return (
    <>
      {events.map((ev) => {
        const isSelected = selectedId === ev.event_id;
        return (
          <tr
            key={ev.event_id}
            onClick={() => onSelect(ev)}
            className={`cursor-pointer transition-colors ${
              isSelected
                ? "bg-sky-50/70 dark:bg-sky-950/40"
                : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
            }`}
          >
            <td className="whitespace-nowrap px-4 py-2.5 text-xs text-slate-600 dark:text-slate-300">
              <Timestamp value={ev.timestamp} />
            </td>
            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
              {ev.service_name}
            </td>
            <td className="whitespace-nowrap px-4 py-2.5">
              <span
                className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase ${severityBadgeClass(
                  ev.severity
                )}`}
              >
                {ev.severity}
              </span>
            </td>
            <td
              className="max-w-md px-4 py-2.5 text-xs text-slate-800 dark:text-slate-200"
              onClick={(e) => {
                if ((e.target as HTMLElement).tagName === "BUTTON") {
                  e.stopPropagation();
                }
              }}
            >
              <TruncatableText text={ev.message} maxChars={100} />
            </td>
            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-slate-700 dark:text-slate-300">
              {ev.exception_type ? (
                <TruncatableText text={ev.exception_type} maxChars={32} mono />
              ) : (
                <span className="text-slate-400">—</span>
              )}
            </td>
            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-slate-600 dark:text-slate-400">
              <TruncatableText text={ev.fingerprint} maxChars={16} mono />
            </td>
            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-slate-600 dark:text-slate-400">
              {ev.trace_id ? (
                <TruncatableText text={ev.trace_id} maxChars={16} mono />
              ) : (
                <span className="text-slate-400">—</span>
              )}
            </td>
          </tr>
        );
      })}
    </>
  );
}

function LiveTelemetryContent() {
  const { token, isAuthenticated, expireSession } = useAuth();
  const tokenRef = useRef<string | null>(token);
  tokenRef.current = token;

  // Live stream state
  const [streamStatus, setStreamStatus] = useState<StreamConnectionStatus>("idle");
  const [liveEvents, setLiveEvents] = useState<TelemetryEventItem[]>([]);
  const [paused, setPaused] = useState(false);
  const [droppedWhilePaused, setDroppedWhilePaused] = useState(0);
  const pausedRef = useRef(false);

  // Recent REST table state
  const [draft, setDraft] = useState<TelemetryFilters>(DEFAULT_FILTERS);
  const [applied, setApplied] = useState<TelemetryFilters>(DEFAULT_FILTERS);
  const [pageData, setPageData] = useState<TelemetryEventsPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Detail drawer state
  const [selectedEvent, setSelectedEvent] = useState<TelemetryEventItem | null>(
    null
  );

  const abortRef = useRef<AbortController | null>(null);
  const appliedRef = useRef(applied);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    appliedRef.current = applied;
  }, [applied]);

  const loadRecent = useCallback(async (filters: TelemetryFilters) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setLoading(true);
    setError(null);
    try {
      const result = await apiClient.listTelemetryEvents(
        buildTelemetryQuery(filters),
        controller.signal
      );
      setPageData(result);
    } catch (err) {
      if (err instanceof ApiError && err.message === "Request cancelled.") return;
      setError(
        err instanceof Error ? err.message : "Failed to load telemetry events."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadRecent(applied);
    return () => abortRef.current?.abort();
  }, [applied, loadRecent]);

  // Connect to /api/v1/telemetry/stream while on this page.
  useEffect(() => {
    if (!isAuthenticated || !token) {
      setStreamStatus("idle");
      return;
    }

    const client = new TelemetryStreamClient({
      getToken: () => tokenRef.current,
      onStatus: setStreamStatus,
      onAuthenticated: (isReconnect) => {
        if (isReconnect) {
          void loadRecent(appliedRef.current);
        }
      },
      onEvent: (event) => {
        if (pausedRef.current) {
          setDroppedWhilePaused((n) => n + 1);
          return;
        }
        setLiveEvents((prev) => {
          const deduped = prev.filter((item) => item.event_id !== event.event_id);
          return [event, ...deduped].slice(0, MAX_LIVE_BUFFER);
        });
      },
      onAuthFailure: () => {
        expireSession();
      },
    });

    client.start();
    return () => {
      client.stop();
    };
  }, [isAuthenticated, token, expireSession, loadRecent]);

  // Close drawer on Escape
  useEffect(() => {
    if (!selectedEvent) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setSelectedEvent(null);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedEvent]);

  function handleTogglePause() {
    setPaused((prev) => {
      const next = !prev;
      if (!next) {
        setDroppedWhilePaused(0);
      }
      return next;
    });
  }

  function handleApplyFilters(e: FormEvent) {
    e.preventDefault();
    setApplied({ ...draft, offset: 0 });
  }

  function handleResetFilters() {
    setDraft(DEFAULT_FILTERS);
    setApplied(DEFAULT_FILTERS);
  }

  const badge = streamStatusBadge(streamStatus);
  const currentPageNumber = Math.floor(applied.offset / applied.limit) + 1;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
            Live Telemetry
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Real-time sanitized telemetry stream and searchable recent event history.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            data-testid="telemetry-stream-status"
            aria-live="polite"
            className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
          >
            <span
              className={`h-2 w-2 rounded-full ${badge.dotClass}`}
              aria-hidden="true"
            />
            <span>{badge.label}</span>
          </span>
          <button
            type="button"
            onClick={handleTogglePause}
            className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors ${
              paused
                ? "border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-200 dark:hover:bg-amber-900/60"
                : "border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            }`}
          >
            {paused ? "Resume Stream" : "Pause Stream"}
          </button>
          <button
            type="button"
            onClick={() => {
              setLiveEvents([]);
              setDroppedWhilePaused(0);
            }}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            Clear Buffer
          </button>
        </div>
      </div>

      {/* Live Stream Section */}
      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Live Stream ({liveEvents.length} / {MAX_LIVE_BUFFER})
            </h2>
            {paused ? (
              <span className="rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-semibold text-amber-800 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-200">
                Paused{droppedWhilePaused > 0 ? ` (${droppedWhilePaused} skipped)` : ""}
              </span>
            ) : null}
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Click any row to inspect sanitized event details.
          </span>
        </div>
        <div className="max-h-96 overflow-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
            <thead className="sticky top-0 bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:bg-slate-800/90 dark:text-slate-300">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Service</th>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Message</th>
                <th className="px-4 py-2.5">Exception Type</th>
                <th className="px-4 py-2.5">Fingerprint</th>
                <th className="px-4 py-2.5">Trace ID</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              <TelemetryTableRows
                events={liveEvents}
                selectedId={selectedEvent?.event_id ?? null}
                onSelect={setSelectedEvent}
                emptyMessage={
                  paused
                    ? "Live stream is paused. Resume to receive new events."
                    : "Waiting for incoming telemetry events..."
                }
              />
            </tbody>
          </table>
        </div>
      </section>

      {/* Recent Telemetry Events (REST) */}
      <section className="space-y-4">
        <form
          onSubmit={handleApplyFilters}
          className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Recent Events (REST History)
            </h2>
            <button
              type="button"
              disabled={loading}
              onClick={() => void loadRecent(applied)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
            <div>
              <label
                htmlFor="filter-service"
                className="block text-xs font-medium text-slate-600 dark:text-slate-300"
              >
                Service
              </label>
              <input
                id="filter-service"
                type="text"
                value={draft.serviceName}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, serviceName: e.target.value }))
                }
                placeholder="e.g. demo-app"
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>

            <div>
              <label
                htmlFor="filter-severity"
                className="block text-xs font-medium text-slate-600 dark:text-slate-300"
              >
                Severity
              </label>
              <select
                id="filter-severity"
                value={draft.severity}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, severity: e.target.value }))
                }
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              >
                <option value="">All severities</option>
                {TELEMETRY_SEVERITIES.map((sev) => (
                  <option key={sev} value={sev}>
                    {sev}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="filter-fingerprint"
                className="block text-xs font-medium text-slate-600 dark:text-slate-300"
              >
                Fingerprint
              </label>
              <input
                id="filter-fingerprint"
                type="text"
                value={draft.fingerprint}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, fingerprint: e.target.value }))
                }
                placeholder="Exact fingerprint"
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>

            <div>
              <label
                htmlFor="filter-start"
                className="block text-xs font-medium text-slate-600 dark:text-slate-300"
              >
                From (local)
              </label>
              <input
                id="filter-start"
                type="datetime-local"
                value={draft.start}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, start: e.target.value }))
                }
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>

            <div>
              <label
                htmlFor="filter-end"
                className="block text-xs font-medium text-slate-600 dark:text-slate-300"
              >
                To (local)
              </label>
              <input
                id="filter-end"
                type="datetime-local"
                value={draft.end}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, end: e.target.value }))
                }
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              />
            </div>

            <div>
              <label
                htmlFor="filter-limit"
                className="block text-xs font-medium text-slate-600 dark:text-slate-300"
              >
                Page Size
              </label>
              <select
                id="filter-limit"
                value={draft.limit}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    limit: Number.parseInt(e.target.value, 10) || 50,
                  }))
                }
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
              >
                {ALLOWED_LIMITS.map((size) => (
                  <option key={size} value={size}>
                    {size} per page
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button
              type="submit"
              disabled={loading}
              className="rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-60"
            >
              Apply Filters
            </button>
            <button
              type="button"
              onClick={handleResetFilters}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              Reset
            </button>
          </div>
        </form>

        {error ? (
          <div
            role="alert"
            className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
          >
            {error}
          </div>
        ) : null}

        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
              <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:bg-slate-800/70 dark:text-slate-300">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Service</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Message</th>
                  <th className="px-4 py-3">Exception Type</th>
                  <th className="px-4 py-3">Fingerprint</th>
                  <th className="px-4 py-3">Trace ID</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                <TelemetryTableRows
                  events={pageData?.items ?? []}
                  selectedId={selectedEvent?.event_id ?? null}
                  onSelect={setSelectedEvent}
                  emptyMessage="No telemetry events match the current filters."
                  loading={loading}
                />
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-400">
            <span>
              Page {currentPageNumber} · Showing {pageData?.items.length ?? 0} events
              (offset {applied.offset}, limit {applied.limit})
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={loading || applied.offset === 0}
                onClick={() =>
                  setApplied((prev) => ({
                    ...prev,
                    offset: Math.max(0, prev.offset - prev.limit),
                  }))
                }
                className="rounded-lg border border-slate-300 px-3 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={loading || !pageData?.has_more}
                onClick={() =>
                  setApplied((prev) => ({
                    ...prev,
                    offset: prev.offset + prev.limit,
                  }))
                }
                className="rounded-lg border border-slate-300 px-3 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Sanitized Event Detail Drawer */}
      {selectedEvent ? (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-slate-950/50"
          role="dialog"
          aria-modal="true"
          aria-label="Telemetry event details"
          onClick={() => setSelectedEvent(null)}
        >
          <div
            className="flex h-full w-full max-w-xl flex-col overflow-y-auto bg-white p-6 shadow-2xl dark:bg-slate-900"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
              <div>
                <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                  Event Details
                </h2>
                <p className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">
                  {selectedEvent.event_id}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                className="rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                Close
              </button>
            </div>

            <dl className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Service
                  </dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {selectedEvent.service_name}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Severity
                  </dt>
                  <dd className="mt-0.5">
                    <span
                      className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase ${severityBadgeClass(
                        selectedEvent.severity
                      )}`}
                    >
                      {selectedEvent.severity}
                    </span>
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Timestamp
                  </dt>
                  <dd className="mt-0.5 text-slate-900 dark:text-slate-100">
                    <Timestamp value={selectedEvent.timestamp} />
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Ingested At
                  </dt>
                  <dd className="mt-0.5 text-slate-900 dark:text-slate-100">
                    <Timestamp value={selectedEvent.ingested_at} />
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Event Type
                  </dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {selectedEvent.event_type}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Environment
                  </dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {selectedEvent.environment}
                  </dd>
                </div>
              </div>

              <div>
                <dt className="font-semibold text-slate-500 dark:text-slate-400">
                  Message
                </dt>
                <dd className="mt-1 rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100">
                  <TruncatableText text={selectedEvent.message} maxChars={400} />
                </dd>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Exception Type
                  </dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {selectedEvent.exception_type ?? "—"}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Redaction Applied
                  </dt>
                  <dd className="mt-0.5 text-slate-900 dark:text-slate-100">
                    {selectedEvent.redaction_applied ? "Yes" : "No"}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Fingerprint
                  </dt>
                  <dd className="mt-0.5 break-all font-mono text-slate-900 dark:text-slate-100">
                    {selectedEvent.fingerprint}
                  </dd>
                </div>
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Trace ID
                  </dt>
                  <dd className="mt-0.5 break-all font-mono text-slate-900 dark:text-slate-100">
                    {selectedEvent.trace_id ?? "—"}
                  </dd>
                </div>
              </div>

              {selectedEvent.sanitized_stack_trace ? (
                <div>
                  <dt className="font-semibold text-slate-500 dark:text-slate-400">
                    Sanitized Stack Trace
                  </dt>
                  <dd className="mt-1 rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100">
                    <TruncatableText
                      text={selectedEvent.sanitized_stack_trace}
                      maxChars={500}
                      mono
                    />
                  </dd>
                </div>
              ) : null}

              <div>
                <dt className="font-semibold text-slate-500 dark:text-slate-400">
                  Sanitized Metadata
                </dt>
                <dd className="mt-1 rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100">
                  <TruncatableText
                    text={JSON.stringify(selectedEvent.metadata, null, 2)}
                    maxChars={500}
                    mono
                  />
                </dd>
              </div>
            </dl>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default function LiveTelemetryPage() {
  return (
    <ProtectedRoute>
      <AppShell>
        <LiveTelemetryContent />
      </AppShell>
    </ProtectedRoute>
  );
}
