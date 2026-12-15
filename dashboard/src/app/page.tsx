"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { AppShell } from "@/components/app-shell";
import { ProtectedRoute } from "@/components/protected-route";
import { SeverityBadge } from "@/components/severity-badge";
import { StatusBadge } from "@/components/status-badge";
import { Timestamp } from "@/components/timestamp";
import { ApiError, apiClient } from "@/lib/api/client";
import type {
  DetectionStatusResponse,
  IncidentStatistics,
  IncidentView,
  ServiceHealth,
  ServiceHealthState,
} from "@/lib/api/types";
import { useIncidentStream } from "@/lib/ws/incident-stream-context";

function healthBadgeStyle(health: ServiceHealthState): string {
  switch (health) {
    case "healthy":
      return "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200";
    case "degraded":
      return "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-200";
    case "unhealthy":
      return "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200";
    default:
      return "border-slate-300 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300";
  }
}

function formatDurationSeconds(seconds: number | null): string {
  if (seconds === null) return "—";
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  return rem > 0 ? `${mins}m ${rem}s` : `${mins}m`;
}

function OverviewContent() {
  const { events: liveEvents, subscribe, reconnectGeneration } = useIncidentStream();
  const [includeTest, setIncludeTest] = useState(false);
  const [stats, setStats] = useState<IncidentStatistics | null>(null);
  const [recentIncidents, setRecentIncidents] = useState<IncidentView[]>([]);
  const [serviceHealthList, setServiceHealthList] = useState<ServiceHealth[]>([]);
  const [detectionStatus, setDetectionStatus] =
    useState<DetectionStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(
    async (withTest: boolean, signal?: AbortSignal, silent = false) => {
      if (!silent) setLoading(true);
      setError(null);
      try {
        const incParams = new URLSearchParams({
          page: "1",
          page_size: "10",
          sort_by: "last_seen_at",
          sort_order: "desc",
          ...(withTest ? { include_test: "true" } : {}),
        });
        const svcParams = new URLSearchParams({
          page: "1",
          page_size: "50",
          sort_by: "service_name",
          sort_order: "asc",
        });

        const [statsResp, incResp, svcResp, detResp] = await Promise.all([
          apiClient.getIncidentStatistics(withTest, signal),
          apiClient.listIncidents(incParams, signal),
          apiClient.listServices(svcParams, signal),
          apiClient.getDetectionStatus(signal),
        ]);

        const healthItems = await Promise.all(
          svcResp.items.map((svc) =>
            apiClient
              .getServiceHealth(svc.service_name, signal)
              .catch(() => null)
          )
        );

        if (!signal?.aborted) {
          setStats(statsResp);
          setRecentIncidents(incResp.items);
          setServiceHealthList(
            healthItems.filter((item): item is ServiceHealth => item !== null)
          );
          setDetectionStatus(detResp);
        }
      } catch (err: unknown) {
        if (signal?.aborted) return;
        setError(
          err instanceof ApiError
            ? err.message
            : "Failed to load overview metrics."
        );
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
    void loadOverview(includeTest, controller.signal);
    return () => controller.abort();
  }, [includeTest, loadOverview]);

  // Auto-refresh Overview live when an incident WebSocket event arrives.
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const unsubscribe = subscribe(() => {
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        void loadOverview(includeTest, undefined, true);
      }, 300);
    });
    return () => {
      unsubscribe();
      if (timer !== null) clearTimeout(timer);
    };
  }, [subscribe, includeTest, loadOverview]);

  // Refetch after WebSocket reconnect.
  useEffect(() => {
    if (reconnectGeneration > 0) {
      void loadOverview(includeTest, undefined, true);
    }
  }, [reconnectGeneration, includeTest, loadOverview]);

  // 30s REST fallback polling.
  useEffect(() => {
    const interval = setInterval(() => {
      void loadOverview(includeTest, undefined, true);
    }, 30_000);
    return () => clearInterval(interval);
  }, [includeTest, loadOverview]);

  const totalActive = stats
    ? Object.values(stats.active_by_severity).reduce((acc, n) => acc + n, 0)
    : 0;
  const sev1Count = stats?.active_by_severity["SEV-1"] ?? 0;
  const sev2Count = stats?.active_by_severity["SEV-2"] ?? 0;
  const affectedServiceCount = stats?.active_by_service.length ?? 0;

  const activeCountByService = new Map<string, number>();
  for (const row of stats?.active_by_service ?? []) {
    activeCountByService.set(row.service, row.count);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
            Operations Overview
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Live incident posture, service health, and 30-day resolution trends.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {detectionStatus ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200">
              <span
                className={`h-2 w-2 rounded-full ${
                  detectionStatus.status === "healthy"
                    ? "bg-emerald-500"
                    : detectionStatus.status === "degraded"
                      ? "bg-amber-500"
                      : "bg-slate-400"
                }`}
              />
              <span>Worker: {detectionStatus.status}</span>
            </span>
          ) : null}
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200">
            <input
              type="checkbox"
              checked={includeTest}
              onChange={(e) => setIncludeTest(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
            />
            <span>Include test incidents</span>
          </label>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadOverview(includeTest)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
        >
          {error}
        </div>
      ) : null}

      {/* KPI Cards */}
      <section
        aria-label="Key incident metrics"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Active Incidents
          </p>
          <p className="mt-2 text-3xl font-bold text-slate-900 dark:text-white">
            {loading && !stats ? "…" : totalActive}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            MTTA: {formatDurationSeconds(stats?.mtta_seconds ?? null)} · MTTR:{" "}
            {formatDurationSeconds(stats?.mttr_seconds ?? null)}
          </p>
        </div>

        <div className="rounded-xl border border-rose-200 bg-white p-5 shadow-sm dark:border-rose-900/60 dark:bg-slate-900">
          <p className="text-xs font-medium uppercase tracking-wide text-rose-700 dark:text-rose-300">
            SEV-1 Critical Active
          </p>
          <p className="mt-2 text-3xl font-bold text-rose-700 dark:text-rose-300">
            {loading && !stats ? "…" : sev1Count}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Sustained critical / multi-service impact
          </p>
        </div>

        <div className="rounded-xl border border-orange-200 bg-white p-5 shadow-sm dark:border-orange-900/60 dark:bg-slate-900">
          <p className="text-xs font-medium uppercase tracking-wide text-orange-700 dark:text-orange-300">
            SEV-2 High Active
          </p>
          <p className="mt-2 text-3xl font-bold text-orange-700 dark:text-orange-300">
            {loading && !stats ? "…" : sev2Count}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            High-impact active incidents
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Affected Services
          </p>
          <p className="mt-2 text-3xl font-bold text-slate-900 dark:text-white">
            {loading && !stats ? "…" : affectedServiceCount}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Services with active incidents
          </p>
        </div>
      </section>

      {/* Chart + Service Health */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Incidents Resolved Over Time ({stats?.window_days ?? 30} days)
          </h2>
          <div className="mt-4 h-60 w-full">
            {stats && stats.resolved_over_time.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.resolved_over_time}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="date" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="count" name="Resolved" fill="#0284c7" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-300 text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
                No resolved incidents recorded in this window.
              </div>
            )}
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Service Health Status
            </h2>
            <Link
              href="/services"
              className="text-xs font-medium text-sky-600 hover:underline dark:text-sky-400"
            >
              View all services →
            </Link>
          </div>
          {serviceHealthList.length > 0 ? (
            <div className="mt-3 overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
                <thead className="text-slate-500 dark:text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Service</th>
                    <th className="py-2 pr-3">Health</th>
                    <th className="py-2 pr-3">Tier</th>
                    <th className="py-2 pr-3 text-right">Active</th>
                    <th className="py-2">Last Telemetry</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {serviceHealthList.map((svc) => (
                    <tr key={svc.service_name}>
                      <td className="py-2 pr-3 font-medium text-slate-900 dark:text-white">
                        {svc.service_name}
                      </td>
                      <td className="py-2 pr-3">
                        <span
                          className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase ${healthBadgeStyle(svc.health)}`}
                        >
                          {svc.health}
                        </span>
                      </td>
                      <td className="py-2 pr-3 uppercase text-slate-600 dark:text-slate-300">
                        {svc.criticality_tier}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono text-slate-700 dark:text-slate-200">
                        {activeCountByService.get(svc.service_name) ?? 0}
                      </td>
                      <td className="py-2 text-slate-600 dark:text-slate-300">
                        <Timestamp value={svc.last_telemetry_at} emptyLabel="Never" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
              No non-test services observed yet.
            </p>
          )}
        </section>
      </div>

      {/* Recent Incident Feed & Live Stream Buffer */}
      <div className="grid gap-6 lg:grid-cols-3">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Recent Incident Feed
            </h2>
            <Link
              href="/incidents"
              className="text-xs font-medium text-sky-600 hover:underline dark:text-sky-400"
            >
              All incidents →
            </Link>
          </div>
          {recentIncidents.length > 0 ? (
            <ul className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
              {recentIncidents.map((inc) => (
                <li
                  key={inc.id}
                  className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Link
                        href={`/incidents/${encodeURIComponent(String(inc.id))}`}
                        className="font-semibold text-sky-600 hover:underline dark:text-sky-400"
                      >
                        #{inc.id} {inc.title}
                      </Link>
                      <SeverityBadge severity={inc.severity} compact />
                      <StatusBadge status={inc.status} />
                    </div>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {inc.primary_service} · {inc.rule_id} · {inc.occurrence_count}{" "}
                      occurrences
                    </p>
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    <Timestamp value={inc.last_seen_at} />
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
              No recent incidents.
            </p>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Live Stream Events ({liveEvents.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Real-time summaries from WebSocket (last 200).
          </p>
          {liveEvents.length > 0 ? (
            <ul className="mt-3 max-h-80 space-y-2 overflow-y-auto text-xs">
              {liveEvents.slice(0, 20).map((ev, idx) => (
                <li
                  key={`${ev.incident_id}-${ev.received_at}-${idx}`}
                  className="rounded-lg border border-slate-200 p-2.5 dark:border-slate-800"
                >
                  <div className="flex items-center justify-between gap-2">
                    <Link
                      href={`/incidents/${encodeURIComponent(String(ev.incident_id))}`}
                      className="font-semibold text-sky-600 hover:underline dark:text-sky-400"
                    >
                      #{ev.incident_id} · {ev.action}
                    </Link>
                    <span className="font-mono text-[11px] font-semibold">
                      {ev.severity}
                    </span>
                  </div>
                  <p className="mt-0.5 text-slate-600 dark:text-slate-300">
                    {ev.service} · {ev.status}
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    <Timestamp value={ev.received_at} />
                  </p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
              Listening for live incident updates...
            </p>
          )}
        </section>
      </div>
    </div>
  );
}

export default function HomePage() {
  return (
    <ProtectedRoute>
      <AppShell>
        <OverviewContent />
      </AppShell>
    </ProtectedRoute>
  );
}
