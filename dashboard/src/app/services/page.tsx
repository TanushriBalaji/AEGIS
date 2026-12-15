"use client";

import { useCallback, useEffect, useState } from "react";

import { AppShell } from "@/components/app-shell";
import { ProtectedRoute } from "@/components/protected-route";
import { Timestamp } from "@/components/timestamp";
import { ApiError, apiClient } from "@/lib/api/client";
import type {
  CriticalityTier,
  IncidentStatistics,
  ServiceDependencyEdge,
  ServiceHealth,
  ServiceHealthState,
  ServiceRegistryItem,
} from "@/lib/api/types";
import { useAuth } from "@/lib/auth/auth-context";

const TIERS: readonly CriticalityTier[] = ["critical", "high", "medium", "low"];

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

function edgeRelationLabel(edge: ServiceDependencyEdge): {
  symbol: string;
  badgeText: string;
  badgeClass: string;
} {
  if (!edge.directed || edge.kind === "trace_cooccurrence") {
    return {
      symbol: "↔",
      badgeText: "Co-occurrence (undirected, not a dependency)",
      badgeClass:
        "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-200",
    };
  }
  return {
    symbol: "→",
    badgeText: `Observed ${edge.kind} dependency`,
    badgeClass:
      "border-sky-300 bg-sky-50 text-sky-900 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-200",
  };
}

function ServicesContent() {
  const { isAdmin } = useAuth();
  const [includeTest, setIncludeTest] = useState(false);
  const [services, setServices] = useState<ServiceRegistryItem[]>([]);
  const [healthByService, setHealthByService] = useState<
    Record<string, ServiceHealth>
  >({});
  const [stats, setStats] = useState<IncidentStatistics | null>(null);
  const [edges, setEdges] = useState<ServiceDependencyEdge[]>([]);
  const [selectedService, setSelectedService] = useState<string | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tierBusyService, setTierBusyService] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const loadServices = useCallback(
    async (withTest: boolean, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const svcParams = new URLSearchParams({
          page: "1",
          page_size: "100",
          sort_by: "service_name",
          sort_order: "asc",
          ...(withTest ? { include_test: "true" } : {}),
        });
        const [svcPage, depPage, statsResp] = await Promise.all([
          apiClient.listServices(svcParams, signal),
          apiClient.listServiceDependencies(withTest, 1, 200, signal),
          apiClient.getIncidentStatistics(withTest, signal),
        ]);

        const healthResults = await Promise.all(
          svcPage.items.map(async (item) => {
            try {
              const h = await apiClient.getServiceHealth(
                item.service_name,
                signal
              );
              return [item.service_name, h] as const;
            } catch {
              return null;
            }
          })
        );

        if (!signal?.aborted) {
          setServices(svcPage.items);
          const map: Record<string, ServiceHealth> = {};
          for (const entry of healthResults) {
            if (entry) map[entry[0]] = entry[1];
          }
          setHealthByService(map);
          setEdges(depPage.items);
          setStats(statsResp);
          setSelectedService((prev) =>
            prev && svcPage.items.some((s) => s.service_name === prev)
              ? prev
              : (svcPage.items[0]?.service_name ?? null)
          );
        }
      } catch (err: unknown) {
        if (signal?.aborted) return;
        setError(
          err instanceof ApiError ? err.message : "Failed to load services."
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
    void loadServices(includeTest, controller.signal);
    return () => controller.abort();
  }, [includeTest, loadServices]);

  async function handleTierChange(
    serviceName: string,
    newTier: CriticalityTier
  ) {
    if (!isAdmin || tierBusyService) return;
    setActionNotice(null);
    setActionError(null);
    setTierBusyService(serviceName);
    try {
      const updated = await apiClient.patchServiceTier(serviceName, newTier);
      setServices((prev) =>
        prev.map((s) =>
          s.service_name === serviceName
            ? { ...s, criticality_tier: updated.criticality_tier }
            : s
        )
      );
      setHealthByService((prev) => {
        const existing = prev[serviceName];
        if (!existing) return prev;
        return {
          ...prev,
          [serviceName]: {
            ...existing,
            criticality_tier: updated.criticality_tier,
          },
        };
      });
      setActionNotice(
        `Updated criticality tier for ${serviceName} to ${updated.criticality_tier.toUpperCase()}.`
      );
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setActionError(
          err.status === 403
            ? `Permission denied (403): ${err.message}`
            : err.message
        );
      } else {
        setActionError("Failed to update service tier.");
      }
    } finally {
      setTierBusyService(null);
    }
  }

  const activeByService = new Map<string, number>();
  for (const row of stats?.active_by_service ?? []) {
    activeByService.set(row.service, row.count);
  }

  const selectedEdges = selectedService
    ? edges.filter(
        (e) =>
          e.source_service === selectedService ||
          e.target_service === selectedService
      )
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
            Services &amp; Observed Dependencies
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Observed service health, criticality tiers, telemetry freshness, and
            observed dependency/co-occurrence edges.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200">
            <input
              type="checkbox"
              checked={includeTest}
              onChange={(e) => setIncludeTest(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
            />
            <span>Include test services</span>
          </label>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadServices(includeTest)}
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

      {actionNotice ? (
        <div
          role="status"
          className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200"
        >
          {actionNotice}
        </div>
      ) : null}

      {actionError ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
        >
          {actionError}
        </div>
      ) : null}

      {/* Services Table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:bg-slate-800/70 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">Service</th>
                <th className="px-4 py-3">Health</th>
                <th className="px-4 py-3">Criticality Tier</th>
                <th className="px-4 py-3">Heartbeat</th>
                <th className="px-4 py-3 text-right">Active Incidents</th>
                <th className="px-4 py-3">Last Telemetry</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading && services.length === 0 ? (
                Array.from({ length: 3 }).map((_, idx) => (
                  <tr key={idx}>
                    <td colSpan={6} className="px-4 py-3">
                      <div className="h-5 w-full animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                    </td>
                  </tr>
                ))
              ) : services.length > 0 ? (
                services.map((svc) => {
                  const health = healthByService[svc.service_name];
                  const isSelected = selectedService === svc.service_name;
                  return (
                    <tr
                      key={svc.service_name}
                      onClick={() => setSelectedService(svc.service_name)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? "bg-sky-50/70 dark:bg-sky-950/30"
                          : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                      }`}
                    >
                      <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">
                        <div className="flex items-center gap-2">
                          <span>{svc.service_name}</span>
                          {svc.is_test ? (
                            <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-slate-700 dark:bg-slate-700 dark:text-slate-200">
                              Test
                            </span>
                          ) : null}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex rounded-full border px-2 py-0.5 text-xs font-semibold uppercase ${healthBadgeStyle(
                            health?.health ?? "unknown"
                          )}`}
                        >
                          {health?.health ?? "unknown"}
                        </span>
                      </td>
                      <td
                        className="px-4 py-3"
                        onClick={(e) => e.stopPropagation()}
                      >
                        {isAdmin ? (
                          <select
                            aria-label={`Criticality tier for ${svc.service_name}`}
                            value={svc.criticality_tier}
                            disabled={tierBusyService === svc.service_name}
                            onChange={(e) =>
                              void handleTierChange(
                                svc.service_name,
                                e.target.value as CriticalityTier
                              )
                            }
                            className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-semibold uppercase text-slate-900 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                          >
                            {TIERS.map((tier) => (
                              <option key={tier} value={tier}>
                                {tier.toUpperCase()}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <span className="text-xs font-semibold uppercase text-slate-700 dark:text-slate-200">
                            {svc.criticality_tier}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                        {svc.expects_heartbeat
                          ? `Every ${svc.heartbeat_interval_seconds}s`
                          : "Not required"}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-slate-800 dark:text-slate-200">
                        {activeByService.get(svc.service_name) ?? 0}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                        <Timestamp
                          value={health?.last_telemetry_at ?? svc.last_seen_at}
                          emptyLabel="Never"
                        />
                        {health ? (
                          <span className="ml-2 text-[11px] text-slate-400">
                            (stale &gt; {health.stale_after_seconds}s)
                          </span>
                        ) : null}
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td
                    colSpan={6}
                    className="px-4 py-8 text-center text-sm text-slate-500 dark:text-slate-400"
                  >
                    No services observed yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected Service Detail + Observed Dependencies */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            {selectedService
              ? `Observed Edges for ${selectedService}`
              : "Service Edge Detail"}
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Undirected <span className="font-mono">trace_cooccurrence</span>{" "}
            edges indicate shared traces only and are labeled as co-occurrence,
            not directed dependencies.
          </p>

          {selectedEdges.length > 0 ? (
            <ul className="mt-4 space-y-2.5 text-xs">
              {selectedEdges.map((edge, idx) => {
                const rel = edgeRelationLabel(edge);
                return (
                  <li
                    key={`${edge.source_service}-${edge.target_service}-${edge.kind}-${idx}`}
                    className="rounded-lg border border-slate-200 p-3 dark:border-slate-800"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-white">
                        {edge.source_service} {rel.symbol} {edge.target_service}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${rel.badgeClass}`}
                      >
                        {rel.badgeText}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-500 dark:text-slate-400">
                      Observations: {edge.observation_count} · Evidence:{" "}
                      <span className="font-mono">{edge.evidence_type}</span> ·
                      Last seen: <Timestamp value={edge.last_seen_at} />
                    </p>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
              No observed dependency or co-occurrence edges for{" "}
              {selectedService ?? "the selected service"}.
            </p>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            All Observed Dependency Edges ({edges.length})
          </h2>
          {edges.length > 0 ? (
            <ul className="mt-4 max-h-96 space-y-2 overflow-y-auto text-xs">
              {edges.map((edge, idx) => {
                const rel = edgeRelationLabel(edge);
                return (
                  <li
                    key={`all-${edge.source_service}-${edge.target_service}-${edge.kind}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-2.5 dark:border-slate-800"
                  >
                    <div>
                      <span className="font-mono font-semibold text-slate-900 dark:text-white">
                        {edge.source_service} {rel.symbol} {edge.target_service}
                      </span>
                      <span className="ml-2 text-slate-500">
                        ({edge.observation_count}×)
                      </span>
                    </div>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${rel.badgeClass}`}
                    >
                      {rel.badgeText}
                    </span>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
              No observed edges recorded yet.
            </p>
          )}
        </section>
      </div>
    </div>
  );
}

export default function ServicesPage() {
  return (
    <ProtectedRoute>
      <AppShell>
        <ServicesContent />
      </AppShell>
    </ProtectedRoute>
  );
}
