"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import {
  DETERMINISTIC_CONFIDENCE_TOOLTIP,
  InvestigationConfidenceBadge,
  InvestigationModeBadge,
  InvestigationStatusBadge,
} from "@/components/investigation-badges";
import { ProtectedRoute } from "@/components/protected-route";
import { Timestamp } from "@/components/timestamp";
import { ApiError, apiClient } from "@/lib/api/client";
import type {
  InvestigationConfidence,
  InvestigationStatus,
  InvestigationSummary,
  OffsetPageResponse,
} from "@/lib/api/types";

const STATUS_OPTIONS: readonly InvestigationStatus[] = [
  "QUEUED",
  "RUNNING",
  "COMPLETED",
  "FAILED",
  "CANCELLED",
];

const CONFIDENCE_OPTIONS: readonly InvestigationConfidence[] = [
  "HIGH",
  "MEDIUM",
  "LOW",
  "INSUFFICIENT",
];

const LIMIT_OPTIONS = [25, 50, 100, 200] as const;

function formatCost(cost: number): string {
  if (!Number.isFinite(cost) || cost <= 0) return "—";
  return `$${cost.toFixed(4)}`;
}

function formatTokens(tokens: number): string {
  if (!Number.isFinite(tokens) || tokens <= 0) return "—";
  return tokens.toLocaleString();
}

function InvestigationsListContent() {
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [confidenceFilter, setConfidenceFilter] = useState<string>("");
  const [incidentIdInput, setIncidentIdInput] = useState<string>("");
  const [appliedIncidentId, setAppliedIncidentId] = useState<string>("");
  const [modeFilter, setModeFilter] = useState<"" | "true" | "false">("");
  const [limit, setLimit] = useState<number>(50);
  const [offset, setOffset] = useState<number>(0);

  const [page, setPage] = useState<OffsetPageResponse<InvestigationSummary> | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const loadInvestigations = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      const params = new URLSearchParams();
      params.set("limit", String(limit));
      params.set("offset", String(offset));
      if (statusFilter) params.set("status", statusFilter);
      if (confidenceFilter) params.set("confidence", confidenceFilter);
      if (appliedIncidentId) params.set("incident_id", appliedIncidentId);
      if (modeFilter) params.set("completed_without_llm", modeFilter);

      try {
        const result = await apiClient.listInvestigations(params, signal);
        if (!signal?.aborted) {
          setPage(result);
        }
      } catch (err: unknown) {
        if (signal?.aborted) return;
        setError(
          err instanceof ApiError
            ? err.message
            : "Failed to load investigations."
        );
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [limit, offset, statusFilter, confidenceFilter, appliedIncidentId, modeFilter]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadInvestigations(controller.signal);
    return () => controller.abort();
  }, [loadInvestigations]);

  function handleIncidentFilterSubmit(e: FormEvent) {
    e.preventDefault();
    const cleaned = incidentIdInput.trim();
    if (cleaned && !/^\d+$/.test(cleaned)) {
      setError("Incident ID filter must be a positive integer.");
      return;
    }
    setOffset(0);
    setAppliedIncidentId(cleaned);
  }

  function handleReset() {
    setStatusFilter("");
    setConfidenceFilter("");
    setIncidentIdInput("");
    setAppliedIncidentId("");
    setModeFilter("");
    setLimit(50);
    setOffset(0);
  }

  const total = page?.total ?? 0;
  const items = page?.items ?? [];
  const startIdx = total === 0 ? 0 : offset + 1;
  const endIdx = Math.min(offset + items.length, total);
  const hasPrev = offset > 0;
  const hasNext = offset + limit < total;

  return (
    <AppShell>
      <div className="space-y-4">
        <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
              Investigations
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Read-only, evidence-driven incident investigations. Confidence levels are{" "}
              <span title={DETERMINISTIC_CONFIDENCE_TOOLTIP} className="underline decoration-dotted">
                computed by deterministic rules
              </span>
              , not by an AI model.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadInvestigations()}
            disabled={loading}
            className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>

        {/* Known API limitation notice (no backend changes in dashboard milestone) */}
        <div className="mb-4 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400">
          Note: The investigations list API does not expose an <code>is_test</code> filter or per-row
          hypothesis count. Open an investigation to view its full ranked hypotheses and evidence.
        </div>

        {/* Filters */}
        <form
          onSubmit={handleIncidentFilterSubmit}
          className="mb-5 grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-white p-4 shadow-xs sm:grid-cols-2 lg:grid-cols-6 dark:border-slate-800 dark:bg-slate-900"
        >
          <div>
            <label htmlFor="inv-status-filter" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Status
            </label>
            <select
              id="inv-status-filter"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setOffset(0);
              }}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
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
            <label htmlFor="inv-conf-filter" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Confidence
            </label>
            <select
              id="inv-conf-filter"
              value={confidenceFilter}
              onChange={(e) => {
                setConfidenceFilter(e.target.value);
                setOffset(0);
              }}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              <option value="">All confidence</option>
              {CONFIDENCE_OPTIONS.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="inv-mode-filter" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Execution Mode
            </label>
            <select
              id="inv-mode-filter"
              value={modeFilter}
              onChange={(e) => {
                setModeFilter(e.target.value as "" | "true" | "false");
                setOffset(0);
              }}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              <option value="">All modes</option>
              <option value="true">Evidence-based (no AI model)</option>
              <option value="false">Provider run</option>
            </select>
          </div>

          <div>
            <label htmlFor="inv-incident-filter" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Incident ID
            </label>
            <input
              id="inv-incident-filter"
              type="text"
              inputMode="numeric"
              placeholder="e.g. 436"
              value={incidentIdInput}
              onChange={(e) => setIncidentIdInput(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>

          <div>
            <label htmlFor="inv-limit-filter" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Page size
            </label>
            <select
              id="inv-limit-filter"
              value={limit}
              onChange={(e) => {
                setLimit(Number(e.target.value));
                setOffset(0);
              }}
              className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            >
              {LIMIT_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt} / page
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-end gap-2">
            <button
              type="submit"
              className="rounded-md bg-sky-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-sky-700"
            >
              Apply
            </button>
            <button
              type="button"
              onClick={handleReset}
              className="rounded-md border border-slate-300 px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              Reset
            </button>
          </div>
        </form>

        {/* Error state */}
        {error ? (
          <div
            role="alert"
            className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
          >
            {error}
          </div>
        ) : null}

        {/* Table */}
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white shadow-xs dark:border-slate-800 dark:bg-slate-900">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:bg-slate-950 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3">ID</th>
                <th className="px-4 py-3">Incident</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">Mode</th>
                <th className="px-4 py-3">Started</th>
                <th className="px-4 py-3">Finished</th>
                <th className="px-4 py-3" title="Per-row hypothesis count is not returned by the list API; open detail view to inspect hypotheses">
                  Steps
                </th>
                <th className="px-4 py-3">Tokens / Cost</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading && items.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-slate-500">
                    Loading investigations...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-slate-500">
                    No investigations match the current filters.
                  </td>
                </tr>
              ) : (
                items.map((inv) => (
                  <tr
                    key={inv.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/60"
                  >
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-semibold">
                      <Link
                        href={`/investigations/${inv.id}`}
                        className="text-sky-700 hover:underline dark:text-sky-400"
                      >
                        #{inv.id}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs">
                      <Link
                        href={`/incidents/${inv.incident_id}`}
                        className="text-slate-700 hover:text-sky-700 hover:underline dark:text-slate-300 dark:hover:text-sky-400"
                      >
                        Incident #{inv.incident_id}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <InvestigationStatusBadge status={inv.status} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <InvestigationConfidenceBadge confidence={inv.confidence} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <InvestigationModeBadge
                        completedWithoutLlm={inv.completed_without_llm}
                        providerName={inv.provider_name}
                        modelName={inv.model_name}
                      />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600 dark:text-slate-400">
                      {inv.started_at ? <Timestamp value={inv.started_at} /> : "—"}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600 dark:text-slate-400">
                      {inv.finished_at ? <Timestamp value={inv.finished_at} /> : "—"}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-700 dark:text-slate-300">
                      {inv.graph_steps > 0 ? `${inv.graph_steps}` : "—"}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {inv.total_tokens > 0 || inv.estimated_cost_usd > 0
                        ? `${formatTokens(inv.total_tokens)} / ${formatCost(inv.estimated_cost_usd)}`
                        : "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 text-sm text-slate-600 dark:text-slate-400">
          <span>
            Showing {startIdx}–{endIdx} of {total} investigation(s)
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={!hasPrev || loading}
              onClick={() => setOffset(Math.max(0, offset - limit))}
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={!hasNext || loading}
              onClick={() => setOffset(offset + limit)}
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </AppShell>
  );
}

export default function InvestigationsPage() {
  return (
    <ProtectedRoute>
      <InvestigationsListContent />
    </ProtectedRoute>
  );
}
