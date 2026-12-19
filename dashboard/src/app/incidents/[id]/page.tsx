"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import {
  InvestigationConfidenceBadge,
  InvestigationModeBadge,
  InvestigationStatusBadge,
} from "@/components/investigation-badges";
import { ProtectedRoute } from "@/components/protected-route";
import {
  CorrelationConfidenceBadge,
  SeverityBadge,
} from "@/components/severity-badge";
import { StatusBadge } from "@/components/status-badge";
import { Timestamp } from "@/components/timestamp";
import { TruncatableText } from "@/components/truncatable-text";
import { ApiError, apiClient } from "@/lib/api/client";
import type {
  IncidentEventExcerpt,
  IncidentSeverity,
  IncidentTimelineEntry,
  IncidentView,
  InvestigationSummary,
  PageResponse,
  RelatedIncidentItem,
} from "@/lib/api/types";
import { useAuth } from "@/lib/auth/auth-context";
import { useIncidentStream } from "@/lib/ws/incident-stream-context";

type ActiveDialog =
  | null
  | "acknowledge"
  | "assign"
  | "resolve"
  | "close"
  | "severity";

const ALL_SEVERITIES: readonly IncidentSeverity[] = [
  "SEV-1",
  "SEV-2",
  "SEV-3",
  "SEV-4",
  "INFORMATIONAL",
];

function extractStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function formatMetric(value: number | null): string {
  if (value === null) return "—";
  return Number.isInteger(value) ? String(value) : value.toFixed(4);
}

function IncidentDetailContent() {
  const params = useParams<{ id: string }>();
  const incidentId = Number.parseInt(params.id ?? "", 10);
  const { user, isAdmin } = useAuth();
  const { subscribe, reconnectGeneration } = useIncidentStream();

  const [incident, setIncident] = useState<IncidentView | null>(null);
  const [eventsPage, setEventsPage] =
    useState<PageResponse<IncidentEventExcerpt> | null>(null);
  const [timelinePage, setTimelinePage] =
    useState<PageResponse<IncidentTimelineEntry> | null>(null);
  const [relatedPage, setRelatedPage] =
    useState<PageResponse<RelatedIncidentItem> | null>(null);

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [dialog, setDialog] = useState<ActiveDialog>(null);
  const [actionReason, setActionReason] = useState("");
  const [assigneeInput, setAssigneeInput] = useState("");
  const [nextSeverity, setNextSeverity] = useState<IncidentSeverity>("SEV-3");
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const [latestInvestigations, setLatestInvestigations] = useState<InvestigationSummary[]>([]);
  const [investigateBusy, setInvestigateBusy] = useState(false);
  const [investigateError, setInvestigateError] = useState<string | null>(null);
  const [investigateNotice, setInvestigateNotice] = useState<{
    message: string;
    investigationId: number | null;
  } | null>(null);

  const loadAll = useCallback(
    async (signal?: AbortSignal) => {
      if (!Number.isFinite(incidentId) || incidentId <= 0) {
        setLoadError("Invalid incident ID.");
        setLoading(false);
        return;
      }
      setLoading(true);
      setLoadError(null);
      try {
        const invParams = new URLSearchParams({
          incident_id: String(incidentId),
          limit: "5",
          offset: "0",
        });
        const [inc, ev, tl, rel, invPage] = await Promise.all([
          apiClient.getIncident(incidentId, signal),
          apiClient.getIncidentEvents(incidentId, 1, 50, signal),
          apiClient.getIncidentTimeline(incidentId, 1, 50, signal),
          apiClient.getRelatedIncidents(incidentId, 1, 50, signal),
          apiClient.listInvestigations(invParams, signal).catch(() => null),
        ]);
        if (!signal?.aborted) {
          setIncident(inc);
          setEventsPage(ev);
          setTimelinePage(tl);
          setRelatedPage(rel);
          setNextSeverity(inc.severity);
          if (invPage) {
            setLatestInvestigations(invPage.items);
          }
        }
      } catch (err: unknown) {
        if (signal?.aborted) return;
        setLoadError(
          err instanceof ApiError ? err.message : "Failed to load incident."
        );
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [incidentId]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => controller.abort();
  }, [loadAll]);

  // Live refresh when an incident WebSocket event matches this incident ID.
  useEffect(() => {
    const unsubscribe = subscribe((event) => {
      if (event.incident_id === incidentId) {
        void loadAll();
      }
    });
    return unsubscribe;
  }, [subscribe, incidentId, loadAll]);

  // Refetch after WebSocket reconnect.
  useEffect(() => {
    if (reconnectGeneration > 0) {
      void loadAll();
    }
  }, [reconnectGeneration, loadAll]);

  function openDialog(kind: Exclude<ActiveDialog, null>) {
    setActionError(null);
    setActionNotice(null);
    setActionReason("");
    if (kind === "assign") {
      setAssigneeInput(user ? String(user.id) : "");
    }
    if (kind === "severity" && incident) {
      setNextSeverity(incident.severity);
    }
    setDialog(kind);
  }

  async function submitAction(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!dialog || !incident || actionBusy) return;
    setActionError(null);
    setActionNotice(null);

    if ((dialog === "close" || dialog === "severity") && !actionReason.trim()) {
      setActionError("A non-blank reason is required for this action.");
      return;
    }

    let parsedAssignee = 0;
    if (dialog === "assign") {
      parsedAssignee = Number.parseInt(assigneeInput.trim(), 10);
      if (!Number.isFinite(parsedAssignee) || parsedAssignee <= 0) {
        setActionError("Assignee ID must be a positive integer.");
        return;
      }
    }

    setActionBusy(true);
    try {
      let updated: IncidentView;
      if (dialog === "acknowledge") {
        updated = await apiClient.acknowledgeIncident(incident.id, actionReason);
      } else if (dialog === "assign") {
        updated = await apiClient.assignIncident(
          incident.id,
          parsedAssignee,
          actionReason
        );
      } else if (dialog === "resolve") {
        updated = await apiClient.resolveIncident(incident.id, actionReason);
      } else if (dialog === "close") {
        updated = await apiClient.closeIncident(incident.id, actionReason);
      } else {
        updated = await apiClient.overrideIncidentSeverity(
          incident.id,
          nextSeverity,
          actionReason
        );
      }
      setIncident(updated);
      setDialog(null);
      setActionNotice(`Action "${dialog}" completed.`);
      const tl = await apiClient.getIncidentTimeline(incident.id, 1, 50);
      setTimelinePage(tl);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 409) {
          setActionError(`State conflict (409): ${err.message}`);
        } else if (err.status === 403) {
          setActionError(`Permission denied (403): ${err.message}`);
        } else {
          setActionError(err.message);
        }
      } else {
        setActionError("Action failed unexpectedly.");
      }
    } finally {
      setActionBusy(false);
    }
  }

  async function handleStartInvestigation() {
    if (!incident || investigateBusy) return;
    setInvestigateBusy(true);
    setInvestigateError(null);
    setInvestigateNotice(null);
    try {
      const created = await apiClient.triggerInvestigation(incident.id, {
        trigger_reason: "manual",
      });
      setLatestInvestigations((prev) => [
        created,
        ...prev.filter((item) => item.id !== created.id),
      ]);
      setInvestigateNotice({
        message: `Investigation #${created.id} queued.`,
        investigationId: created.id,
      });
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 409) {
          // Locate the already-active investigation so the user can jump directly to it.
          const params = new URLSearchParams({
            incident_id: String(incident.id),
            limit: "10",
            offset: "0",
          });
          const refreshed = await apiClient.listInvestigations(params).catch(() => null);
          const active = refreshed?.items.find(
            (item) => item.status === "QUEUED" || item.status === "RUNNING"
          );
          if (refreshed) {
            setLatestInvestigations(refreshed.items);
          }
          setInvestigateNotice({
            message: active
              ? `An active investigation (#${active.id}) is already running for this incident.`
              : "An active investigation already exists for this incident.",
            investigationId: active ? active.id : null,
          });
        } else if (err.status === 429) {
          const retryMsg =
            err.retryAfterSeconds !== null
              ? ` Retry after ${err.retryAfterSeconds}s.`
              : "";
          setInvestigateError(`Rate limit or daily cap reached (429): ${err.message}${retryMsg}`);
        } else if (err.status === 503) {
          setInvestigateError(
            "Investigation queue is temporarily unavailable (503). Please try again shortly."
          );
        } else {
          setInvestigateError(err.message);
        }
      } else {
        setInvestigateError("Failed to start investigation.");
      }
    } finally {
      setInvestigateBusy(false);
    }
  }

  if (loading && !incident) {
    return (
      <div className="space-y-4">
        <div className="h-8 w-64 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
        <div className="h-40 w-full animate-pulse rounded-xl bg-slate-200 dark:bg-slate-800" />
      </div>
    );
  }

  if (loadError || !incident) {
    return (
      <div className="space-y-4">
        <Link
          href="/incidents"
          className="text-sm font-medium text-sky-600 hover:underline dark:text-sky-400"
        >
          ← Back to incidents
        </Link>
        <div
          role="alert"
          className="rounded-xl border border-rose-300 bg-rose-50 p-4 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
        >
          {loadError ?? "Incident not found."}
        </div>
      </div>
    );
  }

  const reasonFactors = extractStringList(
    incident.severity_reason.reason_factors
  );
  const detectorEvidence = extractStringList(
    incident.evidence.detector_evidence
  );
  const correlationObj =
    typeof incident.evidence.correlation === "object" &&
    incident.evidence.correlation !== null
      ? (incident.evidence.correlation as Record<string, unknown>)
      : null;
  const correlationStrength =
    correlationObj && typeof correlationObj.strength === "string"
      ? correlationObj.strength
      : null;
  const correlationEvidence = correlationObj
    ? extractStringList(correlationObj.evidence)
    : [];
  const evidenceJson = JSON.stringify(incident.evidence, null, 2);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          href="/incidents"
          className="text-sm font-medium text-sky-600 hover:underline dark:text-sky-400"
        >
          ← Back to incidents
        </Link>
        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
        >
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {/* Header & Actions */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm font-semibold text-slate-500 dark:text-slate-400">
                #{incident.id}
              </span>
              <SeverityBadge severity={incident.severity} />
              <StatusBadge status={incident.status} />
              {incident.is_test ? (
                <span className="rounded-full bg-slate-200 px-2 py-0.5 text-xs font-semibold uppercase text-slate-700 dark:bg-slate-700 dark:text-slate-200">
                  Test Incident
                </span>
              ) : null}
            </div>
            <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
              {incident.title}
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-300">
              {incident.description}
            </p>
            <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
              Rule: {incident.rule_id}
              {incident.fingerprint ? ` · Fingerprint: ${incident.fingerprint}` : ""}
            </p>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={investigateBusy}
              onClick={() => void handleStartInvestigation()}
              className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {investigateBusy ? "Starting..." : "Investigate"}
            </button>
            <button
              type="button"
              disabled={actionBusy}
              onClick={() => openDialog("acknowledge")}
              className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50"
            >
              Acknowledge
            </button>
            <button
              type="button"
              disabled={actionBusy}
              onClick={() => openDialog("assign")}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
            >
              Assign
            </button>
            <button
              type="button"
              disabled={actionBusy}
              onClick={() => openDialog("resolve")}
              className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
            >
              Resolve
            </button>
            {isAdmin ? (
              <>
                <button
                  type="button"
                  disabled={actionBusy}
                  onClick={() => openDialog("close")}
                  className="rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-900 disabled:opacity-50 dark:bg-slate-700 dark:hover:bg-slate-600"
                >
                  Close (Admin)
                </button>
                <button
                  type="button"
                  disabled={actionBusy}
                  onClick={() => openDialog("severity")}
                  className="rounded-lg bg-purple-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-purple-800 disabled:opacity-50"
                >
                  Override Severity (Admin)
                </button>
              </>
            ) : null}
          </div>
        </div>

        {investigateNotice ? (
          <div
            role="status"
            className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm text-indigo-950 dark:border-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-200"
          >
            <span>{investigateNotice.message}</span>
            {investigateNotice.investigationId !== null ? (
              <Link
                href={`/investigations/${investigateNotice.investigationId}`}
                className="font-semibold text-indigo-700 underline hover:text-indigo-900 dark:text-indigo-300"
              >
                Open Investigation #{investigateNotice.investigationId} →
              </Link>
            ) : null}
          </div>
        ) : null}

        {investigateError ? (
          <div
            role="alert"
            className="mt-4 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
          >
            {investigateError}
          </div>
        ) : null}

        {latestInvestigations.length > 0 ? (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-slate-700 dark:text-slate-300">
                Latest Investigation:
              </span>
              <Link
                href={`/investigations/${latestInvestigations[0]!.id}`}
                className="font-mono font-semibold text-sky-700 hover:underline dark:text-sky-400"
              >
                #{latestInvestigations[0]!.id}
              </Link>
              <InvestigationStatusBadge status={latestInvestigations[0]!.status} />
              <InvestigationConfidenceBadge confidence={latestInvestigations[0]!.confidence} />
              <InvestigationModeBadge
                completedWithoutLlm={latestInvestigations[0]!.completed_without_llm}
                providerName={latestInvestigations[0]!.provider_name}
                modelName={latestInvestigations[0]!.model_name}
              />
            </div>
            <Link
              href={`/investigations/${latestInvestigations[0]!.id}`}
              className="font-medium text-sky-700 hover:underline dark:text-sky-400"
            >
              View report →
            </Link>
          </div>
        ) : null}

        {actionNotice ? (
          <div
            role="status"
            className="mt-4 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200"
          >
            {actionNotice}
          </div>
        ) : null}

        {actionError ? (
          <div
            role="alert"
            className="mt-4 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
          >
            {actionError}
          </div>
        ) : null}

        {/* Key Metadata Grid */}
        <dl className="mt-6 grid gap-4 border-t border-slate-200 pt-4 text-sm sm:grid-cols-2 lg:grid-cols-4 dark:border-slate-800">
          <div>
            <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Primary Service
            </dt>
            <dd className="mt-0.5 font-semibold text-slate-900 dark:text-white">
              {incident.primary_service}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Assignee ID
            </dt>
            <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">
              {incident.assignee_id !== null ? `#${incident.assignee_id}` : "Unassigned"}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Occurrences / Events
            </dt>
            <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">
              {incident.occurrence_count} / {incident.event_count}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
              First Detected
            </dt>
            <dd className="mt-0.5 text-slate-900 dark:text-white">
              <Timestamp value={incident.detected_at} />
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Last Observed
            </dt>
            <dd className="mt-0.5 text-slate-900 dark:text-white">
              <Timestamp value={incident.last_seen_at} />
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Resolved At
            </dt>
            <dd className="mt-0.5 text-slate-900 dark:text-white">
              <Timestamp value={incident.resolved_at} emptyLabel="Not resolved" />
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Observed vs Baseline
            </dt>
            <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">
              {formatMetric(incident.observed_value)} /{" "}
              {formatMetric(incident.baseline_value)}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Anomaly Score
            </dt>
            <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">
              {formatMetric(incident.anomaly_score)}
            </dd>
          </div>
        </dl>
      </section>

      {/* Severity Reason, Detection Explanation & Correlation */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Detection &amp; Severity Explanation
          </h2>
          <div className="mt-3 space-y-3 text-sm">
            <div>
              <p className="text-xs font-medium uppercase text-slate-500 dark:text-slate-400">
                Severity Reason Factors
              </p>
              {reasonFactors.length > 0 ? (
                <ul className="mt-1 list-disc space-y-1 pl-5 text-xs text-slate-700 dark:text-slate-300">
                  {reasonFactors.map((factor, i) => (
                    <li key={i} className="font-mono">
                      {factor}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-xs text-slate-500">
                  {typeof incident.severity_reason.reason === "string"
                    ? incident.severity_reason.reason
                    : "Numeric policy evaluation recorded."}
                </p>
              )}
            </div>

            {detectorEvidence.length > 0 ? (
              <div>
                <p className="text-xs font-medium uppercase text-slate-500 dark:text-slate-400">
                  Detector Evidence
                </p>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {detectorEvidence.map((item, i) => (
                    <span
                      key={i}
                      className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200"
                    >
                      {item}
                    </span>
                  ))}
                </div>
              </div>
            ) : null}

            <div>
              <p className="text-xs font-medium uppercase text-slate-500 dark:text-slate-400">
                Sanitized Evidence Payload
              </p>
              <div className="mt-1 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                <TruncatableText text={evidenceJson} maxChars={400} mono />
              </div>
            </div>
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Correlation &amp; Affected Services
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Correlation identifies related or possibly related telemetry signals
            without asserting causal direction.
          </p>

          <div className="mt-3 space-y-4">
            <div>
              <p className="text-xs font-medium uppercase text-slate-500 dark:text-slate-400">
                Affected Services ({incident.affected_services.length})
              </p>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {incident.affected_services.map((svc) => (
                  <span
                    key={svc}
                    className="rounded-full border border-slate-300 bg-slate-50 px-2.5 py-0.5 text-xs font-medium text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
                  >
                    {svc}
                  </span>
                ))}
              </div>
            </div>

            {correlationStrength ? (
              <div className="space-y-2">
                <p className="text-xs font-medium uppercase text-slate-500 dark:text-slate-400">
                  Correlation Confidence
                </p>
                <CorrelationConfidenceBadge confidence={correlationStrength} />
                {correlationEvidence.length > 0 ? (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {correlationEvidence.slice(0, 12).map((ev, i) => (
                      <span
                        key={i}
                        className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                      >
                        {ev}
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                No cross-event correlation metadata recorded for this incident.
              </p>
            )}

            <div>
              <p className="text-xs font-medium uppercase text-slate-500 dark:text-slate-400">
                Related Incidents ({relatedPage?.total ?? 0})
              </p>
              {relatedPage && relatedPage.items.length > 0 ? (
                <ul className="mt-2 space-y-2">
                  {relatedPage.items.map((item) => (
                    <li
                      key={`${item.incident.id}-${item.method}`}
                      className="rounded-lg border border-slate-200 p-2.5 text-xs dark:border-slate-800"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <Link
                          href={`/incidents/${encodeURIComponent(String(item.incident.id))}`}
                          className="font-semibold text-sky-600 hover:underline dark:text-sky-400"
                        >
                          #{item.incident.id} {item.incident.title}
                        </Link>
                        <CorrelationConfidenceBadge confidence={item.confidence} />
                      </div>
                      <p className="mt-1 font-mono text-[11px] text-slate-500">
                        Method: {item.method} · Service: {item.incident.primary_service}
                      </p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  No related incidents linked.
                </p>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Timeline */}
      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          Timeline ({timelinePage?.total ?? 0})
        </h2>
        {timelinePage && timelinePage.items.length > 0 ? (
          <ol className="mt-3 space-y-3">
            {timelinePage.items.map((entry) => (
              <li
                key={entry.id}
                className="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-900 dark:text-white">
                      {entry.action}
                    </span>
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                      {entry.actor_type}
                      {entry.actor_id !== null ? ` #${entry.actor_id}` : ""}
                    </span>
                    {entry.from_state || entry.to_state ? (
                      <span className="font-mono text-xs text-slate-500">
                        {entry.from_state ?? "—"} → {entry.to_state ?? "—"}
                      </span>
                    ) : null}
                    {entry.old_severity || entry.new_severity ? (
                      <span className="font-mono text-xs text-slate-500">
                        {entry.old_severity ?? "—"} → {entry.new_severity ?? "—"}
                      </span>
                    ) : null}
                  </div>
                  <span className="text-xs text-slate-500">
                    <Timestamp value={entry.created_at} />
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                  <TruncatableText text={entry.reason} maxChars={300} />
                </p>
              </li>
            ))}
          </ol>
        ) : (
          <p className="mt-2 text-xs text-slate-500">No history entries yet.</p>
        )}
      </section>

      {/* Related Telemetry Events */}
      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          Linked Telemetry Events ({eventsPage?.total ?? 0})
        </h2>
        {eventsPage && eventsPage.items.length > 0 ? (
          <div className="mt-3 overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
              <thead className="bg-slate-50 text-slate-600 dark:bg-slate-800/70 dark:text-slate-300">
                <tr>
                  <th className="px-3 py-2">Timestamp</th>
                  <th className="px-3 py-2">Service</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Type</th>
                  <th className="px-3 py-2">Sanitized Excerpt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {eventsPage.items.map((ev) => (
                  <tr key={ev.event_id}>
                    <td className="px-3 py-2 text-slate-600 dark:text-slate-300">
                      <Timestamp value={ev.timestamp} />
                    </td>
                    <td className="px-3 py-2 font-medium text-slate-800 dark:text-slate-200">
                      {ev.service_name}
                    </td>
                    <td className="px-3 py-2 font-mono">{ev.severity}</td>
                    <td className="px-3 py-2 font-mono">{ev.event_type}</td>
                    <td className="max-w-md px-3 py-2 text-slate-700 dark:text-slate-300">
                      <TruncatableText text={ev.excerpt} maxChars={160} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="mt-2 text-xs text-slate-500">
            No linked telemetry events recorded.
          </p>
        )}
      </section>

      {/* Action Confirmation Modal */}
      {dialog ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="action-dialog-title"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-700 dark:bg-slate-900">
            <h2
              id="action-dialog-title"
              className="text-lg font-bold capitalize text-slate-900 dark:text-white"
            >
              Confirm {dialog}
            </h2>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              Incident #{incident.id} ({incident.status})
            </p>

            <form onSubmit={submitAction} className="mt-4 space-y-4">
              {dialog === "assign" ? (
                <div>
                  <label
                    htmlFor="assignee-id"
                    className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                  >
                    Assignee User ID
                  </label>
                  <div className="flex gap-2">
                    <input
                      id="assignee-id"
                      type="number"
                      min={1}
                      required
                      value={assigneeInput}
                      onChange={(e) => setAssigneeInput(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                    />
                    {user ? (
                      <button
                        type="button"
                        onClick={() => setAssigneeInput(String(user.id))}
                        className="shrink-0 rounded-lg border border-sky-300 bg-sky-50 px-2.5 py-1.5 text-xs font-medium text-sky-700 hover:bg-sky-100 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-300"
                      >
                        Assign to me (#{user.id})
                      </button>
                    ) : null}
                  </div>
                </div>
              ) : null}

              {dialog === "severity" ? (
                <div>
                  <label
                    htmlFor="next-severity"
                    className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                  >
                    New Severity
                  </label>
                  <select
                    id="next-severity"
                    value={nextSeverity}
                    onChange={(e) =>
                      setNextSeverity(e.target.value as IncidentSeverity)
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  >
                    {ALL_SEVERITIES.map((sev) => (
                      <option key={sev} value={sev}>
                        {sev}
                      </option>
                    ))}
                  </select>
                </div>
              ) : null}

              <div>
                <label
                  htmlFor="action-reason"
                  className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                >
                  Reason{" "}
                  {dialog === "close" || dialog === "severity"
                    ? "(required)"
                    : "(optional)"}
                </label>
                <textarea
                  id="action-reason"
                  rows={3}
                  maxLength={1000}
                  required={dialog === "close" || dialog === "severity"}
                  value={actionReason}
                  onChange={(e) => setActionReason(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  placeholder="Enter operator note..."
                />
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  disabled={actionBusy}
                  onClick={() => setDialog(null)}
                  className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={actionBusy}
                  className="rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50"
                >
                  {actionBusy ? "Submitting..." : "Confirm"}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default function IncidentDetailPage() {
  return (
    <ProtectedRoute>
      <AppShell>
        <IncidentDetailContent />
      </AppShell>
    </ProtectedRoute>
  );
}
