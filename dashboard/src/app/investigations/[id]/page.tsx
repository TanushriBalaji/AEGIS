"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useMemo, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import {
  DETERMINISTIC_CONFIDENCE_TOOLTIP,
  InvestigationConfidenceBadge,
  InvestigationModeBadge,
  InvestigationStatusBadge,
} from "@/components/investigation-badges";
import { ProtectedRoute } from "@/components/protected-route";
import { Timestamp } from "@/components/timestamp";
import { TruncatableText } from "@/components/truncatable-text";
import { ApiError, apiClient } from "@/lib/api/client";
import type {
  InvestigationEvidenceView,
  InvestigationFeedbackType,
  InvestigationFeedbackView,
} from "@/lib/api/types";
import { useAuth } from "@/lib/auth/auth-context";
import {
  isTerminalInvestigationStatus,
  useInvestigationPolling,
} from "@/lib/hooks/use-investigation-polling";

const INSUFFICIENT_BANNER_TEXT =
  "Insufficient evidence to determine the root cause.";

const FEEDBACK_OPTIONS: ReadonlyArray<{
  value: InvestigationFeedbackType;
  label: string;
}> = [
  { value: "USEFUL", label: "Useful" },
  { value: "INCORRECT", label: "Incorrect" },
  { value: "NEEDS_MORE_INVESTIGATION", label: "Needs more investigation" },
  { value: "CONFIRM_ROOT_CAUSE", label: "Confirm root cause (human annotation)" },
];

const MAX_FEEDBACK_COMMENT_CHARS = 2000;

interface SessionFeedbackEntry {
  record: InvestigationFeedbackView;
  reviewerEmail: string;
}

function shortHash(value: string | null, length = 7): string {
  if (!value) return "—";
  return value.length > length ? value.slice(0, length) : value;
}

function formatCost(cost: number): string {
  if (!Number.isFinite(cost) || cost <= 0) return "$0.0000";
  return `$${cost.toFixed(4)}`;
}

function findExcerptForCodeRef(
  evidenceItems: readonly InvestigationEvidenceView[],
  path: string,
  startLine: number,
  endLine: number
): string | null {
  const match = evidenceItems.find(
    (ev) =>
      ev.file_path === path &&
      ev.excerpt.trim().length > 0 &&
      (ev.start_line === null ||
        ev.end_line === null ||
        (ev.start_line <= endLine && ev.end_line >= startLine))
  );
  return match ? match.excerpt : null;
}

function InvestigationDetailContent() {
  const params = useParams<{ id: string }>();
  const investigationId = Number.parseInt(params.id ?? "", 10);
  const { user, isAdmin } = useAuth();

  const {
    investigation,
    hypotheses,
    evidence,
    report,
    handoff,
    loading,
    polling,
    pollIntervalMs,
    error,
    refresh,
  } = useInvestigationPolling(investigationId);

  const [cancelConfirmOpen, setCancelConfirmOpen] = useState(false);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);
  const [cancelNotice, setCancelNotice] = useState<string | null>(null);

  const [feedbackType, setFeedbackType] = useState<InvestigationFeedbackType>("USEFUL");
  const [feedbackHypothesisId, setFeedbackHypothesisId] = useState<string>("");
  const [feedbackComment, setFeedbackComment] = useState<string>("");
  const [feedbackBusy, setFeedbackBusy] = useState(false);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);
  const [feedbackNotice, setFeedbackNotice] = useState<string | null>(null);
  const [sessionFeedback, setSessionFeedback] = useState<SessionFeedbackEntry[]>([]);

  const evidenceItems = useMemo(() => evidence?.items ?? [], [evidence]);
  const hypothesisItems = useMemo(() => hypotheses?.items ?? [], [hypotheses]);
  const reportBody = report?.report ?? null;

  const isInsufficient = Boolean(
    investigation?.confidence === "INSUFFICIENT" ||
      reportBody?.insufficient_evidence ||
      investigation?.summary === INSUFFICIENT_BANNER_TEXT
  );

  const canCancel = Boolean(
    investigation &&
      !isTerminalInvestigationStatus(investigation.status) &&
      !investigation.cancel_requested &&
      (isAdmin || (user !== null && investigation.triggered_by === user.id))
  );

  const confirmedAnnotation = sessionFeedback.find(
    (entry) => entry.record.feedback_type === "CONFIRM_ROOT_CAUSE"
  );

  async function handleConfirmCancel() {
    if (!investigation || cancelBusy) return;
    setCancelBusy(true);
    setCancelError(null);
    setCancelNotice(null);
    try {
      const updated = await apiClient.cancelInvestigation(investigation.id);
      setCancelConfirmOpen(false);
      setCancelNotice(
        updated.status === "CANCELLED"
          ? `Investigation #${updated.id} cancelled.`
          : `Cancellation requested for investigation #${updated.id}.`
      );
      refresh();
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setCancelError("Permission denied (403): you can only cancel investigations you started.");
        } else if (err.status === 429) {
          setCancelError(
            `Rate limit exceeded (429).${err.retryAfterSeconds ? ` Retry after ${err.retryAfterSeconds}s.` : ""}`
          );
        } else {
          setCancelError(err.message);
        }
      } else {
        setCancelError("Failed to cancel investigation.");
      }
    } finally {
      setCancelBusy(false);
    }
  }

  async function handleSubmitFeedback(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!investigation || feedbackBusy) return;
    const trimmed = feedbackComment.trim();
    if (trimmed.length > MAX_FEEDBACK_COMMENT_CHARS) {
      setFeedbackError(`Comment must be at most ${MAX_FEEDBACK_COMMENT_CHARS} characters.`);
      return;
    }
    setFeedbackBusy(true);
    setFeedbackError(null);
    setFeedbackNotice(null);
    try {
      const parsedHypId = feedbackHypothesisId
        ? Number.parseInt(feedbackHypothesisId, 10)
        : null;
      const saved = await apiClient.submitInvestigationFeedback(investigation.id, {
        feedback_type: feedbackType,
        hypothesis_id:
          parsedHypId !== null && Number.isFinite(parsedHypId) ? parsedHypId : null,
        comment: trimmed || null,
      });
      setSessionFeedback((prev) => [
        { record: saved, reviewerEmail: user?.email ?? `user #${saved.user_id}` },
        ...prev,
      ]);
      setFeedbackComment("");
      setFeedbackNotice(
        `Feedback recorded (${saved.feedback_type}). No incident state or detection rule was modified.`
      );
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          setFeedbackError(
            `Rate limit exceeded (429).${err.retryAfterSeconds ? ` Retry after ${err.retryAfterSeconds}s.` : ""}`
          );
        } else {
          setFeedbackError(err.message);
        }
      } else {
        setFeedbackError("Failed to submit feedback.");
      }
    } finally {
      setFeedbackBusy(false);
    }
  }

  return (
    <AppShell>
      <div className="space-y-6">
        {/* Breadcrumb & Refresh */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm text-slate-600 dark:text-slate-400">
            <Link href="/investigations" className="hover:text-sky-700 hover:underline dark:hover:text-sky-400">
              Investigations
            </Link>
            <span aria-hidden="true">/</span>
            <span className="font-mono font-semibold text-slate-900 dark:text-white">
              #{Number.isFinite(investigationId) ? investigationId : "?"}
            </span>
          </div>
          <div className="flex items-center gap-2">
            {canCancel ? (
              <button
                type="button"
                onClick={() => {
                  setCancelError(null);
                  setCancelConfirmOpen(true);
                }}
                disabled={cancelBusy}
                className="rounded-md border border-rose-300 bg-rose-50 px-3 py-1.5 text-sm font-medium text-rose-800 hover:bg-rose-100 disabled:opacity-50 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
              >
                Cancel Investigation
              </button>
            ) : null}
            <button
              type="button"
              onClick={refresh}
              disabled={loading}
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        </div>

        {/* Cancel confirmation dialog */}
        {cancelConfirmOpen && investigation ? (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Confirm cancel investigation"
            className="rounded-lg border border-rose-300 bg-rose-50 p-4 dark:border-rose-800 dark:bg-rose-950/60"
          >
            <p className="text-sm font-semibold text-rose-950 dark:text-rose-100">
              Cancel investigation #{investigation.id}?
            </p>
            <p className="mt-1 text-xs text-rose-800 dark:text-rose-200">
              This sets the cancellation flag and stops the investigation between graph steps. The
              incident itself is not modified.
            </p>
            <div className="mt-3 flex items-center gap-2">
              <button
                type="button"
                disabled={cancelBusy}
                onClick={() => void handleConfirmCancel()}
                className="rounded-md bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {cancelBusy ? "Cancelling..." : "Confirm Cancel"}
              </button>
              <button
                type="button"
                disabled={cancelBusy}
                onClick={() => setCancelConfirmOpen(false)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
              >
                Keep Running
              </button>
            </div>
          </div>
        ) : null}

        {cancelNotice ? (
          <div
            role="status"
            className="rounded-md border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
          >
            {cancelNotice}
          </div>
        ) : null}

        {cancelError ? (
          <div
            role="alert"
            className="rounded-md border border-rose-300 bg-rose-50 px-4 py-2.5 text-sm text-rose-900 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
          >
            {cancelError}
          </div>
        ) : null}

        {confirmedAnnotation ? (
          <div
            role="status"
            className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm font-medium text-emerald-950 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-100"
          >
            Confirmed by {confirmedAnnotation.reviewerEmail} (human annotation)
          </div>
        ) : null}

        {/* Error state */}
        {error ? (
          <div
            role="alert"
            className="rounded-md border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
          >
            {error}
          </div>
        ) : null}

        {/* Initial loading */}
        {loading && !investigation ? (
          <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900">
            Loading investigation details...
          </div>
        ) : null}

        {investigation ? (
          <>
            {/* Header Card */}
            <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
                      Investigation #{investigation.id}
                    </h1>
                    <InvestigationStatusBadge status={investigation.status} />
                    <InvestigationConfidenceBadge confidence={investigation.confidence} />
                    <InvestigationModeBadge
                      completedWithoutLlm={investigation.completed_without_llm}
                      providerName={investigation.provider_name}
                      modelName={investigation.model_name}
                    />
                  </div>
                  <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
                    Incident:{" "}
                    <Link
                      href={`/incidents/${investigation.incident_id}`}
                      className="font-mono font-semibold text-sky-700 hover:underline dark:text-sky-400"
                    >
                      Incident #{investigation.incident_id}
                    </Link>
                    {reportBody?.primary_service ? (
                      <>
                        {" "}· Service:{" "}
                        <span className="font-mono text-slate-900 dark:text-slate-200">
                          {reportBody.primary_service}
                        </span>
                      </>
                    ) : null}
                  </p>
                </div>

                {polling ? (
                  <div
                    role="status"
                    aria-live="polite"
                    className="inline-flex items-center gap-2 rounded-full border border-sky-200 bg-sky-50 px-3 py-1 text-xs font-medium text-sky-800 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-200"
                  >
                    <span className="h-2 w-2 animate-pulse rounded-full bg-sky-500" aria-hidden="true" />
                    <span>
                      Polling ({Math.round(pollIntervalMs / 1000)}s interval) · Step{" "}
                      {investigation.graph_steps}
                    </span>
                  </div>
                ) : null}
              </div>

              {/* Metadata Grid */}
              <dl className="mt-4 grid grid-cols-2 gap-3 border-t border-slate-100 pt-4 text-xs sm:grid-cols-3 lg:grid-cols-6 dark:border-slate-800">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Started</dt>
                  <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                    {investigation.started_at ? <Timestamp value={investigation.started_at} /> : "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Finished</dt>
                  <dd className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                    {investigation.finished_at ? <Timestamp value={investigation.finished_at} /> : "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Graph / Prompt</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {investigation.graph_version} / {investigation.prompt_version ?? "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Provider / Model</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {investigation.provider_name ?? "none"} / {investigation.model_name ?? "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Tokens (in / out)</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {investigation.total_tokens > 0
                      ? `${investigation.total_tokens.toLocaleString()} (${investigation.prompt_tokens}/${investigation.completion_tokens})`
                      : "0"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400">Estimated Cost</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                    {formatCost(investigation.estimated_cost_usd)}
                  </dd>
                </div>
              </dl>

              {investigation.error_class ? (
                <div className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
                  Recorded error class: <code className="font-mono">{investigation.error_class}</code>
                </div>
              ) : null}
            </section>

            {/* Prominent Insufficient Evidence Banner OR Plain-Text Summary */}
            {isInsufficient ? (
              <section
                role="status"
                aria-label="Insufficient evidence notice"
                className="rounded-lg border-2 border-amber-400 bg-amber-50 p-5 dark:border-amber-700 dark:bg-amber-950/50"
              >
                <p className="text-base font-bold text-amber-950 dark:text-amber-100">
                  {INSUFFICIENT_BANNER_TEXT}
                </p>
                <p className="mt-1 text-sm text-amber-900 dark:text-amber-200">
                  No hypothesis met deterministic evidence and citation validation requirements.
                  Review the unknowns and missing evidence below before taking action.
                </p>
              </section>
            ) : investigation.summary ? (
              <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
                <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400">
                  Summary
                </h2>
                <div className="mt-2 text-sm text-slate-800 dark:text-slate-200">
                  <TruncatableText text={investigation.summary} maxChars={400} />
                </div>
              </section>
            ) : null}

            {/* Four-Way Separation: Observed Facts / Evidence-Backed Inferences / Unknowns / Speculation */}
            <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Evidence Separation
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Strictly separates observed telemetry/code facts from evidence-backed inferences,
                unknowns, and speculation.
              </p>

              <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                {/* 1. Observed facts */}
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                    Observed Facts
                  </h3>
                  {reportBody && reportBody.observed_facts.length > 0 ? (
                    <ul className="mt-2 list-disc space-y-1 pl-4 text-sm text-slate-800 dark:text-slate-200">
                      {reportBody.observed_facts.map((fact, idx) => (
                        <li key={idx}>{fact}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-2 text-sm italic text-slate-500">Not provided</p>
                  )}
                </div>

                {/* 2. Evidence-backed inferences */}
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                    Evidence-Backed Inferences
                  </h3>
                  {hypothesisItems.length > 0 ? (
                    <ul className="mt-2 list-disc space-y-1 pl-4 text-sm text-slate-800 dark:text-slate-200">
                      {hypothesisItems.map((h) => (
                        <li key={h.id}>
                          <span className="font-medium">Possible cause #{h.rank}:</span> {h.title}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-2 text-sm italic text-slate-500">Not provided</p>
                  )}
                </div>

                {/* 3. Unknowns / missing evidence */}
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                    Unknowns &amp; Missing Evidence
                  </h3>
                  {reportBody && reportBody.unknowns.length > 0 ? (
                    <ul className="mt-2 list-disc space-y-1 pl-4 text-sm text-slate-800 dark:text-slate-200">
                      {reportBody.unknowns.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-2 text-sm italic text-slate-500">Not provided</p>
                  )}
                </div>

                {/* 4. Speculation */}
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                    Speculation
                  </h3>
                  <p className="mt-2 text-sm italic text-slate-500">
                    Not provided (unverified claims are rejected by deterministic validation).
                  </p>
                </div>
              </div>
            </section>

            {/* Ranked Hypotheses */}
            <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                    Ranked Hypotheses ({hypothesisItems.length})
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Possible causes ranked by deterministic confidence ({DETERMINISTIC_CONFIDENCE_TOOLTIP}).
                  </p>
                </div>
              </div>

              {hypothesisItems.length === 0 ? (
                <p className="mt-4 text-sm text-slate-500">
                  No validated hypotheses survived citation checks for this investigation.
                </p>
              ) : (
                <div className="mt-4 space-y-4">
                  {hypothesisItems.map((hyp) => (
                    <article
                      key={hyp.id}
                      className="rounded-lg border border-slate-200 p-4 dark:border-slate-800"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                            Possible cause #{hyp.rank}
                          </p>
                          <h3 className="mt-0.5 text-base font-semibold text-slate-900 dark:text-white">
                            {hyp.title}
                          </h3>
                        </div>
                        <InvestigationConfidenceBadge
                          confidence={hyp.confidence}
                          score={hyp.confidence_score}
                        />
                      </div>

                      <div className="mt-2 text-sm text-slate-700 dark:text-slate-300">
                        <TruncatableText text={hyp.summary} maxChars={350} />
                      </div>

                      {/* Deterministic confidence breakdown */}
                      {Object.keys(hyp.confidence_breakdown).length > 0 ? (
                        <div className="mt-3 rounded-md bg-slate-50 p-3 text-xs dark:bg-slate-950/60">
                          <p className="font-semibold text-slate-700 dark:text-slate-300">
                            Deterministic Confidence Breakdown
                          </p>
                          <dl className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 font-mono text-slate-600 dark:text-slate-400">
                            {Object.entries(hyp.confidence_breakdown).map(([factor, val]) => (
                              <div key={factor} className="inline-flex gap-1">
                                <dt>{factor}:</dt>
                                <dd className="font-semibold text-slate-900 dark:text-slate-200">
                                  {val >= 0 ? `+${val.toFixed(2)}` : val.toFixed(2)}
                                </dd>
                              </div>
                            ))}
                          </dl>
                        </div>
                      ) : null}

                      {/* Supporting & Contradicting Evidence Anchor Links */}
                      <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div>
                          <p className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                            Supporting Evidence
                          </p>
                          <div className="mt-1 flex flex-wrap gap-1.5">
                            {hyp.supporting_evidence_ids.length > 0 ? (
                              hyp.supporting_evidence_ids.map((eid) => (
                                <a
                                  key={eid}
                                  href={`#evidence-${eid}`}
                                  className="rounded bg-sky-50 px-2 py-0.5 font-mono text-xs font-medium text-sky-800 ring-1 ring-inset ring-sky-200 hover:bg-sky-100 dark:bg-sky-950/60 dark:text-sky-300 dark:ring-sky-800"
                                >
                                  {eid}
                                </a>
                              ))
                            ) : (
                              <span className="text-xs text-slate-500">None</span>
                            )}
                          </div>
                        </div>

                        <div>
                          <p className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                            Contradicting Evidence
                          </p>
                          <div className="mt-1 flex flex-wrap gap-1.5">
                            {hyp.contradicting_evidence_ids.length > 0 ? (
                              hyp.contradicting_evidence_ids.map((eid) => (
                                <a
                                  key={eid}
                                  href={`#evidence-${eid}`}
                                  className="rounded bg-rose-50 px-2 py-0.5 font-mono text-xs font-medium text-rose-800 ring-1 ring-inset ring-rose-200 hover:bg-rose-100 dark:bg-rose-950/60 dark:text-rose-300 dark:ring-rose-800"
                                >
                                  {eid}
                                </a>
                              ))
                            ) : (
                              <span className="text-xs text-slate-500">None recorded</span>
                            )}
                          </div>
                        </div>
                      </div>

                      {/* Code References */}
                      {hyp.code_references.length > 0 ? (
                        <div className="mt-3">
                          <p className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                            Verified Code References
                          </p>
                          <div className="mt-1.5 space-y-2">
                            {hyp.code_references.map((ref, idx) => {
                              const excerpt = findExcerptForCodeRef(
                                evidenceItems,
                                ref.path,
                                ref.start_line,
                                ref.end_line
                              );
                              return (
                                <div
                                  key={`${ref.path}-${ref.start_line}-${idx}`}
                                  className="rounded-md border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950/60"
                                >
                                  <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-slate-800 dark:text-slate-200">
                                    {handoff?.repository?.name ? (
                                      <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[11px] dark:bg-slate-800">
                                        {handoff.repository.name}
                                      </span>
                                    ) : null}
                                    <span className="font-semibold">
                                      {ref.path}:{ref.start_line}-{ref.end_line}
                                    </span>
                                    {ref.symbol_name ? (
                                      <span className="text-sky-700 dark:text-sky-400">
                                        ({ref.symbol_name})
                                      </span>
                                    ) : null}
                                    {ref.commit_hash ? (
                                      <span
                                        title={ref.commit_hash}
                                        className="text-slate-500"
                                      >
                                        @{shortHash(ref.commit_hash)}
                                      </span>
                                    ) : null}
                                  </div>
                                  {excerpt ? (
                                    <pre className="mt-2 max-h-48 overflow-x-auto rounded bg-slate-900 p-2.5 font-mono text-xs text-slate-100">
                                      {excerpt}
                                    </pre>
                                  ) : null}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      ) : null}

                      {/* Related Commits */}
                      {hyp.commit_hashes.length > 0 ? (
                        <div className="mt-3">
                          <p className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                            Related Commits (suspicious, not proven)
                          </p>
                          <div className="mt-1 flex flex-wrap gap-1.5">
                            {hyp.commit_hashes.map((sha) => (
                              <span
                                key={sha}
                                title={sha}
                                className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200"
                              >
                                {shortHash(sha)}
                              </span>
                            ))}
                          </div>
                        </div>
                      ) : null}

                      {/* Recommended Actions & Tests */}
                      <div className="mt-3 grid grid-cols-1 gap-3 border-t border-slate-100 pt-3 sm:grid-cols-2 dark:border-slate-800">
                        <div>
                          <p className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                            Recommended Actions
                          </p>
                          {hyp.recommended_actions.length > 0 ? (
                            <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-slate-700 dark:text-slate-300">
                              {hyp.recommended_actions.map((act, i) => (
                                <li key={i}>{act}</li>
                              ))}
                            </ul>
                          ) : (
                            <p className="mt-1 text-xs italic text-slate-500">Not provided</p>
                          )}
                          <p className="mt-1.5 text-[11px] italic text-slate-500">
                            Potential risks: Not provided by backend report schema.
                          </p>
                        </div>

                        <div>
                          <p className="text-xs font-semibold text-slate-600 dark:text-slate-400">
                            Recommended Tests
                          </p>
                          {hyp.recommended_tests.length > 0 ? (
                            <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-slate-700 dark:text-slate-300">
                              {hyp.recommended_tests.map((t, i) => (
                                <li key={i}>{t}</li>
                              ))}
                            </ul>
                          ) : (
                            <p className="mt-1 text-xs italic text-slate-500">Not provided</p>
                          )}
                        </div>
                      </div>
                    </article>
                  ))}
                </div>
              )}

              {/* Rejected hypotheses audit notice */}
              {reportBody && reportBody.rejected_hypotheses.length > 0 ? (
                <div className="mt-4 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                  <p className="font-semibold">
                    Filtered by Anti-Fabrication Validation ({reportBody.rejected_hypotheses.length})
                  </p>
                  <ul className="mt-1 list-disc space-y-1 pl-4">
                    {reportBody.rejected_hypotheses.map((r, i) => (
                      <li key={i}>
                        <span className="font-medium">{r.title}:</span> {r.reasons.join("; ")}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </section>

            {/* Git Analysis Section */}
            <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                    Git Analysis
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Suspicious recent changes ranked by file/symbol overlap — correlation only, not
                    proven causality.
                  </p>
                </div>
                {reportBody?.git_summary?.head_commit ? (
                  <span
                    title={reportBody.git_summary.head_commit}
                    className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                  >
                    HEAD: {shortHash(reportBody.git_summary.head_commit)} (
                    {reportBody.git_summary.commits_analyzed} analyzed)
                  </span>
                ) : null}
              </div>

              {reportBody?.git_summary && reportBody.git_summary.top_commits.length > 0 ? (
                <div className="mt-3 overflow-x-auto">
                  <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
                    <thead className="bg-slate-50 font-semibold uppercase text-slate-600 dark:bg-slate-950 dark:text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Commit</th>
                        <th className="px-3 py-2">Suspicion Score</th>
                        <th className="px-3 py-2">Assessment</th>
                        <th className="px-3 py-2">Subject</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {reportBody.git_summary.top_commits.map((c) => (
                        <tr key={c.commit_hash}>
                          <td className="whitespace-nowrap px-3 py-2 font-mono" title={c.commit_hash}>
                            {c.short_hash || shortHash(c.commit_hash)}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 font-mono">
                            {c.suspicion_score.toFixed(2)}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2">
                            <span className="rounded-full bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-900 ring-1 ring-inset ring-amber-200 dark:bg-amber-950/60 dark:text-amber-200 dark:ring-amber-800">
                              Suspicious (not proven)
                            </span>
                          </td>
                          <td className="px-3 py-2 text-slate-800 dark:text-slate-200">
                            {c.subject}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="mt-3 text-sm text-slate-500">
                  No Git commits were analyzed for this investigation.
                </p>
              )}
            </section>

            {/* Evidence Panel */}
            <section
              id="evidence-panel"
              className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900"
            >
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Evidence ({evidenceItems.length})
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Provenance-hashed evidence items collected deterministically. All excerpts render as
                plain text only.
              </p>

              {evidenceItems.length === 0 ? (
                <p className="mt-3 text-sm text-slate-500">No evidence records persisted.</p>
              ) : (
                <div className="mt-4 space-y-3">
                  {evidenceItems.map((ev) => (
                    <div
                      key={ev.id}
                      id={`evidence-${ev.evidence_id}`}
                      className="scroll-mt-24 rounded-md border border-slate-200 p-3.5 target:ring-2 target:ring-sky-500 dark:border-slate-800"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded bg-slate-900 px-2 py-0.5 font-mono font-semibold text-white dark:bg-slate-700">
                            {ev.evidence_id}
                          </span>
                          <span className="rounded bg-slate-100 px-2 py-0.5 font-semibold text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                            {ev.evidence_type}
                          </span>
                          <span className="font-mono text-slate-600 dark:text-slate-400">
                            {ev.source_reference}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-3 text-slate-500">
                          <span>Relevance: {ev.relevance_score.toFixed(2)}</span>
                          <span title={ev.provenance_hash} className="font-mono">
                            sha256:{shortHash(ev.provenance_hash, 12)}
                          </span>
                          {ev.observed_at ? <Timestamp value={ev.observed_at} /> : null}
                        </div>
                      </div>

                      {ev.file_path ? (
                        <p className="mt-1.5 font-mono text-xs text-slate-700 dark:text-slate-300">
                          {ev.file_path}
                          {ev.start_line !== null
                            ? `:${ev.start_line}${ev.end_line !== null ? `-${ev.end_line}` : ""}`
                            : ""}
                          {ev.symbol_name ? ` (${ev.symbol_name})` : ""}
                          {ev.commit_hash ? ` @${shortHash(ev.commit_hash)}` : ""}
                        </p>
                      ) : null}

                      <div className="mt-1.5 text-sm text-slate-800 dark:text-slate-200">
                        <TruncatableText text={ev.explanation} maxChars={300} />
                      </div>

                      {ev.excerpt ? (
                        <pre className="mt-2 max-h-48 overflow-x-auto rounded bg-slate-900 p-2.5 font-mono text-xs text-slate-100">
                          {ev.excerpt}
                        </pre>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Tool Audit Note */}
            <section className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400">
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                Execution Audit:
              </span>{" "}
              {investigation.graph_steps} graph step(s) executed under{" "}
              <code className="font-mono">{investigation.graph_version}</code>. Per-node{" "}
              <code>investigation_tool_audit</code> rows are stored in PostgreSQL and are not
              exposed via a separate REST endpoint.
            </section>

            {/* Read-Only Phase 5 Handoff Panel */}
            {handoff ? (
              <section className="rounded-lg border border-indigo-200 bg-indigo-50/40 p-5 dark:border-indigo-900 dark:bg-indigo-950/20">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                      Phase 5 Handoff (Read-Only)
                    </h2>
                    <p className="text-xs font-medium text-indigo-900 dark:text-indigo-200">
                      Read-only handoff for a future phase. Nothing is applied.
                    </p>
                  </div>
                  <span className="rounded-full bg-indigo-100 px-2.5 py-0.5 font-mono text-xs font-semibold text-indigo-900 dark:bg-indigo-900/60 dark:text-indigo-200">
                    read_only={String(handoff.read_only)} · execution=
                    {String(handoff.phase5_execution_enabled)}
                  </span>
                </div>

                <dl className="mt-4 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <dt className="font-semibold text-slate-600 dark:text-slate-400">Repository</dt>
                    <dd className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {handoff.repository
                        ? `${handoff.repository.name} (${handoff.repository.default_branch} @${shortHash(handoff.repository.indexed_commit)})`
                        : "None"}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-semibold text-slate-600 dark:text-slate-400">
                      Validated Files
                    </dt>
                    <dd className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {handoff.files.length > 0 ? handoff.files.join(", ") : "None"}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-semibold text-slate-600 dark:text-slate-400">
                      Validated Symbols
                    </dt>
                    <dd className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {handoff.symbols.length > 0 ? handoff.symbols.join(", ") : "None"}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-semibold text-slate-600 dark:text-slate-400">
                      Validated Commits
                    </dt>
                    <dd className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {handoff.commits.length > 0
                        ? handoff.commits.map((c) => shortHash(c)).join(", ")
                        : "None"}
                    </dd>
                  </div>
                </dl>

                {handoff.security_notes.length > 0 ? (
                  <div className="mt-3 text-xs text-slate-700 dark:text-slate-300">
                    <span className="font-semibold">Security Notes:</span>{" "}
                    {handoff.security_notes.join("; ")}
                  </div>
                ) : null}
              </section>
            ) : null}

            {/* Analyst Feedback Form & Session-Scoped History */}
            <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Analyst Feedback
              </h2>
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                Human annotation only — feedback never changes incident status, severity, detection
                rules, or applies any change.
              </p>

              <form onSubmit={(e) => void handleSubmitFeedback(e)} className="mt-4 space-y-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="fb-type"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      Feedback Type
                    </label>
                    <select
                      id="fb-type"
                      value={feedbackType}
                      onChange={(e) =>
                        setFeedbackType(e.target.value as InvestigationFeedbackType)
                      }
                      className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                    >
                      {FEEDBACK_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="fb-hypothesis"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      Hypothesis (optional)
                    </label>
                    <select
                      id="fb-hypothesis"
                      value={feedbackHypothesisId}
                      onChange={(e) => setFeedbackHypothesisId(e.target.value)}
                      className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                    >
                      <option value="">General investigation feedback</option>
                      {hypothesisItems.map((h) => (
                        <option key={h.id} value={String(h.id)}>
                          #{h.rank}: {h.title.slice(0, 80)}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="fb-comment"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Comment (optional, plain text, max {MAX_FEEDBACK_COMMENT_CHARS} chars)
                  </label>
                  <textarea
                    id="fb-comment"
                    rows={3}
                    maxLength={MAX_FEEDBACK_COMMENT_CHARS}
                    value={feedbackComment}
                    onChange={(e) => setFeedbackComment(e.target.value)}
                    placeholder="Record reviewer observations..."
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  />
                  <p className="mt-0.5 text-right text-[11px] text-slate-500">
                    {feedbackComment.length} / {MAX_FEEDBACK_COMMENT_CHARS}
                  </p>
                </div>

                {feedbackError ? (
                  <div
                    role="alert"
                    className="rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
                  >
                    {feedbackError}
                  </div>
                ) : null}

                {feedbackNotice ? (
                  <div
                    role="status"
                    className="rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-xs text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
                  >
                    {feedbackNotice}
                  </div>
                ) : null}

                <button
                  type="submit"
                  disabled={feedbackBusy}
                  className="rounded-md bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-700 disabled:opacity-50"
                >
                  {feedbackBusy ? "Submitting..." : "Submit Feedback"}
                </button>
              </form>

              {/* Session-scoped feedback list */}
              <div className="mt-5 border-t border-slate-100 pt-4 dark:border-slate-800">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400">
                  Feedback Recorded This Session ({sessionFeedback.length})
                </h3>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  Session-scoped history only — the backend API persists feedback to PostgreSQL but
                  does not expose a list-feedback endpoint.
                </p>
                {sessionFeedback.length === 0 ? (
                  <p className="mt-2 text-xs italic text-slate-500">
                    No feedback submitted in this session yet.
                  </p>
                ) : (
                  <ul className="mt-2 space-y-2">
                    {sessionFeedback.map((entry) => (
                      <li
                        key={entry.record.id}
                        className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {entry.record.feedback_type === "CONFIRM_ROOT_CAUSE"
                              ? `Confirmed by ${entry.reviewerEmail} (human annotation)`
                              : `${entry.record.feedback_type} · ${entry.reviewerEmail}`}
                          </span>
                          {entry.record.created_at ? (
                            <Timestamp value={entry.record.created_at} />
                          ) : null}
                        </div>
                        {entry.record.comment ? (
                          <p className="mt-1 whitespace-pre-wrap text-slate-700 dark:text-slate-300">
                            {entry.record.comment}
                          </p>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </section>
          </>
        ) : null}
      </div>
    </AppShell>
  );
}

export default function InvestigationDetailPage() {
  return (
    <ProtectedRoute>
      <InvestigationDetailContent />
    </ProtectedRoute>
  );
}
