"use client";

import type {
  InvestigationConfidence,
  InvestigationStatus,
  RepositoryIndexStatus,
} from "@/lib/api/types";

export const DETERMINISTIC_CONFIDENCE_TOOLTIP =
  "Computed by deterministic rules, not by the AI model";

export function getInvestigationModeInfo(input: {
  completed_without_llm: boolean;
  provider_name: string | null;
  model_name: string | null;
}): { label: string; kind: "no_llm" | "fake" | "real_ai" } {
  const provider = (input.provider_name ?? "").trim().toLowerCase();
  if (input.completed_without_llm || !provider || provider === "deterministic_fallback" || provider === "none") {
    return {
      label: "Evidence-based, no AI model used",
      kind: "no_llm",
    };
  }
  if (provider === "fake") {
    return {
      label: "Fake provider (test)",
      kind: "fake",
    };
  }
  const modelLabel = (input.model_name ?? "").trim() || input.provider_name!.trim();
  return {
    label: `AI model: ${modelLabel}`,
    kind: "real_ai",
  };
}

const INV_STATUS_STYLES: Record<InvestigationStatus, string> = {
  QUEUED:
    "bg-slate-100 text-slate-800 ring-1 ring-inset ring-slate-300 dark:bg-slate-800 dark:text-slate-200 dark:ring-slate-600",
  RUNNING:
    "bg-sky-100 text-sky-900 ring-1 ring-inset ring-sky-300 dark:bg-sky-950/70 dark:text-sky-200 dark:ring-sky-700",
  COMPLETED:
    "bg-emerald-100 text-emerald-900 ring-1 ring-inset ring-emerald-300 dark:bg-emerald-950/70 dark:text-emerald-200 dark:ring-emerald-700",
  FAILED:
    "bg-rose-100 text-rose-900 ring-1 ring-inset ring-rose-300 dark:bg-rose-950/70 dark:text-rose-200 dark:ring-rose-700",
  CANCELLED:
    "bg-amber-100 text-amber-900 ring-1 ring-inset ring-amber-300 dark:bg-amber-950/70 dark:text-amber-200 dark:ring-amber-700",
};

export function InvestigationStatusBadge({ status }: { status: InvestigationStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold tracking-wide ${INV_STATUS_STYLES[status]}`}
    >
      {status}
    </span>
  );
}

const CONFIDENCE_STYLES: Record<InvestigationConfidence, string> = {
  HIGH: "bg-emerald-100 text-emerald-900 ring-1 ring-inset ring-emerald-300 dark:bg-emerald-950/70 dark:text-emerald-200 dark:ring-emerald-700",
  MEDIUM:
    "bg-amber-100 text-amber-900 ring-1 ring-inset ring-amber-300 dark:bg-amber-950/70 dark:text-amber-200 dark:ring-amber-700",
  LOW: "bg-orange-100 text-orange-900 ring-1 ring-inset ring-orange-300 dark:bg-orange-950/70 dark:text-orange-200 dark:ring-orange-700",
  INSUFFICIENT:
    "bg-slate-200 text-slate-800 ring-1 ring-inset ring-slate-400 dark:bg-slate-800 dark:text-slate-200 dark:ring-slate-600",
};

export function InvestigationConfidenceBadge({
  confidence,
  score,
}: {
  confidence: InvestigationConfidence | null;
  score?: number | null;
}) {
  if (!confidence) {
    return (
      <span
        className="inline-flex items-center rounded-full bg-slate-100 px-2.5 py-0.5 text-xs font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-400"
        title={DETERMINISTIC_CONFIDENCE_TOOLTIP}
      >
        Pending
      </span>
    );
  }
  const scoreText =
    typeof score === "number" && Number.isFinite(score)
      ? ` (${Math.round(score * 100)}%)`
      : "";
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold tracking-wide ${CONFIDENCE_STYLES[confidence]}`}
      title={DETERMINISTIC_CONFIDENCE_TOOLTIP}
      aria-label={`Confidence ${confidence}${scoreText}. ${DETERMINISTIC_CONFIDENCE_TOOLTIP}`}
    >
      <span>{confidence}{scoreText}</span>
      <span aria-hidden="true" className="text-[10px] opacity-75">
        ⓘ
      </span>
    </span>
  );
}

export function InvestigationModeBadge({
  completedWithoutLlm,
  providerName,
  modelName,
}: {
  completedWithoutLlm: boolean;
  providerName: string | null;
  modelName: string | null;
}) {
  const info = getInvestigationModeInfo({
    completed_without_llm: completedWithoutLlm,
    provider_name: providerName,
    model_name: modelName,
  });
  const cls =
    info.kind === "no_llm"
      ? "bg-slate-100 text-slate-800 ring-1 ring-inset ring-slate-300 dark:bg-slate-800 dark:text-slate-200 dark:ring-slate-600"
      : info.kind === "fake"
      ? "bg-amber-50 text-amber-900 ring-1 ring-inset ring-amber-300 dark:bg-amber-950/60 dark:text-amber-200 dark:ring-amber-700"
      : "bg-indigo-100 text-indigo-900 ring-1 ring-inset ring-indigo-300 dark:bg-indigo-950/70 dark:text-indigo-200 dark:ring-indigo-700";

  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${cls}`}
    >
      {info.label}
    </span>
  );
}

const REPO_STATUS_STYLES: Record<RepositoryIndexStatus, string> = {
  PENDING: "bg-slate-100 text-slate-800 ring-1 ring-inset ring-slate-300 dark:bg-slate-800 dark:text-slate-200",
  INDEXING: "bg-sky-100 text-sky-900 ring-1 ring-inset ring-sky-300 dark:bg-sky-950/70 dark:text-sky-200",
  READY: "bg-emerald-100 text-emerald-900 ring-1 ring-inset ring-emerald-300 dark:bg-emerald-950/70 dark:text-emerald-200",
  FAILED: "bg-rose-100 text-rose-900 ring-1 ring-inset ring-rose-300 dark:bg-rose-950/70 dark:text-rose-200",
};

export function RepositoryIndexStatusBadge({ status }: { status: RepositoryIndexStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold ${REPO_STATUS_STYLES[status]}`}
    >
      {status}
    </span>
  );
}
