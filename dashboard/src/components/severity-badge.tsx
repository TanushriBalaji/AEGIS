import type { IncidentSeverity } from "@/lib/api/types";

const SEVERITY_STYLES: Record<
  IncidentSeverity,
  { badge: string; label: string }
> = {
  "SEV-1": {
    badge:
      "border-rose-300 bg-rose-100 text-rose-900 dark:border-rose-700 dark:bg-rose-950/80 dark:text-rose-200",
    label: "SEV-1 Critical",
  },
  "SEV-2": {
    badge:
      "border-orange-300 bg-orange-100 text-orange-900 dark:border-orange-700 dark:bg-orange-950/80 dark:text-orange-200",
    label: "SEV-2 High",
  },
  "SEV-3": {
    badge:
      "border-amber-300 bg-amber-100 text-amber-900 dark:border-amber-700 dark:bg-amber-950/80 dark:text-amber-200",
    label: "SEV-3 Medium",
  },
  "SEV-4": {
    badge:
      "border-sky-300 bg-sky-100 text-sky-900 dark:border-sky-700 dark:bg-sky-950/80 dark:text-sky-200",
    label: "SEV-4 Low",
  },
  INFORMATIONAL: {
    badge:
      "border-slate-300 bg-slate-100 text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200",
    label: "INFO",
  },
};

export function SeverityBadge({
  severity,
  compact = false,
}: {
  severity: IncidentSeverity;
  compact?: boolean;
}) {
  const style = SEVERITY_STYLES[severity];
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${style.badge}`}
    >
      {compact ? severity : style.label}
    </span>
  );
}

export function CorrelationConfidenceBadge({
  confidence,
}: {
  confidence: "DIRECT" | "STRONG" | "WEAK" | string;
}) {
  const normalized = confidence.toUpperCase();
  let cls =
    "border-slate-300 bg-slate-100 text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200";
  let wording = "Possibly related";
  if (normalized === "DIRECT") {
    cls =
      "border-emerald-300 bg-emerald-100 text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-200";
    wording = "Related (direct shared identifier)";
  } else if (normalized === "STRONG") {
    cls =
      "border-sky-300 bg-sky-100 text-sky-900 dark:border-sky-700 dark:bg-sky-950/70 dark:text-sky-200";
    wording = "Related (strong multi-signal match)";
  } else if (normalized === "WEAK") {
    cls =
      "border-amber-300 bg-amber-100 text-amber-900 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200";
    wording = "Possibly related (weak signal)";
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${cls}`}
    >
      <span>{normalized}</span>
      <span className="font-normal opacity-85">— {wording}</span>
    </span>
  );
}
