"use client";

export function Timestamp({
  value,
  emptyLabel = "—",
}: {
  value: string | null | undefined;
  emptyLabel?: string;
}) {
  if (!value) {
    return <span className="text-slate-400">{emptyLabel}</span>;
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return <span>{value}</span>;
  }
  const utcIso = parsed.toISOString();
  const localLabel = parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });

  return (
    <time
      dateTime={utcIso}
      title={`UTC: ${utcIso}`}
      className="cursor-help whitespace-nowrap underline decoration-dotted decoration-slate-400 underline-offset-2"
    >
      {localLabel}
    </time>
  );
}
