"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";

import { AppShell } from "@/components/app-shell";
import { ProtectedRoute } from "@/components/protected-route";
import { Timestamp } from "@/components/timestamp";
import { TruncatableText } from "@/components/truncatable-text";
import { ApiError, apiClient, type FieldValidationError } from "@/lib/api/client";
import type { DetectionRuleView, DetectorType } from "@/lib/api/types";
import { useAuth } from "@/lib/auth/auth-context";

const DETECTOR_TYPES: readonly DetectorType[] = [
  "error_rate_spike",
  "http_5xx_spike",
  "latency_degradation",
  "exception_frequency",
  "service_unavailable",
  "database_failure_pattern",
  "dependency_degradation",
  "repeated_critical_events",
];

const RATE_DETECTORS: ReadonlySet<DetectorType> = new Set([
  "error_rate_spike",
  "http_5xx_spike",
]);

interface EditFormState {
  name: string;
  description: string;
  enabled: boolean;
  windowMinutes: string;
  cooldownSeconds: string;
  threshold: string;
  minRequests: string;
  consecutiveWindows: string;
}

function numField(obj: Record<string, unknown>, key: string): string {
  const val = obj[key];
  return typeof val === "number" && Number.isFinite(val) ? String(val) : "";
}

function RulesContent() {
  const { isAdmin } = useAuth();
  const [rules, setRules] = useState<DetectionRuleView[]>([]);
  const [detectorFilter, setDetectorFilter] = useState<DetectorType | "">("");
  const [enabledFilter, setEnabledFilter] = useState<"" | "true" | "false">("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [editingRule, setEditingRule] = useState<DetectionRuleView | null>(null);
  const [form, setForm] = useState<EditFormState | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<FieldValidationError[]>([]);

  const loadRules = useCallback(
    async (
      detector: DetectorType | "",
      enabled: "" | "true" | "false",
      signal?: AbortSignal
    ) => {
      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams({
          page: "1",
          page_size: "100",
          sort_by: "rule_id",
          sort_order: "asc",
        });
        if (detector) params.set("detector_type", detector);
        if (enabled) params.set("enabled", enabled);
        const page = await apiClient.listDetectionRules(params, signal);
        if (!signal?.aborted) {
          setRules(page.items);
        }
      } catch (err: unknown) {
        if (signal?.aborted) return;
        setError(
          err instanceof ApiError
            ? err.message
            : "Failed to load detection rules."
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
    void loadRules(detectorFilter, enabledFilter, controller.signal);
    return () => controller.abort();
  }, [detectorFilter, enabledFilter, loadRules]);

  function openEdit(rule: DetectionRuleView) {
    setSaveError(null);
    setFieldErrors([]);
    setSaveNotice(null);
    setEditingRule(rule);
    setForm({
      name: rule.name,
      description: rule.description,
      enabled: rule.enabled,
      windowMinutes: String(rule.window_minutes),
      cooldownSeconds: String(rule.cooldown_seconds),
      threshold: numField(rule.params, "threshold"),
      minRequests: numField(rule.params, "min_requests"),
      consecutiveWindows: numField(rule.params, "consecutive_windows"),
    });
  }

  async function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editingRule || !form || !isAdmin || saving) return;
    setSaveError(null);
    setFieldErrors([]);

    const win = Number.parseInt(form.windowMinutes, 10);
    const cool = Number.parseInt(form.cooldownSeconds, 10);
    if (!Number.isFinite(win) || win < 1 || win > 60) {
      setSaveError("Window minutes must be an integer between 1 and 60.");
      return;
    }
    if (!Number.isFinite(cool) || cool < 0 || cool > 86400) {
      setSaveError("Cooldown seconds must be an integer between 0 and 86400.");
      return;
    }
    if (!form.name.trim()) {
      setSaveError("Rule name is required.");
      return;
    }

    const nextParams: Record<string, unknown> = { ...editingRule.params };
    if (form.threshold.trim() !== "") {
      const thresh = Number(form.threshold);
      if (!Number.isFinite(thresh) || thresh < 0) {
        setSaveError("Threshold must be a finite nonnegative number.");
        return;
      }
      if (RATE_DETECTORS.has(editingRule.detector_type) && thresh > 1) {
        setSaveError("Rate detector threshold must be between 0 and 1.");
        return;
      }
      nextParams.threshold = thresh;
    }
    if (form.minRequests.trim() !== "") {
      const minReq = Number.parseInt(form.minRequests, 10);
      if (!Number.isFinite(minReq) || minReq < 0) {
        setSaveError("Minimum requests must be an integer >= 0.");
        return;
      }
      nextParams.min_requests = minReq;
    }
    if (form.consecutiveWindows.trim() !== "") {
      const consec = Number.parseInt(form.consecutiveWindows, 10);
      if (!Number.isFinite(consec) || consec < 1) {
        setSaveError("Consecutive windows must be an integer >= 1.");
        return;
      }
      nextParams.consecutive_windows = consec;
    }

    setSaving(true);
    try {
      const updated = await apiClient.patchDetectionRule(editingRule.rule_id, {
        name: form.name.trim(),
        description: form.description.trim(),
        enabled: form.enabled,
        window_minutes: win,
        cooldown_seconds: cool,
        params: nextParams,
      });
      setRules((prev) =>
        prev.map((r) => (r.rule_id === updated.rule_id ? updated : r))
      );
      setSaveNotice(
        `Saved ${updated.rule_id} — new version v${updated.version}.`
      );
      setEditingRule(null);
      setForm(null);
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setSaveError(`Permission denied (403): ${err.message}`);
        } else if (err.status === 422) {
          setSaveError(err.message);
          setFieldErrors(err.fieldErrors);
        } else {
          setSaveError(err.message);
        }
      } else {
        setSaveError("Failed to save detection rule.");
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
            Detection Rules
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            {isAdmin
              ? "Versioned detection rules. Each save creates an immutable version."
              : "Read-only view of configured detection rules (admin role required to edit)."}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by detector type"
            value={detectorFilter}
            onChange={(e) =>
              setDetectorFilter(e.target.value as DetectorType | "")
            }
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
          >
            <option value="">All detectors</option>
            {DETECTOR_TYPES.map((dt) => (
              <option key={dt} value={dt}>
                {dt}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter by enabled state"
            value={enabledFilter}
            onChange={(e) =>
              setEnabledFilter(e.target.value as "" | "true" | "false")
            }
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
          >
            <option value="">All states</option>
            <option value="true">Enabled</option>
            <option value="false">Disabled</option>
          </select>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadRules(detectorFilter, enabledFilter)}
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

      {saveNotice ? (
        <div
          role="status"
          className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200"
        >
          {saveNotice}
        </div>
      ) : null}

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:bg-slate-800/70 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">Rule</th>
                <th className="px-4 py-3">Detector</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3">Window / Cooldown</th>
                <th className="px-4 py-3">Thresholds &amp; Params</th>
                <th className="px-4 py-3">Severity Mapping</th>
                <th className="px-4 py-3">Version</th>
                {isAdmin ? <th className="px-4 py-3 text-right">Actions</th> : null}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {loading && rules.length === 0 ? (
                Array.from({ length: 4 }).map((_, idx) => (
                  <tr key={idx}>
                    <td colSpan={isAdmin ? 8 : 7} className="px-4 py-3">
                      <div className="h-5 w-full animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                    </td>
                  </tr>
                ))
              ) : rules.length > 0 ? (
                rules.map((rule) => (
                  <tr
                    key={rule.rule_id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="max-w-xs px-4 py-3">
                      <div className="font-semibold text-slate-900 dark:text-white">
                        {rule.name}
                      </div>
                      <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {rule.rule_id}
                      </div>
                      {rule.description ? (
                        <div className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                          <TruncatableText text={rule.description} maxChars={100} />
                        </div>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {rule.detector_type}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex rounded-full border px-2 py-0.5 text-xs font-semibold ${
                          rule.enabled
                            ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200"
                            : "border-slate-300 bg-slate-100 text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
                        }`}
                      >
                        {rule.enabled ? "Enabled" : "Disabled"}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {rule.window_minutes}m / {rule.cooldown_seconds}s
                    </td>
                    <td className="max-w-xs px-4 py-3 text-xs text-slate-700 dark:text-slate-300">
                      <TruncatableText
                        text={JSON.stringify(rule.params)}
                        maxChars={90}
                        mono
                      />
                    </td>
                    <td className="max-w-[12rem] px-4 py-3 text-xs text-slate-700 dark:text-slate-300">
                      {Object.keys(rule.severity_mapping).length > 0 ? (
                        <TruncatableText
                          text={JSON.stringify(rule.severity_mapping)}
                          maxChars={60}
                          mono
                        />
                      ) : (
                        <span className="text-slate-400">Default</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-xs">
                      <span className="rounded bg-slate-100 px-2 py-0.5 font-mono font-semibold text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                        v{rule.version}
                      </span>
                      <div className="mt-1 text-[11px] text-slate-400">
                        <Timestamp value={rule.updated_at} />
                      </div>
                    </td>
                    {isAdmin ? (
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => openEdit(rule)}
                          className="rounded-lg border border-sky-300 bg-sky-50 px-3 py-1 text-xs font-semibold text-sky-700 hover:bg-sky-100 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-300"
                        >
                          Edit
                        </button>
                      </td>
                    ) : null}
                  </tr>
                ))
              ) : (
                <tr>
                  <td
                    colSpan={isAdmin ? 8 : 7}
                    className="px-4 py-8 text-center text-sm text-slate-500"
                  >
                    No detection rules match the current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Admin Edit Modal */}
      {isAdmin && editingRule && form ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="edit-rule-title"
        >
          <div className="w-full max-w-lg rounded-xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-700 dark:bg-slate-900">
            <h2
              id="edit-rule-title"
              className="text-lg font-bold text-slate-900 dark:text-white"
            >
              Edit Rule: {editingRule.rule_id}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Current version: v{editingRule.version} · Detector:{" "}
              <span className="font-mono">{editingRule.detector_type}</span>
            </p>

            {saveError ? (
              <div
                role="alert"
                className="mt-3 rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-900 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
              >
                <p>{saveError}</p>
                {fieldErrors.length > 0 ? (
                  <ul className="mt-1 list-disc pl-4">
                    {fieldErrors.map((fe, idx) => (
                      <li key={idx}>
                        <span className="font-mono">{fe.loc.join(".")}</span>:{" "}
                        {fe.msg}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            ) : null}

            <form onSubmit={handleSave} className="mt-4 space-y-3 text-sm">
              <div>
                <label
                  htmlFor="rule-name"
                  className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                >
                  Name
                </label>
                <input
                  id="rule-name"
                  type="text"
                  required
                  maxLength={200}
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                />
              </div>

              <div>
                <label
                  htmlFor="rule-desc"
                  className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                >
                  Description
                </label>
                <textarea
                  id="rule-desc"
                  rows={2}
                  maxLength={512}
                  value={form.description}
                  onChange={(e) =>
                    setForm({ ...form, description: e.target.value })
                  }
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                />
              </div>

              <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200">
                <input
                  type="checkbox"
                  checked={form.enabled}
                  onChange={(e) =>
                    setForm({ ...form, enabled: e.target.checked })
                  }
                  className="h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
                />
                <span>Rule enabled</span>
              </label>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="rule-window"
                    className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                  >
                    Window (minutes, 1–60)
                  </label>
                  <input
                    id="rule-window"
                    type="number"
                    min={1}
                    max={60}
                    required
                    value={form.windowMinutes}
                    onChange={(e) =>
                      setForm({ ...form, windowMinutes: e.target.value })
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  />
                </div>
                <div>
                  <label
                    htmlFor="rule-cooldown"
                    className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                  >
                    Cooldown (seconds, 0–86400)
                  </label>
                  <input
                    id="rule-cooldown"
                    type="number"
                    min={0}
                    max={86400}
                    required
                    value={form.cooldownSeconds}
                    onChange={(e) =>
                      setForm({ ...form, cooldownSeconds: e.target.value })
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  />
                </div>
                <div>
                  <label
                    htmlFor="rule-threshold"
                    className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                  >
                    Threshold{" "}
                    {RATE_DETECTORS.has(editingRule.detector_type)
                      ? "(0–1)"
                      : "(>= 0)"}
                  </label>
                  <input
                    id="rule-threshold"
                    type="number"
                    step="any"
                    min={0}
                    max={
                      RATE_DETECTORS.has(editingRule.detector_type)
                        ? 1
                        : undefined
                    }
                    value={form.threshold}
                    onChange={(e) =>
                      setForm({ ...form, threshold: e.target.value })
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  />
                </div>
                <div>
                  <label
                    htmlFor="rule-min-req"
                    className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-200"
                  >
                    Min Requests
                  </label>
                  <input
                    id="rule-min-req"
                    type="number"
                    min={0}
                    value={form.minRequests}
                    onChange={(e) =>
                      setForm({ ...form, minRequests: e.target.value })
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-white"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => {
                    setEditingRule(null);
                    setForm(null);
                  }}
                  className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50"
                >
                  {saving ? "Saving..." : "Save New Version"}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export default function RulesPage() {
  return (
    <ProtectedRoute>
      <AppShell>
        <RulesContent />
      </AppShell>
    </ProtectedRoute>
  );
}
