import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { apiClient } from "@/lib/api/client";
import type {
  InvestigationEvidenceView,
  InvestigationHandoffResponse,
  InvestigationHypothesisView,
  InvestigationReportResponse,
  InvestigationSummary,
  OffsetPageResponse,
} from "@/lib/api/types";
import {
  INITIAL_POLL_INTERVAL_MS,
  isTerminalInvestigationStatus,
  useInvestigationPolling,
} from "@/lib/hooks/use-investigation-polling";

function makeSummary(overrides: Partial<InvestigationSummary> = {}): InvestigationSummary {
  return {
    id: 42,
    incident_id: 436,
    repository_id: 1,
    status: "RUNNING",
    completed_without_llm: true,
    cancel_requested: false,
    trigger_reason: "manual",
    triggered_by: 1,
    provider_name: "deterministic_fallback",
    model_name: null,
    prompt_version: "phase4-inv-v1",
    graph_version: "phase4-graph-v1",
    prompt_tokens: 0,
    completion_tokens: 0,
    total_tokens: 0,
    llm_calls: 0,
    graph_steps: 2,
    estimated_cost_usd: 0,
    confidence: null,
    summary: null,
    error_class: null,
    started_at: "2026-12-18T00:00:00Z",
    finished_at: null,
    created_at: "2026-12-18T00:00:00Z",
    ...overrides,
  };
}

const emptyHyps: OffsetPageResponse<InvestigationHypothesisView> = {
  items: [],
  total: 0,
  limit: 50,
  offset: 0,
};
const emptyEv: OffsetPageResponse<InvestigationEvidenceView> = {
  items: [],
  total: 0,
  limit: 100,
  offset: 0,
};
const emptyReport: InvestigationReportResponse = {
  investigation_id: 42,
  incident_id: 436,
  status: "COMPLETED",
  confidence: "INSUFFICIENT",
  completed_without_llm: true,
  summary: "Insufficient evidence to determine the root cause.",
  report: {
    schema_version: 1,
    graph_version: "phase4-graph-v1",
    prompt_version: "phase4-inv-v1",
    completed_without_llm: true,
    incident_id: 436,
    primary_service: "demo-shop",
    overall_confidence: "INSUFFICIENT",
    summary: "Insufficient evidence to determine the root cause.",
    insufficient_evidence: true,
    observed_facts: [],
    unknowns: ["No stack traces"],
    security_notes: [],
    rejected_hypotheses: [],
    dependency_context: [],
    git_summary: null,
    truncation_notes: [],
  },
};
const emptyHandoff: InvestigationHandoffResponse = {
  schema_version: 1,
  read_only: true,
  phase5_execution_enabled: false,
  investigation_id: 42,
  incident_id: 436,
  status: "COMPLETED",
  confidence: "INSUFFICIENT",
  selected_hypothesis: null,
  evidence_refs: [],
  repository: null,
  files: [],
  symbols: [],
  excerpts: [],
  commits: [],
  recommended_actions: [],
  recommended_tests: [],
  uncertainties: [],
  security_notes: [],
};

describe("useInvestigationPolling", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("identifies terminal vs active investigation statuses accurately", () => {
    expect(isTerminalInvestigationStatus("QUEUED")).toBe(false);
    expect(isTerminalInvestigationStatus("RUNNING")).toBe(false);
    expect(isTerminalInvestigationStatus("COMPLETED")).toBe(true);
    expect(isTerminalInvestigationStatus("FAILED")).toBe(true);
    expect(isTerminalInvestigationStatus("CANCELLED")).toBe(true);
  });

  it("polls at 3s with backoff while active, then stops and fetches detail endpoints on terminal state", async () => {
    const getInv = vi
      .spyOn(apiClient, "getInvestigation")
      .mockResolvedValueOnce(makeSummary({ status: "RUNNING", graph_steps: 2 }))
      .mockResolvedValueOnce(makeSummary({ status: "RUNNING", graph_steps: 2 }))
      .mockResolvedValueOnce(
        makeSummary({
          status: "COMPLETED",
          graph_steps: 12,
          confidence: "INSUFFICIENT",
          summary: "Insufficient evidence to determine the root cause.",
        })
      );
    const getHyps = vi.spyOn(apiClient, "getInvestigationHypotheses").mockResolvedValue(emptyHyps);
    const getEv = vi.spyOn(apiClient, "getInvestigationEvidence").mockResolvedValue(emptyEv);
    const getRep = vi.spyOn(apiClient, "getInvestigationReport").mockResolvedValue(emptyReport);
    const getHo = vi.spyOn(apiClient, "getInvestigationHandoff").mockResolvedValue(emptyHandoff);

    const { result } = renderHook(() => useInvestigationPolling(42));

    // Initial poll resolves -> RUNNING at 3s interval
    await act(async () => {
      await Promise.resolve();
    });
    expect(getInv).toHaveBeenCalledTimes(1);
    expect(result.current.polling).toBe(true);
    expect(result.current.pollIntervalMs).toBe(INITIAL_POLL_INTERVAL_MS);

    // Advance 3s -> second poll returns unchanged progress -> backs off to 4.5s
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    expect(getInv).toHaveBeenCalledTimes(2);
    expect(result.current.pollIntervalMs).toBe(4_500);

    // Advance 4.5s -> third poll returns COMPLETED -> stops polling and loads details
    await act(async () => {
      await vi.advanceTimersByTimeAsync(4_500);
    });
    expect(getInv).toHaveBeenCalledTimes(3);
    expect(result.current.polling).toBe(false);
    expect(result.current.investigation?.status).toBe("COMPLETED");
    expect(getHyps).toHaveBeenCalledTimes(1);
    expect(getEv).toHaveBeenCalledTimes(1);
    expect(getRep).toHaveBeenCalledTimes(1);
    expect(getHo).toHaveBeenCalledTimes(1);

    // Advancing further time triggers zero extra polls
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    expect(getInv).toHaveBeenCalledTimes(3);
  });

  it("aborts in-flight requests and cancels pending timers on unmount", async () => {
    let capturedSignal: AbortSignal | undefined;
    vi.spyOn(apiClient, "getInvestigation").mockImplementation((_id, signal) => {
      capturedSignal = signal;
      return new Promise(() => {
        // intentionally pending
      });
    });

    const { unmount } = renderHook(() => useInvestigationPolling(42));
    expect(capturedSignal?.aborted).toBe(false);
    unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });
});
