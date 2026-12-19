"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, apiClient } from "@/lib/api/client";
import type {
  InvestigationEvidenceView,
  InvestigationHandoffResponse,
  InvestigationHypothesisView,
  InvestigationReportResponse,
  InvestigationStatus,
  InvestigationSummary,
  OffsetPageResponse,
} from "@/lib/api/types";

export const INITIAL_POLL_INTERVAL_MS = 3_000;
export const MAX_POLL_INTERVAL_MS = 15_000;
export const POLL_BACKOFF_FACTOR = 1.5;

export function isTerminalInvestigationStatus(status: InvestigationStatus): boolean {
  return status === "COMPLETED" || status === "FAILED" || status === "CANCELLED";
}

export interface InvestigationDetailState {
  investigation: InvestigationSummary | null;
  hypotheses: OffsetPageResponse<InvestigationHypothesisView> | null;
  evidence: OffsetPageResponse<InvestigationEvidenceView> | null;
  report: InvestigationReportResponse | null;
  handoff: InvestigationHandoffResponse | null;
  loading: boolean;
  polling: boolean;
  pollIntervalMs: number;
  error: string | null;
  refresh: () => void;
}

export function useInvestigationPolling(investigationId: number): InvestigationDetailState {
  const [investigation, setInvestigation] = useState<InvestigationSummary | null>(null);
  const [hypotheses, setHypotheses] =
    useState<OffsetPageResponse<InvestigationHypothesisView> | null>(null);
  const [evidence, setEvidence] =
    useState<OffsetPageResponse<InvestigationEvidenceView> | null>(null);
  const [report, setReport] = useState<InvestigationReportResponse | null>(null);
  const [handoff, setHandoff] = useState<InvestigationHandoffResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [polling, setPolling] = useState<boolean>(false);
  const [pollIntervalMs, setPollIntervalMs] = useState<number>(INITIAL_POLL_INTERVAL_MS);
  const [error, setError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState<number>(0);

  const mountedRef = useRef<boolean>(true);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const controllerRef = useRef<AbortController | null>(null);

  const clearScheduled = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (controllerRef.current !== null) {
      controllerRef.current.abort();
      controllerRef.current = null;
    }
  }, []);

  const refresh = useCallback(() => {
    setReloadNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    clearScheduled();

    if (!Number.isFinite(investigationId) || investigationId <= 0) {
      setError("Invalid investigation ID.");
      setLoading(false);
      setPolling(false);
      return () => {
        mountedRef.current = false;
        clearScheduled();
      };
    }

    let currentDelay = INITIAL_POLL_INTERVAL_MS;
    let lastProgressKey = "";

    const loadDetails = async (signal: AbortSignal) => {
      const [hypsRes, evRes, repRes, hoRes] = await Promise.all([
        apiClient.getInvestigationHypotheses(investigationId, 50, 0, signal),
        apiClient.getInvestigationEvidence(investigationId, 100, 0, signal),
        apiClient.getInvestigationReport(investigationId, signal),
        apiClient.getInvestigationHandoff(investigationId, signal),
      ]);
      if (!signal.aborted && mountedRef.current) {
        setHypotheses(hypsRes);
        setEvidence(evRes);
        setReport(repRes);
        setHandoff(hoRes);
      }
    };

    const pollOnce = async (isInitial: boolean) => {
      const controller = new AbortController();
      controllerRef.current = controller;
      if (isInitial) {
        setLoading(true);
        setError(null);
      }
      try {
        const inv = await apiClient.getInvestigation(investigationId, controller.signal);
        if (controller.signal.aborted || !mountedRef.current) return;

        setInvestigation(inv);
        const progressKey = `${inv.status}:${inv.graph_steps}`;

        if (isTerminalInvestigationStatus(inv.status)) {
          setPolling(false);
          await loadDetails(controller.signal);
          if (!controller.signal.aborted && mountedRef.current) {
            setLoading(false);
          }
          return;
        }

        // Active (QUEUED or RUNNING): keep polling with backoff unless progress changed.
        if (isInitial) {
          setLoading(false);
        }
        setPolling(true);
        if (lastProgressKey && progressKey === lastProgressKey) {
          currentDelay = Math.min(
            MAX_POLL_INTERVAL_MS,
            Math.round(currentDelay * POLL_BACKOFF_FACTOR)
          );
        } else {
          currentDelay = INITIAL_POLL_INTERVAL_MS;
          lastProgressKey = progressKey;
        }
        setPollIntervalMs(currentDelay);

        timerRef.current = setTimeout(() => {
          if (mountedRef.current) {
            void pollOnce(false);
          }
        }, currentDelay);
      } catch (err: unknown) {
        if (controller.signal.aborted || !mountedRef.current) return;
        setPolling(false);
        setLoading(false);
        setError(
          err instanceof ApiError ? err.message : "Failed to load investigation."
        );
      }
    };

    void pollOnce(true);

    return () => {
      mountedRef.current = false;
      clearScheduled();
    };
  }, [investigationId, reloadNonce, clearScheduled]);

  return {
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
  };
}
