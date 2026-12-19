import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import {
  DETERMINISTIC_CONFIDENCE_TOOLTIP,
  InvestigationConfidenceBadge,
  InvestigationModeBadge,
  getInvestigationModeInfo,
} from "@/components/investigation-badges";
import {
  ResponseParseError,
  parseInvestigationEvidence,
  parseInvestigationHandoff,
  parseInvestigationHypothesis,
  parseInvestigationReport,
  parseInvestigationSummary,
  parseOffsetPage,
  parseRepositoryView,
} from "@/lib/api/parsers";

describe("Phase 4 investigation parsers", () => {
  const validSummary = {
    id: 1,
    incident_id: 436,
    repository_id: 1,
    status: "COMPLETED",
    completed_without_llm: true,
    cancel_requested: false,
    trigger_reason: "manual",
    triggered_by: 2,
    provider_name: "deterministic_fallback",
    model_name: null,
    prompt_version: "phase4-inv-v1",
    graph_version: "phase4-graph-v1",
    prompt_tokens: 0,
    completion_tokens: 0,
    total_tokens: 0,
    llm_calls: 0,
    graph_steps: 12,
    estimated_cost_usd: 0,
    confidence: "HIGH",
    summary: "Deterministic synthesis",
    error_class: null,
    started_at: "2026-12-18T00:00:00Z",
    finished_at: "2026-12-18T00:00:05Z",
    created_at: "2026-12-18T00:00:00Z",
  };

  it("parses valid investigation summary and offset page", () => {
    const page = parseOffsetPage(
      { items: [validSummary], total: 1, limit: 50, offset: 0 },
      parseInvestigationSummary,
      "InvestigationsPage"
    );
    expect(page.total).toBe(1);
    expect(page.items[0]?.id).toBe(1);
    expect(page.items[0]?.completed_without_llm).toBe(true);
  });

  it("throws ResponseParseError on unexpected enum or missing fields", () => {
    expect(() =>
      parseInvestigationSummary({ ...validSummary, status: "INVENTED_STATUS" })
    ).toThrow(ResponseParseError);
    expect(() => parseInvestigationSummary({ id: "not-a-number" })).toThrow(
      ResponseParseError
    );
    expect(() =>
      parseInvestigationEvidence({ id: 1, evidence_type: "UNKNOWN_TYPE" })
    ).toThrow(ResponseParseError);
    expect(() =>
      parseInvestigationHypothesis({ id: 1, confidence: "CERTAIN" })
    ).toThrow(ResponseParseError);
    expect(() => parseRepositoryView({ id: 1, index_status: "BROKEN" })).toThrow(
      ResponseParseError
    );
  });

  it("defensively parses report and read-only handoff payloads", () => {
    const report = parseInvestigationReport({
      investigation_id: 1,
      incident_id: 436,
      status: "COMPLETED",
      confidence: "HIGH",
      completed_without_llm: true,
      summary: "Summary",
      report: {
        observed_facts: ["Fact 1"],
        unknowns: ["Unknown 1"],
        insufficient_evidence: false,
        git_summary: {
          head_commit: "e0ba96c",
          commits_analyzed: 4,
          top_commits: [
            {
              commit_hash: "b764118" + "0".repeat(33),
              short_hash: "b764118",
              suspicion_score: 0.88,
              is_causal_assertion: false,
              subject: "perf: streamline discount",
            },
          ],
        },
      },
    });
    expect(report.report.observed_facts).toEqual(["Fact 1"]);
    expect(report.report.git_summary?.top_commits[0]?.short_hash).toBe("b764118");

    const handoff = parseInvestigationHandoff({
      schema_version: 1,
      read_only: true,
      phase5_execution_enabled: false,
      investigation_id: 1,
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
    });
    expect(handoff.read_only).toBe(true);
    expect(handoff.phase5_execution_enabled).toBe(false);
  });
});

describe("InvestigationModeBadge & InvestigationConfidenceBadge", () => {
  it("labels no-LLM, fake provider, and real AI provider accurately without overstating AI authorship", () => {
    expect(
      getInvestigationModeInfo({
        completed_without_llm: true,
        provider_name: "deterministic_fallback",
        model_name: null,
      }).label
    ).toBe("Evidence-based, no AI model used");

    expect(
      getInvestigationModeInfo({
        completed_without_llm: false,
        provider_name: "fake",
        model_name: "fake-investigation-model",
      }).label
    ).toBe("Fake provider (test)");

    expect(
      getInvestigationModeInfo({
        completed_without_llm: false,
        provider_name: "openai",
        model_name: "gpt-4.1-mini",
      }).label
    ).toBe("AI model: gpt-4.1-mini");

    render(
      <div>
        <InvestigationModeBadge
          completedWithoutLlm={false}
          providerName="fake"
          modelName="fake-investigation-model"
        />
        <InvestigationModeBadge
          completedWithoutLlm={true}
          providerName="deterministic_fallback"
          modelName={null}
        />
      </div>
    );
    expect(screen.getByText("Fake provider (test)")).toBeInTheDocument();
    expect(screen.getByText("Evidence-based, no AI model used")).toBeInTheDocument();
  });

  it("renders deterministic confidence badge with required tooltip", () => {
    render(<InvestigationConfidenceBadge confidence="HIGH" score={0.88} />);
    const badge = screen.getByTitle(DETERMINISTIC_CONFIDENCE_TOOLTIP);
    expect(badge).toHaveTextContent("HIGH (88%)");
  });
});
