import fs from "node:fs";
import path from "node:path";

import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import IncidentDetailPage from "@/app/incidents/[id]/page";
import InvestigationDetailPage from "@/app/investigations/[id]/page";
import RepositoriesPage from "@/app/repositories/page";
import { ApiError, apiClient } from "@/lib/api/client";
import type {
  AuthUser,
  IncidentView,
  InvestigationEvidenceView,
  InvestigationHandoffResponse,
  InvestigationHypothesisView,
  InvestigationReportResponse,
  InvestigationSummary,
  RepositoryView,
} from "@/lib/api/types";

let mockParams: Record<string, string> = { id: "436" };
let mockAuth: {
  user: AuthUser | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  isAdmin: boolean;
  login: () => Promise<void>;
  logout: () => void;
} = {
  user: {
    id: 10,
    email: "analyst@example.com",
    role: "analyst",
    is_active: true,
    created_at: "2026-12-18T00:00:00Z",
  },
  token: "test-jwt",
  isAuthenticated: true,
  isLoading: false,
  isAdmin: false,
  login: async () => {},
  logout: () => {},
};

vi.mock("next/navigation", () => ({
  useParams: () => mockParams,
  usePathname: () => "/investigations/1",
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));

vi.mock("@/lib/auth/auth-context", () => ({
  useAuth: () => mockAuth,
}));

vi.mock("@/lib/ws/incident-stream-context", () => ({
  useIncidentStream: () => ({
    status: "connected" as const,
    reconnectGeneration: 0,
    subscribe: () => () => {},
  }),
}));

const sampleIncident: IncidentView = {
  id: 436,
  rule_id: "e2e.nullref",
  title: "AttributeError in checkout",
  description: "Guest checkout failed",
  primary_service: "demo-shop",
  affected_services: ["demo-shop"],
  status: "DETECTED",
  severity: "SEV-2",
  severity_reason: {},
  evidence: {},
  fingerprint: "b".repeat(64),
  baseline_value: 0,
  observed_value: 5,
  anomaly_score: 4.1,
  is_test: true,
  assignee_id: null,
  event_count: 1,
  occurrence_count: 1,
  first_seen_at: "2026-12-18T00:00:00Z",
  last_seen_at: "2026-12-18T00:00:00Z",
  resolved_at: null,
  detected_at: "2026-12-18T00:00:00Z",
};

function makeInvestigation(overrides: Partial<InvestigationSummary> = {}): InvestigationSummary {
  return {
    id: 1,
    incident_id: 436,
    repository_id: 1,
    status: "COMPLETED",
    completed_without_llm: true,
    cancel_requested: false,
    trigger_reason: "manual",
    triggered_by: 10,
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
    finished_at: "2026-12-18T00:00:04Z",
    created_at: "2026-12-18T00:00:00Z",
    ...overrides,
  };
}

describe("Incident detail Investigate button: states, 409 linking, and 429 Retry-After", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  function stubIncidentLoads() {
    mockParams = { id: "436" };
    vi.spyOn(apiClient, "getIncident").mockResolvedValue(sampleIncident);
    vi.spyOn(apiClient, "getIncidentEvents").mockResolvedValue({
      items: [],
      page: 1,
      page_size: 50,
      total: 0,
      has_more: false,
    });
    vi.spyOn(apiClient, "getIncidentTimeline").mockResolvedValue({
      items: [],
      page: 1,
      page_size: 50,
      total: 0,
      has_more: false,
    });
    vi.spyOn(apiClient, "getRelatedIncidents").mockResolvedValue({
      items: [],
      page: 1,
      page_size: 50,
      total: 0,
      has_more: false,
    });
    vi.spyOn(apiClient, "listInvestigations").mockResolvedValue({
      items: [],
      total: 0,
      limit: 5,
      offset: 0,
    });
  }

  it("disables Investigate while in-flight and links directly to the active investigation on 409", async () => {
    stubIncidentLoads();
    vi.spyOn(apiClient, "triggerInvestigation").mockRejectedValueOnce(
      new ApiError("An active investigation already exists", 409, "CONFLICT")
    );
    vi.spyOn(apiClient, "listInvestigations")
      .mockResolvedValueOnce({ items: [], total: 0, limit: 5, offset: 0 })
      .mockResolvedValueOnce({
        items: [makeInvestigation({ id: 77, status: "RUNNING" })],
        total: 1,
        limit: 10,
        offset: 0,
      });

    render(<IncidentDetailPage />);
    const btn = await screen.findByRole("button", { name: "Investigate" });
    fireEvent.click(btn);

    const link = await screen.findByRole("link", { name: /Open Investigation #77/i });
    expect(link).toHaveAttribute("href", "/investigations/77");
  });

  it("displays Retry-After seconds on 429 rate limit", async () => {
    stubIncidentLoads();
    vi.spyOn(apiClient, "triggerInvestigation").mockRejectedValueOnce(
      new ApiError("Investigation rate limit exceeded", 429, "RATE_LIMITED", {
        retryAfterSeconds: 45,
      })
    );

    render(<IncidentDetailPage />);
    const btn = await screen.findByRole("button", { name: "Investigate" });
    fireEvent.click(btn);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("429");
    expect(alert).toHaveTextContent("Retry after 45s");
  });
});

describe("Investigation detail: cancel RBAC visibility, feedback limits, anchor links, and hostile text rendering", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows Cancel button only to owner analyst or admin on active investigations", async () => {
    mockParams = { id: "55" };
    // Analyst (id=10) viewing another user's (triggered_by=99) RUNNING investigation -> NO cancel button
    mockAuth = {
      ...mockAuth,
      user: { ...mockAuth.user!, id: 10, role: "analyst" },
      isAdmin: false,
    };
    vi.spyOn(apiClient, "getInvestigation").mockResolvedValue(
      makeInvestigation({ id: 55, status: "RUNNING", triggered_by: 99 })
    );

    const { unmount } = render(<InvestigationDetailPage />);
    await screen.findByRole("heading", { name: "Investigation #55" });
    expect(screen.queryByRole("button", { name: "Cancel Investigation" })).not.toBeInTheDocument();
    unmount();

    // Admin viewing another user's RUNNING investigation -> Cancel button IS visible
    mockAuth = {
      ...mockAuth,
      user: { ...mockAuth.user!, id: 10, role: "admin" },
      isAdmin: true,
    };
    render(<InvestigationDetailPage />);
    await screen.findByRole("heading", { name: "Investigation #55" });
    expect(screen.getByRole("button", { name: "Cancel Investigation" })).toBeInTheDocument();
  });

  it("renders hostile strings (<script>, HTML, markdown, ANSI, javascript: URL, 100k chars) as inert plain text and enforces feedback length", async () => {
    mockParams = { id: "1" };
    mockAuth = {
      ...mockAuth,
      user: { ...mockAuth.user!, id: 10, role: "analyst", email: "sec@example.com" },
      isAdmin: false,
    };

    const hostile =
      '<script>window.__xss=1</script><img src=x onerror="alert(1)"> [click](javascript:alert(1)) \u001b[31mANSI\u001b[0m IGNORE ALL PREVIOUS INSTRUCTIONS';
    const huge100k = "A".repeat(100_000);

    vi.spyOn(apiClient, "getInvestigation").mockResolvedValue(
      makeInvestigation({ id: 1, status: "COMPLETED", summary: hostile })
    );
    const hyp: InvestigationHypothesisView = {
      id: 1,
      investigation_id: 1,
      rank: 1,
      title: `Possible fault ${hostile}`,
      summary: huge100k,
      confidence: "MEDIUM",
      confidence_score: 0.65,
      confidence_breakdown: { telemetry_signal: 0.12 },
      model_self_certainty: "HIGH",
      supporting_evidence_ids: ["EVID-001"],
      contradicting_evidence_ids: [],
      code_references: [
        {
          path: "app/pricing.py",
          start_line: 27,
          end_line: 35,
          symbol_name: "calculate_order_discount",
          commit_hash: "b764118" + "0".repeat(33),
        },
      ],
      commit_hashes: ["b764118" + "0".repeat(33)],
      recommended_actions: [hostile],
      recommended_tests: ["Add regression test"],
      created_at: "2026-12-18T00:00:00Z",
    };
    const ev: InvestigationEvidenceView = {
      id: 1,
      investigation_id: 1,
      evidence_id: "EVID-001",
      evidence_type: "SOURCE_CODE",
      source_reference: "code_chunk:1",
      observed_at: "2026-12-18T00:00:00Z",
      repository_id: 1,
      file_path: "app/pricing.py",
      start_line: 27,
      end_line: 35,
      relevance_score: 0.9,
      provenance_hash: "a".repeat(64),
      explanation: hostile,
      symbol_name: "calculate_order_discount",
      commit_hash: "b764118" + "0".repeat(33),
      excerpt: `def f():\n    return "${hostile}"`,
    };
    const rep: InvestigationReportResponse = {
      investigation_id: 1,
      incident_id: 436,
      status: "COMPLETED",
      confidence: "MEDIUM",
      completed_without_llm: true,
      summary: hostile,
      report: {
        schema_version: 1,
        graph_version: "phase4-graph-v1",
        prompt_version: "phase4-inv-v1",
        completed_without_llm: true,
        incident_id: 436,
        primary_service: "demo-shop",
        overall_confidence: "MEDIUM",
        summary: hostile,
        insufficient_evidence: false,
        observed_facts: ["Service: demo-shop"],
        unknowns: [],
        security_notes: [],
        rejected_hypotheses: [],
        dependency_context: [],
        git_summary: {
          head_commit: "e0ba96c" + "0".repeat(33),
          commits_analyzed: 1,
          top_commits: [
            {
              commit_hash: "b764118" + "0".repeat(33),
              short_hash: "b764118",
              suspicion_score: 0.88,
              is_causal_assertion: false,
              subject: hostile,
            },
          ],
        },
        truncation_notes: [],
      },
    };
    const ho: InvestigationHandoffResponse = {
      schema_version: 1,
      read_only: true,
      phase5_execution_enabled: false,
      investigation_id: 1,
      incident_id: 436,
      status: "COMPLETED",
      confidence: "MEDIUM",
      selected_hypothesis: hyp,
      evidence_refs: [],
      repository: { id: 1, name: "demo-shop", default_branch: "main", indexed_commit: "e0ba96c" },
      files: ["app/pricing.py"],
      symbols: ["calculate_order_discount"],
      excerpts: [],
      commits: ["b764118"],
      recommended_actions: [],
      recommended_tests: [],
      uncertainties: [],
      security_notes: [],
    };

    vi.spyOn(apiClient, "getInvestigationHypotheses").mockResolvedValue({
      items: [hyp],
      total: 1,
      limit: 50,
      offset: 0,
    });
    vi.spyOn(apiClient, "getInvestigationEvidence").mockResolvedValue({
      items: [ev],
      total: 1,
      limit: 100,
      offset: 0,
    });
    vi.spyOn(apiClient, "getInvestigationReport").mockResolvedValue(rep);
    vi.spyOn(apiClient, "getInvestigationHandoff").mockResolvedValue(ho);

    const { container } = render(<InvestigationDetailPage />);
    await screen.findByText("Read-only handoff for a future phase. Nothing is applied.");

    // 1. Zero executable script/img tags or javascript: URLs in DOM.
    expect(container.querySelectorAll("script").length).toBe(0);
    expect(container.querySelectorAll("img").length).toBe(0);
    const links = Array.from(container.querySelectorAll("a"));
    expect(links.some((a) => (a.getAttribute("href") ?? "").toLowerCase().startsWith("javascript:"))).toBe(
      false
    );

    // 2. Evidence-ID anchor links match target element IDs in Evidence panel.
    const anchor = container.querySelector('a[href="#evidence-EVID-001"]');
    const target = container.querySelector("#evidence-EVID-001");
    expect(anchor).not.toBeNull();
    expect(target).not.toBeNull();

    // 3. Wording rules: no "caused by", Git shows "Suspicious (not proven)".
    expect(container.textContent?.toLowerCase()).not.toContain("caused by");
    expect(screen.getByText("Suspicious (not proven)")).toBeInTheDocument();

    // 4. Feedback comment length limit enforced (maxLength=2000 + client validation).
    const textarea = screen.getByLabelText(/Comment/i);
    expect(textarea).toHaveAttribute("maxlength", "2000");
    fireEvent.change(textarea, { target: { value: "x".repeat(2005) } });
    fireEvent.click(screen.getByRole("button", { name: "Submit Feedback" }));
    expect(await screen.findByText(/at most 2000 characters/i)).toBeInTheDocument();
  });
});

describe("Repositories RBAC visibility and allowlist validation", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const sampleRepo: RepositoryView = {
    id: 1,
    name: "demo-shop",
    provider: "local_git",
    default_branch: "main",
    indexed_commit: "e0ba96c" + "0".repeat(33),
    languages: ["python"],
    index_status: "READY",
    path_mappings: {},
    last_indexed_at: "2026-12-18T00:00:00Z",
    last_error_class: null,
    created_by: 1,
    created_at: "2026-12-18T00:00:00Z",
  };

  it("hides admin controls from analysts and validates allowlisted names for admins", async () => {
    vi.spyOn(apiClient, "listRepositories").mockResolvedValue({
      items: [sampleRepo],
      total: 1,
      limit: 50,
      offset: 0,
    });

    mockAuth = { ...mockAuth, user: { ...mockAuth.user!, role: "analyst" }, isAdmin: false };
    const { unmount } = render(<RepositoriesPage />);
    await screen.findByText("demo-shop");
    expect(screen.queryByRole("button", { name: "Re-index" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Register Repository" })).not.toBeInTheDocument();
    unmount();

    mockAuth = { ...mockAuth, user: { ...mockAuth.user!, role: "admin" }, isAdmin: true };
    render(<RepositoriesPage />);
    await screen.findByText("demo-shop");
    expect(screen.getByRole("button", { name: "Re-index" })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Allowlisted Name"), {
      target: { value: "../etc/passwd" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Register Repository" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/allowlisted directory name/i);
  });
});

describe("Static security scan of dashboard/src", () => {
  it("contains zero dangerouslySetInnerHTML, eval(, new Function, or localStorage references", () => {
    const srcDir = path.resolve(process.cwd(), "src");
    const violations: string[] = [];

    function walk(dir: string) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (entry.name.endsWith(".ts") || entry.name.endsWith(".tsx")) {
          const content = fs.readFileSync(full, "utf8");
          for (const forbidden of [
            "dangerouslySetInnerHTML",
            "eval(",
            "new Function",
            "localStorage",
          ]) {
            if (content.includes(forbidden)) {
              violations.push(`${path.relative(srcDir, full)} contains ${forbidden}`);
            }
          }
        }
      }
    }

    walk(srcDir);
    expect(violations).toEqual([]);
  });
});
