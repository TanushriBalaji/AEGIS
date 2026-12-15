import fs from "fs";
import path from "path";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TruncatableText } from "@/components/truncatable-text";
import nextConfig from "../../next.config";

// Mock Next navigation + auth + stream + API for RBAC visibility tests.
const mockUseAuth = vi.fn();

vi.mock("next/navigation", () => ({
  usePathname: () => "/rules",
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));

vi.mock("@/lib/auth/auth-context", () => ({
  useAuth: () => mockUseAuth(),
}));

vi.mock("@/lib/ws/incident-stream-context", () => ({
  useIncidentStream: () => ({
    status: "connected",
    events: [],
    lastEventAt: null,
    reconnectGeneration: 0,
    subscribe: () => () => {},
  }),
}));

const mockPatchDetectionRule = vi.fn();

vi.mock("@/lib/api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api/client")>();
  return {
    ...actual,
    apiClient: {
      ...actual.apiClient,
      patchDetectionRule: (...args: unknown[]) => mockPatchDetectionRule(...args),
      listDetectionRules: vi.fn().mockResolvedValue({
        items: [
          {
            rule_id: "e2e.test.rule",
            name: "Test 5xx Rule",
            description: "Test rule description",
            detector_type: "http_5xx_spike",
            enabled: true,
            applicable_services: ["demo-app"],
            window_minutes: 5,
            params: { threshold: 0.03, min_requests: 20 },
            severity_mapping: {},
            cooldown_seconds: 300,
            recovery_params: {},
            version: 1,
            updated_by: null,
            created_by: null,
            created_at: "2026-12-14T00:00:00Z",
            updated_at: "2026-12-14T00:00:00Z",
          },
        ],
        page: 1,
        page_size: 200,
        total: 1,
        has_more: false,
      }),
    },
  };
});

import RulesPage from "@/app/rules/page";

describe("Role-based UI visibility", () => {
  afterEach(() => {
    mockUseAuth.mockReset();
  });

  it("hides admin Edit controls for analysts on Rules page", async () => {
    mockUseAuth.mockReturnValue({
      user: {
        id: 2,
        email: "analyst@example.com",
        role: "analyst",
        is_active: true,
        created_at: "2026-12-14T00:00:00Z",
      },
      token: "t",
      isAdmin: false,
      isAuthenticated: true,
      isLoading: false,
      sessionMessage: null,
      login: vi.fn(),
      logout: vi.fn(),
      expireSession: vi.fn(),
      clearSessionMessage: vi.fn(),
    });

    render(<RulesPage />);
    await waitFor(() => {
      expect(screen.getByText("Test 5xx Rule")).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.getByText(/read-only view/i)).toBeInTheDocument();
  });

  it("shows Edit controls for admins on Rules page", async () => {
    mockUseAuth.mockReturnValue({
      user: {
        id: 1,
        email: "admin@example.com",
        role: "admin",
        is_active: true,
        created_at: "2026-12-14T00:00:00Z",
      },
      token: "t",
      isAdmin: true,
      isAuthenticated: true,
      isLoading: false,
      sessionMessage: null,
      login: vi.fn(),
      logout: vi.fn(),
      expireSession: vi.fn(),
      clearSessionMessage: vi.fn(),
    });

    render(<RulesPage />);
    await waitFor(() => {
      expect(screen.getByText("Test 5xx Rule")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Edit" })).toBeInTheDocument();
  });

  it("enforces window_minutes bounds of 1 to 60 in the admin rule edit form", async () => {
    mockPatchDetectionRule.mockReset();
    mockPatchDetectionRule.mockResolvedValueOnce({
      rule_id: "e2e.test.rule",
      name: "Test 5xx Rule",
      description: "Test rule description",
      detector_type: "http_5xx_spike",
      enabled: true,
      applicable_services: ["demo-app"],
      window_minutes: 60,
      params: { threshold: 0.03, min_requests: 20 },
      severity_mapping: {},
      cooldown_seconds: 300,
      recovery_params: {},
      version: 2,
      updated_by: 1,
      created_by: null,
      created_at: "2026-12-14T00:00:00Z",
      updated_at: "2026-12-14T00:00:00Z",
    });

    mockUseAuth.mockReturnValue({
      user: {
        id: 1,
        email: "admin@example.com",
        role: "admin",
        is_active: true,
        created_at: "2026-12-14T00:00:00Z",
      },
      token: "t",
      isAdmin: true,
      isAuthenticated: true,
      isLoading: false,
      sessionMessage: null,
      login: vi.fn(),
      logout: vi.fn(),
      expireSession: vi.fn(),
      clearSessionMessage: vi.fn(),
    });

    render(<RulesPage />);
    await waitFor(() => {
      expect(screen.getByText("Test 5xx Rule")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const windowInput = screen.getByLabelText(/Window \(minutes, 1–60\)/i);
    fireEvent.change(windowInput, { target: { value: "61" } });
    fireEvent.submit(windowInput.closest("form")!);

    await waitFor(() => {
      expect(
        screen.getByText("Window minutes must be an integer between 1 and 60.")
      ).toBeInTheDocument();
    });
    expect(mockPatchDetectionRule).not.toHaveBeenCalled();

    fireEvent.change(windowInput, { target: { value: "60" } });
    fireEvent.submit(windowInput.closest("form")!);

    await waitFor(() => {
      expect(mockPatchDetectionRule).toHaveBeenCalledWith(
        "e2e.test.rule",
        expect.objectContaining({ window_minutes: 60 })
      );
    });
  });
});

describe("Security: untrusted API strings render strictly as inert text", () => {
  it("neutralizes script tags, HTML, markdown, ANSI codes, huge strings, and javascript: URLs", () => {
    const payloads = [
      "<script>window.__xss=1;alert(1)</script>",
      '<img src="x" onerror="alert(1)" />',
      "[click me](javascript:alert(1)) **bold**",
      "\u001b[31mANSI_RED\u001b[0m",
      "javascript:alert(document.cookie)",
      "X".repeat(10_000),
    ];

    const { container } = render(
      <div>
        {payloads.map((p, idx) => (
          <div key={idx} data-testid={`payload-${idx}`}>
            <TruncatableText text={p} maxChars={500} />
          </div>
        ))}
      </div>
    );

    expect(container.querySelectorAll("script")).toHaveLength(0);
    expect(container.querySelectorAll("img")).toHaveLength(0);
    expect(container.querySelectorAll('a[href^="javascript:"]')).toHaveLength(0);

    expect(screen.getByTestId("payload-0").textContent).toContain(
      "<script>window.__xss=1;alert(1)</script>"
    );
    expect(screen.getByTestId("payload-1").textContent).toContain(
      '<img src="x" onerror="alert(1)" />'
    );
    expect(screen.getByTestId("payload-2").textContent).toContain(
      "[click me](javascript:alert(1))"
    );
    expect(screen.getByTestId("payload-3").textContent).toContain("ANSI_RED");
    expect(screen.getByTestId("payload-4").textContent).toContain(
      "javascript:alert(document.cookie)"
    );
    // 10,000-char payload is truncated cleanly with Expand control.
    expect(screen.getByTestId("payload-5").textContent?.length).toBeLessThan(600);
  });
});

describe("Security: static source hygiene and response headers", () => {
  function collectSourceFiles(dir: string): string[] {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        out.push(...collectSourceFiles(full));
      } else if (/\.(ts|tsx)$/.test(entry.name) && entry.name !== "openapi.generated.ts") {
        out.push(full);
      }
    }
    return out;
  }

  it("contains zero dangerouslySetInnerHTML, eval, or localStorage usages in src/", () => {
    const srcDir = path.resolve(__dirname, "../../src");
    const files = collectSourceFiles(srcDir);
    expect(files.length).toBeGreaterThan(0);

    for (const file of files) {
      const content = fs.readFileSync(file, "utf8");
      expect(content, `dangerouslySetInnerHTML in ${file}`).not.toMatch(
        /dangerouslySetInnerHTML/
      );
      expect(content, `eval() in ${file}`).not.toMatch(/\beval\s*\(/);
      expect(content, `localStorage in ${file}`).not.toMatch(/\blocalStorage\b/);
    }
  });

  it("configures strict CSP and security headers in next.config.ts", async () => {
    expect(typeof nextConfig.headers).toBe("function");
    const rules = await nextConfig.headers!();
    expect(rules.length).toBeGreaterThan(0);
    const headerMap = new Map(
      rules[0]!.headers.map((h) => [h.key.toLowerCase(), h.value])
    );

    const csp = headerMap.get("content-security-policy") ?? "";
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("connect-src 'self' ws://127.0.0.1:8000");

    expect(headerMap.get("x-content-type-options")).toBe("nosniff");
    expect(headerMap.get("referrer-policy")).toBe("strict-origin-when-cross-origin");
    expect(headerMap.get("x-frame-options")).toBe("DENY");
  });
});
