import { act, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mockReplace = vi.fn();
const mockRouter = { replace: mockReplace, push: vi.fn() };
vi.mock("next/navigation", () => ({
  useRouter: () => mockRouter,
}));

import { ApiError, apiClient, configureApiAuth } from "@/lib/api/client";
import { AuthProvider, useAuth } from "@/lib/auth/auth-context";

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      ...extraHeaders,
    },
  });
}

describe("apiClient error normalization", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    configureApiAuth({
      getToken: () => "unit-test-token",
      onUnauthorized: vi.fn(),
    });
  });

  afterEach(() => {
    global.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("maps 401 and invokes onUnauthorized hook", async () => {
    const onUnauthorized = vi.fn();
    configureApiAuth({
      getToken: () => "expired-token",
      onUnauthorized,
    });
    global.fetch = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ detail: "Token expired" }, 401));

    await expect(apiClient.getDetectionStatus()).rejects.toMatchObject({
      name: "ApiError",
      status: 401,
      code: "UNAUTHORIZED",
    });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("maps 403, 404, 409, 422, 429, and 503 cleanly", async () => {
    const cases: Array<{
      status: number;
      body: unknown;
      headers?: Record<string, string>;
      expectedCode: ApiError["code"];
    }> = [
      { status: 403, body: { detail: "Admin required" }, expectedCode: "FORBIDDEN" },
      { status: 404, body: { detail: "Not found" }, expectedCode: "NOT_FOUND" },
      {
        status: 409,
        body: { detail: "Invalid transition" },
        expectedCode: "CONFLICT",
      },
      {
        status: 422,
        body: {
          detail: [{ loc: ["body", "window_minutes"], msg: "Must be >= 1", type: "value_error" }],
        },
        expectedCode: "VALIDATION",
      },
      {
        status: 429,
        body: { detail: "Slow down" },
        headers: { "retry-after": "15" },
        expectedCode: "RATE_LIMITED",
      },
      {
        status: 503,
        body: { detail: "Unavailable" },
        expectedCode: "SERVICE_UNAVAILABLE",
      },
    ];

    for (const c of cases) {
      global.fetch = vi
        .fn()
        .mockResolvedValueOnce(jsonResponse(c.body, c.status, c.headers));
      try {
        await apiClient.getDetectionStatus();
        throw new Error("Expected ApiError");
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiErr = err as ApiError;
        expect(apiErr.status).toBe(c.status);
        expect(apiErr.code).toBe(c.expectedCode);
        if (c.status === 422) {
          expect(apiErr.fieldErrors).toHaveLength(1);
          expect(apiErr.fieldErrors[0]?.msg).toBe("Must be >= 1");
        }
        if (c.status === 429) {
          expect(apiErr.retryAfterSeconds).toBe(15);
        }
      }
    }
  });

  it("returns INVALID_RESPONSE when server payload has unexpected shape", async () => {
    global.fetch = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ unexpected: true }, 200));

    await expect(apiClient.getDetectionStatus()).rejects.toMatchObject({
      code: "INVALID_RESPONSE",
    });
  });
});

function AuthProbe() {
  const { isAuthenticated, user, expireSession } = useAuth();
  return (
    <div>
      <span data-testid="auth-state">
        {isAuthenticated ? `authed:${user?.email}` : "unauthed"}
      </span>
      <button type="button" onClick={() => expireSession()}>
        Trigger Expire
      </button>
    </div>
  );
}

describe("AuthProvider session storage and expiry handling", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    sessionStorage.clear();
    localStorage.clear();
    mockReplace.mockReset();
  });

  afterEach(() => {
    global.fetch = originalFetch;
    sessionStorage.clear();
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it("hydrates from sessionStorage, never touches localStorage, and clears token on expireSession", async () => {
    const fakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature";
    sessionStorage.setItem("aegis_auth_token", fakeJwt);

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    global.fetch = vi.fn().mockResolvedValueOnce(
      jsonResponse(
        {
          id: 1,
          email: "analyst@example.com",
          role: "analyst",
          is_active: true,
          created_at: "2026-12-14T00:00:00Z",
        },
        200
      )
    );

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId("auth-state")).toHaveTextContent(
        "authed:analyst@example.com"
      );
    });

    // Token must never be written to localStorage or console logs.
    expect(localStorage.length).toBe(0);
    for (const spy of [logSpy, warnSpy, errSpy]) {
      for (const call of spy.mock.calls) {
        expect(call.join(" ")).not.toContain(fakeJwt);
      }
    }

    await act(async () => {
      screen.getByRole("button", { name: "Trigger Expire" }).click();
    });

    expect(screen.getByTestId("auth-state")).toHaveTextContent("unauthed");
    expect(sessionStorage.getItem("aegis_auth_token")).toBeNull();
    expect(mockReplace).toHaveBeenCalledWith("/login?reason=expired");
  });
});
