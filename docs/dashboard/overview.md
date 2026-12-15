# AEGIS Operations Dashboard Overview

The AEGIS Operations Dashboard (`dashboard/`) is a read-mostly Next.js (App Router) + TypeScript application that consumes the existing Phase 1–3 REST API and WebSocket streams without modifying backend behavior or CORS configuration.

---

## Pages and Endpoints

| Page | Route | Backend Endpoints Consumed |
|---|---|---|
| **Login** | `/login` | `POST /auth/login` (OAuth2 form), `GET /auth/me` |
| **Overview** | `/` | `GET /api/v1/incidents/statistics`, `GET /api/v1/incidents`, `GET /api/v1/services`, `GET /api/v1/services/{name}/health`, `GET /api/v1/detection/status`, `WS /api/v1/incidents/stream` |
| **Incident List** | `/incidents` | `GET /api/v1/incidents` (server-side pagination default 50 / max 200, allow-listed sort, filters, `include_test` off by default), `WS /api/v1/incidents/stream` |
| **Incident Detail** | `/incidents/[id]` | `GET /api/v1/incidents/{id}`, `/{id}/events`, `/{id}/timeline`, `/{id}/related`; analyst actions `POST /{id}/acknowledge`, `/assign`, `/resolve`; admin actions `POST /{id}/close`, `/severity`; `WS /api/v1/incidents/stream` |
| **Services** | `/services` | `GET /api/v1/services`, `GET /api/v1/services/{name}/health`, `GET /api/v1/services/dependencies`, admin `PATCH /api/v1/services/{name}/tier` |
| **Detection Rules** | `/rules` | `GET /api/v1/detection/rules`, admin `PATCH /api/v1/detection/rules/{rule_id}` |
| **Live Telemetry** | `/telemetry` | `GET /api/v1/telemetry/events`, `WS /api/v1/telemetry/stream` |

---

## Data Flow & Proxy Architecture

1. **REST Calls (Same-Origin Proxy):** Next.js `rewrites` in `dashboard/next.config.ts` proxy `/api/*` and `/auth/*` to `http://backend:8000` inside the Docker Compose network. The browser communicates only with `http://127.0.0.1:3000` (or `http://localhost:3000`) for REST, requiring **zero backend CORS changes**.
2. **Typed API Client & Defensive Parsing:** All REST requests pass through `dashboard/src/lib/api/client.ts` (15-second timeout, `AbortSignal` cancellation on unmount, normalized error codes for `401/403/404/409/422/429/503`). Responses are validated at runtime in `dashboard/src/lib/api/parsers.ts` so unexpected backend shapes surface a clear `INVALID_RESPONSE` error instead of silent UI breakage.
3. **Fallback Polling:** Overview and Incident views perform background REST polling (30s interval) as a safety net alongside live WebSocket updates, and automatically refetch after any WebSocket reconnect.

---

## WebSocket Handling

Both WebSocket clients (`dashboard/src/lib/ws/incident-stream.ts` and `dashboard/src/lib/ws/telemetry-stream.ts`) connect directly to `ws://127.0.0.1:8000` (already permitted by backend `WS_ALLOWED_ORIGINS`):

- **First-Message Auth Only:** After `onopen`, the client sends `{"type":"auth","token":"<jwt>"}`. Tokens are never placed in query strings.
- **Keepalive:** Clients send `{"type":"ping"}` every 45 seconds and reply to server `ping` frames so connections stay active inside the backend idle timeout.
- **Reconnect with Jittered Backoff:** Abnormal disconnects trigger automatic reconnection with exponential backoff (1s base, 30s cap, ±20% jitter). On re-authentication (`auth_ok`), pages refetch REST state to reconcile any missed updates.
- **Auth Failure (`1008`):** Close code `1008` stops reconnecting, clears the session token, and redirects to `/login?reason=expired`.
- **Bounded Buffers:** Both the incident live feed and the live telemetry table cap in-memory buffers at **200 items** (`MAX_LIVE_BUFFER = 200`). The Live Telemetry page also supports Pause/Resume (tracking skipped events while paused) and Clear Buffer.

---

## Security Decisions

- **Untrusted Data Rendering:** Telemetry messages, stack traces, incident titles/evidence, and rule text are treated as untrusted data and rendered strictly as inert plain text via React escaping. Long values are truncated with an explicit Expand/Show less toggle (`TruncatableText`).
- **Static Guardrails:** ESLint enforces `react/no-danger: "error"`, `no-eval: "error"`, and `no-implied-eval: "error"`. Vitest includes automated checks confirming zero `dangerouslySetInnerHTML`, `eval`, or `localStorage` usages in `dashboard/src/`.
- **HTTP Security Headers:** `dashboard/next.config.ts` sets `Content-Security-Policy` (`default-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'none'`, `connect-src 'self' ws://127.0.0.1:8000 ws://localhost:8000`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: DENY`, and `Permissions-Policy`. `allowedDevOrigins` (`127.0.0.1`, `localhost`) is enabled in development only and does not affect production headers.
- **RBAC:** Admin-only controls (incident close, severity override, service tier edit, rule edit) are hidden for `analyst` users for UX clarity, while the backend remains the sole authorization authority (`403 Forbidden` responses are surfaced cleanly).
- **Non-Causal Correlation Language:** Correlation badges (`DIRECT`, `STRONG`, `WEAK`) and undirected `trace_cooccurrence` edges explicitly use "related / possibly related" and "co-occurrence (not a directed dependency)" wording and never assert causation.
- **Token Handling:** See the XSS tradeoff documented in [dashboard/README.md](../../dashboard/README.md#token-handling-tradeoff).

---

## Known Limitations & Operational Characteristics

1. **No Per-Service Error Rate or Latency Endpoint:** `GET /api/v1/services/{name}/health` returns health state (`healthy | degraded | unhealthy | unknown`), criticality tier, heartbeat expectation, and last telemetry freshness only. The Overview and Services pages display these real backend metrics and do not fabricate error rates or latencies.
2. **Incident Assignment Uses a Numeric User ID:** `POST /api/v1/incidents/{id}/assign` requires a numeric `assignee_id` and there is no user-listing endpoint. The Incident Detail page provides an **"Assign to me"** shortcut alongside a numeric ID input.
3. **`~2 Minute` Fault-to-Dashboard Delay Under Default Settings:** Under default Phase 3 settings (telemetry batch flush, minute-bucket aggregation, and 60-second detection evaluator ticks), a newly triggered fault typically appears live on the dashboard within ~2 minutes.
4. **Accepted `postcss <=8.5.22` High Audit Finding:** `npm audit` reports 1 high-severity finding in `postcss` bundled transitively inside `next@15.5.29` (build-time CSS parsing only; remediating requires a breaking upgrade to Next.js 16). This finding is explicitly accepted for now and tracked for revisit after D6 (0 critical findings).
5. **Token Storage XSS Tradeoff:** Mirroring the 30-minute Bearer JWT in `sessionStorage` avoids forced re-login on page refresh without backend auth changes, but remains readable by same-origin JavaScript if XSS were ever introduced (mitigated by strict CSP and inert plain-text rendering).
6. **Retained Test Accounts and Test Rows in `aegis_db`:** Verification creates dedicated test accounts (`dashboard-d1-analyst@example.com`, `dashboard-d2-admin@example.com`, and Phase 3 `e2e-admin-*` accounts) plus retained `is_test=true` incidents, services, and `e2e.*` rules in the local development database. The default `admin@example.com` user and all `builtin.*` rules remain untouched.
7. **Live Telemetry Buffer Includes Heartbeat and Request Events:** The `/api/v1/telemetry/stream` live buffer (200-item cap) receives all sanitized telemetry events emitted by monitored services, including periodic `service.heartbeat` and `http.request` events.
8. **Playwright Smoke Tests vs. Windows Dev Bind Mounts:** Running `next dev` inside Docker on a Windows OneDrive bind mount can trigger slow cold route compilation; running `npm run test:e2e` against `next start` (serving the production build) provides fast, deterministic execution.
9. **Detection Evaluator Scalability:** The evaluator skips services with no recent telemetry on wildcard (`"*"`) rules (`DETECTION_INACTIVE_SERVICE_CUTOFF_SECONDS=86400` for non-test services; `DETECTION_INACTIVE_TEST_SERVICE_CUTOFF_SECONDS=1800` for `is_test=true` services), while never skipping services with an active incident or services explicitly named in `applicable_services`. This keeps evaluation fast when retained `e2e-*` test services accumulate in `service_registry`, though scaling with a large number of simultaneously **active** production services has not yet been benchmarked.

