# AEGIS Operations Dashboard

Read-mostly Next.js (App Router) + TypeScript (strict) + Tailwind CSS operations dashboard for the **AEGIS** Phase 1–4 backend.

## Prerequisites

- Docker Desktop + Compose (supported way to run the full stack)
- Node.js 22+ on the host (only required for running Playwright browser smoke tests locally)

## Running with Docker Compose (Supported)

From the repository root:

```powershell
# Start the full stack including the dashboard on 127.0.0.1:3000
docker compose up --build -d

# View dashboard logs
docker compose logs -f dashboard

# Stop stack (preserves PostgreSQL & RabbitMQ volumes)
docker compose down
```

Open `http://127.0.0.1:3000` (or `http://localhost:3000`) and sign in with an AEGIS operator account.

## Environment Variables

All dashboard environment variables are **non-secret**. Never place secrets in `NEXT_PUBLIC_*` variables or mount the root `.env` file into the `dashboard` container.

| Variable | Default | Purpose |
|---|---|---|
| `AEGIS_API_PROXY_TARGET` | `http://backend:8000` | Server-side target for Next.js `rewrites` (`/api/*` and `/auth/*`). |
| `NEXT_PUBLIC_WS_BASE_URL` | `ws://127.0.0.1:8000` | Browser WebSocket origin for `/api/v1/incidents/stream` and `/api/v1/telemetry/stream`. |
| `WATCHPACK_POLLING` | `true` | Enables file polling for Windows Docker bind mounts in dev mode. |
| `NEXT_DIST_DIR` | `.next` | Override build output directory (e.g. `.next-prod`) when running `npm run build` alongside `next dev`. |

## Directory Structure

```text
dashboard/
├── Dockerfile                    # Pinned node:22.14.0-alpine3.21 image
├── next.config.ts                # Rewrites, strict CSP & security headers, dev watchOptions
├── eslint.config.mjs             # ESLint with react/no-danger and no-eval errors
├── vitest.config.ts              # Vitest + jsdom unit & security test config
├── playwright.config.ts          # Playwright live-stack smoke test config
├── src/
│   ├── app/
│   │   ├── login/page.tsx        # OAuth2 password login form
│   │   ├── page.tsx              # Operations Overview (KPIs, 30d resolved chart, health, live feed)
│   │   ├── incidents/page.tsx    # Filtered, sorted, paginated incident list
│   │   ├── incidents/[id]/page.tsx # Incident detail, correlation, timeline, RBAC & Investigate actions
│   │   ├── investigations/page.tsx # Phase 4 investigations list (filters, pagination, mode/confidence badges)
│   │   ├── investigations/[id]/page.tsx # Phase 4 investigation detail (hypotheses, evidence, Git, handoff, cancel, feedback)
│   │   ├── repositories/page.tsx # Phase 4 allowlisted repositories status & admin re-index/register
│   │   ├── services/page.tsx     # Service health, observed edges, admin tier edit
│   │   ├── rules/page.tsx        # Detection rules list (read-only analyst, versioned admin edit)
│   │   └── telemetry/page.tsx    # Live telemetry stream (WS) + recent REST history + detail drawer
│   ├── components/               # AppShell, ProtectedRoute, SeverityBadge, StatusBadge, InvestigationBadges, Timestamp, TruncatableText
│   └── lib/
│       ├── api/                  # OpenAPI generated types, defensive runtime parsers, typed API client
│       ├── auth/                 # AuthProvider (memory + sessionStorage, 401/1008 expiry handling)
│       ├── hooks/                # useInvestigationPolling (3s + backoff, aborts on unmount)
│       └── ws/                   # IncidentStreamClient, IncidentStreamProvider, TelemetryStreamClient
└── tests/
    ├── setup.ts                  # Testing Library + jest-dom setup
    ├── unit/                     # Vitest component, polling, RBAC & security test suites
    └── e2e/                      # Playwright live-stack smoke tests (Phase 3 + Phase 4)
```

## Scripts & Verification Commands

Run lint, typecheck, unit tests, and production build inside the `dashboard` container:

```powershell
docker compose exec -T dashboard npm run lint
docker compose exec -T dashboard npm run typecheck
docker compose exec -T dashboard npm test
docker compose exec -T -e NEXT_DIST_DIR=.next-prod dashboard npm run build
docker compose exec -T dashboard npm audit
```

Run the Playwright smoke test from the host against `http://127.0.0.1:3000`:

```powershell
Set-Location dashboard
$env:PLAYWRIGHT_TEST_EMAIL = "<analyst@example.com>"
$env:PLAYWRIGHT_TEST_PASSWORD = "<password>"
npm run test:e2e
```

## Token-Handling Tradeoff

The AEGIS backend issues 30-minute Bearer JWTs via `POST /auth/login` with no refresh tokens or cookie-based sessions. To avoid forcing re-login on every browser refresh while keeping the backend unchanged:

- The JWT is held in React memory and mirrored to `window.sessionStorage` (`aegis_auth_token`) so it is scoped to the browser tab and cleared when the tab closes.
- The JWT is **never** written to `localStorage`, **never** placed in URLs or query strings (WebSockets authenticate via first message `{"type":"auth","token":"..."}`), and **never** logged.
- Any HTTP `401` or WebSocket close code `1008` immediately clears the token and redirects to `/login?reason=expired`.

**Security tradeoff:** Unlike an `HttpOnly` cookie, `sessionStorage` is readable by JavaScript executing in the same origin, which means an XSS bug could expose an active 30-minute token. This is mitigated by:
1. Strict `Content-Security-Policy` headers (`default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, restricted `connect-src`).
2. Rendering all untrusted telemetry and incident strings strictly as inert plain text via React escaping.
3. Enforcing `react/no-danger: "error"`, `no-eval: "error"`, and static source checks forbidding `dangerouslySetInnerHTML`, `eval`, and `localStorage`.

See [docs/dashboard/overview.md](../docs/dashboard/overview.md) for architecture details and known limitations.
