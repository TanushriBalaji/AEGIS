# AEGIS — Autonomous Engineering and Guarded Incident System

AEGIS is a guarded incident telemetry and remediation platform.

- **Phase 1 (Complete):** FastAPI backend, PostgreSQL 16, SQLAlchemy 2.x (sync + Psycopg 3), Alembic migrations, Argon2 password hashing, PyJWT authentication, Docker Compose, and automated tests.
- **Phase 2 (Complete):** End-to-end telemetry pipeline for **logs and distributed traces** — monitored demo app → authenticated ingestion API → validation & normalization → fail-closed secret/PII redaction → deterministic fingerprinting → RabbitMQ durable queueing (with tiered retries + DLQ) → background worker → PostgreSQL JSONB storage → live authenticated WebSocket streaming + historical REST API + OpenTelemetry/Jaeger tracing.
- **Phase 3 (Complete):** Incremental minute-bucket aggregation, pure anomaly detection & 8 built-in rules, numeric-only severity policy with hysteresis, bounded multi-service correlation, concurrency-safe incident persistence (`uq_incidents_active_key`, append-only `incident_history`), isolated `detection-worker` (`aegis.detection.signals` + `aegis.incidents.live`), RBAC (`analyst`/`admin` + `set_user_role` CLI), incident/service/rule REST APIs, live incident WebSocket streaming (`/api/v1/incidents/stream`), and Next.js Operations Dashboard (`127.0.0.1:3000`).
- **Phase 4 (Complete — Backend + Investigation Dashboard UI):** Asynchronous, read-only AI Investigation Engine — allowlisted local Git repository indexing (Tree-sitter Python chunks + whole-file secret exclusion), hybrid RAG (Qdrant internal-only + PostgreSQL `'simple'` `tsvector`/GIN + RRF, `BAAI/bge-small-en-v1.5` via fastembed), stack-trace mapping, restricted read-only Git analysis (`RestrictedGitRunner`), bounded incident context builder, zero-tool structured LLM provider (`OpenAIProvider` + `FakeProvider`, works with `LLM_ENABLED=false`), D2 random-boundary untrusted-data framing + fail-closed redaction, D3 anti-fabrication citation validator, D4 deterministic confidence scoring, 12-node LangGraph workflow with append-only `investigation_tool_audit`, isolated `investigation-worker` (`aegis.investigation` + retry tiers + DLQ), RBAC-enforced Investigation & Repository REST APIs, read-only Phase 5 `/handoff`, and Next.js Investigation UI (`/investigations`, `/investigations/[id]`, `/repositories`, and Incident "Investigate" integration).
- **Phase 5 (Complete — Backend; UI Deferred):** Controlled, asynchronous Remediation Proposal Engine — deterministic D3 eligibility & fail-closed base-commit verification (`RestrictedGitRunner` `git show`, zero working-tree access), persisted remediation plans, zero-tool structured-edit LLM provider (reusing Phase 4 `OpenAIProvider` + `FakeRemediationProvider`, controlled `FAILED/LLM_UNAVAILABLE` when `LLM_ENABLED=false`), exact-once in-memory diff engine & round-trip parser, 9-stage deterministic validation pipeline (Tree-sitter + `ast.parse` + Phase 2 secret scanner + Bandit 1.9.4 static AST scan + non-executed regression test validator), D7 deterministic risk engine, immutable append-only versioning (`patch_versions`, `patch_artifacts`, `regression_test_artifacts`, `patch_validation_results`, `proposal_lifecycle_history`, `proposal_reviews`, `remediation_tool_audit`), isolated `remediation-worker` (`aegis.remediation` + retry tiers + DLQ), 15 RBAC REST endpoints with separation of duties (`requester != reviewer`), and HMAC-SHA256 signed, read-only Phase 6 `/handoff`.
- **Phase 6 (Complete — Backend; UI Deferred):** Controlled, offline Sandbox Execution & Patch Validation — independent HMAC-SHA256 verification of Phase 5 handoffs + DB acceptance/separation-of-duties checks, restricted Docker socket proxy (`tecnativa/docker-socket-proxy:0.3.0`, internal `aegis_sandbox_control` network only, zero Docker access for `backend` or other workers), single container creation point with fail-closed post-create inspect (`container_runtime.py`), non-root read-only rootfs + size-capped tmpfs `/tmp` & `/workspace` + `network_mode=none`, read-only `git archive` checkout + pure-Python patch application & SHA-256 verification, baseline vs patched regression & full-suite `pytest` with JUnit XML parsing, offline Semgrep + Gitleaks + Trivy scanning (`pip-audit` explicitly recorded as skipped offline), deterministic D9 decision engine (`docker_hardened_dev` capped at `VERIFIED_WITH_WARNINGS`), isolated `sandbox-worker` (`aegis.validation` + retry tiers + DLQ + periodic `aegis.sandbox=1` reconciler), 14 RBAC REST endpoints, and HMAC-SHA256 signed read-only Phase 7 `/handoff`.
- **Not yet implemented (Phase 7 & Phase 5/6 UI):** GitHub branches/PRs, merging, deployment automation, Profile D (networked service integration), and Phase 5/6 Dashboard UI pages (explicitly deferred).

---

## Architecture Overview

```text
monitored-demo-app (8001) ──[OTLP HTTP]──▶ otel-collector (4317/4318 internal) ──▶ Jaeger (127.0.0.1:16686)
        │                                             ▲
        │ [POST /api/v1/telemetry/logs + X-API-Key]   │ [OTLP HTTP]
        ▼                                             │
  AEGIS backend (8000) ───────────────────────────────┘
   1. Body-size guard (413) & rate limit (429)
   2. Service-scoped API-key auth (401/403)
   3. Validate → Normalize → Redact (fail-closed) → Fingerprint
   4. Publish (confirms + mandatory) ──▶ RabbitMQ (aegis.telemetry / events.v1)
                                               │
                                               ▼
                                      AEGIS worker (manual ack after commit)
                                       ├──▶ PostgreSQL 16 (telemetry_events, ON CONFLICT DO NOTHING)
                                       ├──▶ Retry tiers (5s / 30s / 120s ±20% jitter) → DLQ
                                       └──▶ Fanout (aegis.telemetry.live)
                                               │
                                               ▼
                        AEGIS backend subscriber ──▶ WS /api/v1/telemetry/stream (JWT)
                                               └───▶ GET /api/v1/telemetry/events (JWT)
```

For detailed design docs, see:
- [docs/architecture/phase-2.md](docs/architecture/phase-2.md)
- [docs/architecture/phase-3.md](docs/architecture/phase-3.md)
- [docs/architecture/phase-4.md](docs/architecture/phase-4.md)
- [docs/architecture/phase-5.md](docs/architecture/phase-5.md)
- [docs/architecture/phase-6.md](docs/architecture/phase-6.md)
- [docs/security/sandbox-threat-model.md](docs/security/sandbox-threat-model.md)
- [docs/security/sandbox-hardening.md](docs/security/sandbox-hardening.md)
- [docs/validation/validation-engine.md](docs/validation/validation-engine.md)
- [docs/validation/validation-outcomes.md](docs/validation/validation-outcomes.md)
- [docs/api/validations.md](docs/api/validations.md)
- [docs/remediation/patch-generation.md](docs/remediation/patch-generation.md)
- [docs/remediation/regression-testing.md](docs/remediation/regression-testing.md)
- [docs/security/patch-security.md](docs/security/patch-security.md)
- [docs/api/remediation.md](docs/api/remediation.md)
- [docs/ai/investigation-engine.md](docs/ai/investigation-engine.md)
- [docs/ai/rag-architecture.md](docs/ai/rag-architecture.md)
- [docs/ai/evaluation.md](docs/ai/evaluation.md)
- [docs/detection/rules.md](docs/detection/rules.md)
- [docs/detection/anomaly-methods.md](docs/detection/anomaly-methods.md)
- [docs/security/telemetry-security.md](docs/security/telemetry-security.md)
- [docs/security/incident-security.md](docs/security/incident-security.md)
- [docs/security/ai-investigation-security.md](docs/security/ai-investigation-security.md)
- [docs/api/telemetry.md](docs/api/telemetry.md)
- [docs/api/incidents.md](docs/api/incidents.md)
- [docs/api/investigations.md](docs/api/investigations.md)
- [docs/evaluation/bugs-found.md](docs/evaluation/bugs-found.md)

---

## Prerequisites

- Windows 10/11 with PowerShell 5.1+
- Python 3.12 (`AEGIS/.venv` virtual environment)
- Docker Desktop + Docker Compose v2/v5
- Git

---

## Environment Configuration

Root `.env` is the single source of truth (excluded from Git via `.gitignore`). Use `.env.example` as a reference for all keys:

- **Core / DB / Auth:** `APP_NAME`, `APP_ENV`, `DEBUG`, `POSTGRES_USER`, `POSTGRES_DB`, `POSTGRES_PASSWORD`, `DATABASE_URL`, `JWT_SECRET_KEY`, `JWT_ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES`
- **RabbitMQ:** `RABBITMQ_USER`, `RABBITMQ_PASSWORD`, `RABBITMQ_VHOST`, `RABBITMQ_URL`
- **Ingestion & Rate Limits:** `INGEST_MAX_BODY_BYTES`, `INGEST_MAX_BATCH_SIZE`, `MAX_MESSAGE_CHARS`, `MAX_STACK_TRACE_CHARS`, `MAX_METADATA_BYTES`, `MAX_METADATA_DEPTH`, `MAX_METADATA_KEYS`, `MAX_FUTURE_SKEW_SECONDS`, `INGEST_RATE_LIMIT_PER_MINUTE`
- **Worker & Retries:** `WORKER_CONCURRENCY`, `MAX_RETRIES`, `RETRY_BASE_DELAYS_SECONDS`
- **Redaction:** `REDACT_PII`
- **WebSocket:** `WS_MAX_CONNECTIONS`, `WS_MAX_CONNECTIONS_PER_USER`, `WS_CLIENT_QUEUE_SIZE`, `WS_HEARTBEAT_SECONDS`, `WS_IDLE_TIMEOUT_SECONDS`, `WS_AUTH_TIMEOUT_SECONDS`, `WS_MAX_CLIENT_MESSAGE_BYTES`, `WS_ALLOWED_ORIGINS`
- **Detection & Incidents (Phase 3):** `DETECTION_EVAL_INTERVAL_SECONDS`, `DETECTION_WINDOW_GRACE_SECONDS`, `DETECTION_LATE_EVENT_MAX_AGE_SECONDS`, `DETECTION_BASELINE_LOOKBACK_WINDOWS`, `DETECTION_MIN_BASELINE_WINDOWS`, `DETECTION_MIN_REQUESTS_PER_WINDOW`, `DETECTION_MAX_LINKED_EVENTS_PER_INCIDENT`, `DETECTION_MAX_INCIDENT_EVIDENCE_BYTES`, `DETECTION_MAX_CORRELATION_EVENTS`, `DETECTION_REOPEN_WINDOW_SECONDS`, `DETECTION_NOTIFY_INTERVAL_SECONDS`, `DETECTION_AUTO_DOWNGRADE_HOLD`, `DETECTION_HEARTBEAT_STALE_MULTIPLIER`, `DETECTION_EXCEPTION_TOP_K`, `DETECTION_MUTATION_RATE_LIMIT_PER_MINUTE`
- **OpenTelemetry:** `OTEL_ENABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`
- **Demo Apps:** `DEMO_APP_ENV`, `DEMO_APP_INGEST_API_KEY`, `DEMO_INVENTORY_INGEST_API_KEY`

> Never commit `.env` or print secret values in terminal output.

---

## Services and Host Ports

| Service | Image / Build | Host Port | Exposure |
|---|---|---|---|
| `backend` | `./backend` (`python:3.12-slim`) | `127.0.0.1:8000` | API + Swagger (`/docs`) + WebSockets |
| `dashboard` | `./dashboard` (`node:22.14.0-alpine3.21`) | `127.0.0.1:3000` | Operations Dashboard (localhost only) |
| `demo-app` | `./monitored-demo-app` (`python:3.12-slim`) | `127.0.0.1:8001` | Localhost only |
| `demo-inventory` | `./monitored-demo-app` (`python:3.12-slim`) | *(none)* | Internal downstream demo service |
| `db` | `postgres:16.16` | `127.0.0.1:5432` | Localhost only |
| `rabbitmq` | `rabbitmq:4.0.9-management` | `127.0.0.1:15672` | Management UI only (AMQP `5672` is internal only) |
| `jaeger` | `jaegertracing/jaeger:2.5.0` | `127.0.0.1:16686` | Tracing UI/API only (OTLP ports internal only) |
| `otel-collector` | `otel/opentelemetry-collector-contrib:0.120.0` | *(none)* | Internal only (`4317`, `4318`) |
| `worker` | `./backend` (`python:3.12-slim`) | *(none)* | Internal telemetry & metric-bucket consumer |
| `detection-worker` | `./backend` (`python:3.12-slim`) | *(none)* | Internal detection evaluator & incident manager |
| `investigation-worker` | `./backend` (`python:3.12-slim`) | *(none)* | Internal Phase 4 LangGraph investigation consumer |
| `remediation-worker` | `./backend` (`python:3.12-slim`) | *(none)* | Internal Phase 5 LangGraph remediation consumer (`/repos:ro`) |
| `qdrant` | `qdrant/qdrant:v1.20.3` | *(none)* | Internal-only vector database (`http://qdrant:6333`) |

---

## Quick Start (PowerShell)

```powershell
# Start full stack (builds images if needed)
docker compose up --build -d

# Check container status and health
docker compose ps

# Apply Alembic migrations (idempotent)
docker compose exec backend alembic upgrade head

# Stop stack while preserving PostgreSQL & RabbitMQ volumes
docker compose down

# Restart stack
docker compose restart

# Tail logs
docker compose logs -f backend worker demo-app dashboard
```

---

## Operations Dashboard (`http://127.0.0.1:3000`)

The Next.js Operations Dashboard runs in the `dashboard` Compose service on `http://127.0.0.1:3000` (localhost only). REST calls are proxied server-side to `http://backend:8000` (no CORS changes), and WebSockets connect directly to `ws://127.0.0.1:8000` using first-message JWT authentication.

- **Log in:** Open `http://127.0.0.1:3000/login` and sign in with any active AEGIS user account (`POST /auth/login`).
- **Create an admin user:** Register an account via `POST /auth/register` (always starts as `analyst`), then promote it:
  ```powershell
  docker compose exec backend python -m app.scripts.set_user_role --email <user@example.com> --role admin
  ```
- **Dashboard documentation:** See [dashboard/README.md](dashboard/README.md) and [docs/dashboard/overview.md](docs/dashboard/overview.md) for pages, security controls, token-handling tradeoff, and known limitations.

---

## Provisioning an Ingestion API Key

Run from the repo root using the project venv (PostgreSQL reachable on `localhost:5432`):

```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m app.scripts.create_ingestion_client `
  --name demo-app-client `
  --service-name demo-app `
  --env-var DEMO_APP_INGEST_API_KEY
```

To rotate an existing key and overwrite the `.env` entry, append `--rotate`. The CLI writes the generated key directly to `.env` without printing it. Recreate `demo-app` (`docker compose up -d demo-app`) after rotation.

---

## API Endpoints Summary

### Phase 1 (Health & User Auth)
- `GET /health` — API liveness
- `GET /health/database` — PostgreSQL connectivity check
- `POST /auth/register` — Register user (`role="analyst"`)
- `POST /auth/login` — Obtain Phase 1 user JWT (`OAuth2PasswordRequestForm`)
- `GET /auth/me` — Authenticated user profile (JWT)

### Phase 2 (Telemetry)
- `GET /health/queue` — RabbitMQ readiness check
- `POST /api/v1/telemetry/logs` — Single or batch log ingestion (service API key via `X-API-Key` or `Authorization: Bearer <key>`)
- `GET /api/v1/telemetry/events` — Filtered historical query (`start`, `end`, `service_name`, `severity`, `fingerprint`, `trace_id`, `limit<=200`, `offset`) (User JWT)
- `GET /api/v1/telemetry/events/{event_id}` — Single persisted event lookup (User JWT)
- `WS /api/v1/telemetry/stream` — Live sanitized event stream (User JWT via `Authorization` header or first-message `{"type":"auth","token":"..."}`; query-string tokens rejected)

### Phase 3 (Detection, Incidents, Services & Rules — User JWT + RBAC)
- `GET /api/v1/incidents` — Filtered, paginated incident list (`is_test=true` hidden by default; `include_test=true` to include) (`analyst`)
- `GET /api/v1/incidents/statistics` — Active counts, 30-day resolution history, MTTA/MTTR (`analyst`)
- `GET /api/v1/incidents/{id}`, `/{id}/events`, `/{id}/timeline`, `/{id}/related` — Sanitized incident detail, excerpts, audit history, and links (`analyst`)
- `POST /api/v1/incidents/{id}/acknowledge`, `/assign`, `/resolve` — Analyst lifecycle actions (`analyst`, rate-limited)
- `POST /api/v1/incidents/{id}/close`, `/severity` — Admin-only closure and severity override (reason required, audited, rate-limited)
- `GET /api/v1/services`, `GET /api/v1/services/dependencies`, `GET /api/v1/services/{name}/health` — Observed service catalog, dependency graph, and health (`analyst`)
- `PATCH /api/v1/services/{name}/tier` — Update service criticality tier (`admin`, rate-limited)
- `GET /api/v1/detection/status`, `GET /api/v1/detection/rules` — Worker health counters and rules (`analyst`)
- `POST /api/v1/detection/rules`, `PATCH /api/v1/detection/rules/{rule_id}` — Create/update validated rules with immutable versioning (`admin`, rate-limited)
- `WS /api/v1/incidents/stream` — Live sanitized incident summary stream (User JWT via header or first message; query-string tokens rejected)

To promote an existing user to `admin` (registration is always `analyst`):
```powershell
docker compose exec backend python -m app.scripts.set_user_role --email <user@example.com> --role admin
```

---

## Authenticating & Querying Historical Telemetry (PowerShell)

```powershell
# 1. Obtain a user JWT (never pass ingestion keys here)
$tokenResp = Invoke-RestMethod -Method Post -Uri http://localhost:8000/auth/login `
  -ContentType "application/x-www-form-urlencoded" `
  -Body @{ username = "admin@example.com"; password = "<your-password>" }
$headers = @{ Authorization = "Bearer $($tokenResp.access_token)" }

# 2. Query historical telemetry events
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/telemetry/events?service_name=demo-app&severity=ERROR&limit=20" `
  -Headers $headers | ConvertTo-Json -Depth 6
```

---

## Triggering Demo App Failure Scenarios (PowerShell)

`/simulate/*` routes exist only when `DEMO_APP_ENV=development` (they return `404` in any other mode).

```powershell
# Controlled HTTP 500 (deliberately logs fake secrets to demonstrate redaction)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8001/simulate/error `
  -ContentType "application/json" -Body '{"scenario":"http_500","marker":"manual-check-1"}'

# Other scenarios: null_reference, db_connection, validation, dependency_timeout, not_found, unauthorized
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8001/simulate/error `
  -ContentType "application/json" -Body '{"scenario":"db_connection"}'

Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8001/simulate/error `
  -ContentType "application/json" -Body '{"scenario":"unauthorized"}'

# Slow request simulation
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8001/simulate/slow-request `
  -ContentType "application/json" -Body '{"delay_ms":600}'
```

---

## Inspecting RabbitMQ, PostgreSQL, and Jaeger

- **RabbitMQ Management UI:** open `http://127.0.0.1:15672` (sign in with `RABBITMQ_USER` / `RABBITMQ_PASSWORD` from `.env`, inspect vhost `aegis`).
  - CLI queue check: `docker compose exec rabbitmq rabbitmqctl list_queues -p aegis name durable messages`
- **Jaeger Tracing UI:** open `http://127.0.0.1:16686` and select service `aegis-backend` or `demo-app`.
  - API check: `Invoke-RestMethod "http://127.0.0.1:16686/api/services"`
- **PostgreSQL `psql` shell:**
  ```powershell
  docker compose exec db psql -U aegis_user -d aegis_db
  ```
  Sample query:
  ```sql
  SELECT id, event_id, service_name, severity, exception_type, redaction_applied, left(fingerprint, 12) AS fp_prefix, timestamp
  FROM telemetry_events
  ORDER BY timestamp DESC
  LIMIT 10;
  ```

---

## Running Tests (PowerShell)

```powershell
# 1. Backend unit + Phase 1 tests (host venv, SQLite in-memory, no live infra required)
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m pytest backend/tests -v

# 2. Monitored demo-app unit tests
$env:PYTHONPATH = "monitored-demo-app"
.\.venv\Scripts\python.exe -m pytest monitored-demo-app/tests -v

# 3. Integration tests (inside backend container against aegis_test DB + live RabbitMQ)
docker compose exec backend python -m pytest -m integration -v

# 4. End-to-end & security proof tests (inside backend container against live stack)
docker compose exec backend python -m pytest -m e2e -v

# 5. Dashboard lint, typecheck, unit & security tests (inside dashboard container)
docker compose exec -T dashboard npm run lint
docker compose exec -T dashboard npm run typecheck
docker compose exec -T dashboard npm test

# 6. Dashboard Playwright live-stack smoke test (host Node 22+, against http://127.0.0.1:3000)
Set-Location dashboard
$env:PLAYWRIGHT_TEST_EMAIL = "<analyst@example.com>"
$env:PLAYWRIGHT_TEST_PASSWORD = "<password>"
npm run test:e2e

# 7. Phase 6 real-container sandbox isolation, checkout, test & offline scanner suite (inside sandbox-worker)
docker compose exec -T sandbox-worker pytest -m sandbox -v
```

### Phase 7: GitHub Integration & Guarded Pull Request Publishing

Phase 7 adds guarded, human-authorized Pull Request publishing over the GitHub Git Database API (`github-worker`, durable RabbitMQ `aegis.github` topology, HMAC-SHA256 webhook verification, reconciliation-first idempotency, separation of duties, and JWT+RBAC REST APIs under `/api/v1/integrations/github`).

- **Architecture:** [docs/architecture/phase-7.md](docs/architecture/phase-7.md)
- **App Setup & Manual Verification:** [docs/github/app-setup.md](docs/github/app-setup.md)
- **Publication Workflow:** [docs/github/publication-workflow.md](docs/github/publication-workflow.md)
- **API Reference:** [docs/api/github.md](docs/api/github.md)
- **Security & Limitations:** [docs/security/github-integration-security.md](docs/security/github-integration-security.md)

> **Live GitHub Status:** **NOT VERIFIED — requires manual setup and testing by the repository owner.** Automated tests run exclusively against the local Fake GitHub Server; AEGIS never merges or approves PRs automatically.

> **Warning — Live E2E Test Side Effects:**
> - E2E tests run against the **live development stack** and require `APP_ENV=development` (guarded fail-closed).
> - Running `pytest -m e2e` generates telemetry events in the development PostgreSQL database (`aegis_db`).
> - Generated events and incidents use identifiable markers/prefixes (`e2e-marker-...`, `sec-proof-...`, `e2e-<random>-*` with `is_test=true`, plus dedicated `e2e-admin-*` test users and disabled `e2e.*` rule clones).
> - These records are **intentionally retained** for inspection; the E2E suite does not automatically delete telemetry, incident, or user records.
> - Inspect the generated records in `aegis_db` before considering any manual cleanup.

---

## Troubleshooting

- **RabbitMQ just restarted and `/health/queue` briefly returns `503`:** `rabbitmq-diagnostics ping` reports ready a few seconds before the AMQP TCP listener binds port `5672`. Wait ~5 seconds; `aio-pika` reconnects automatically without restarting `backend`.
- **Integration tests complain `database "aegis_test" does not exist`:** Create the isolated test database once:
  `docker compose exec db psql -U aegis_user -d postgres -c "CREATE DATABASE aegis_test OWNER aegis_user;"`
- **Simulated routes on `demo-app` return `404`:** Ensure `DEMO_APP_ENV=development` is set in `.env` and recreate `demo-app`.
- **Docker Desktop not running:** Start Docker Desktop and wait for `docker info` to succeed before running `docker compose` commands.
