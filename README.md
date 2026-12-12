# AEGIS — Autonomous Engineering and Guarded Incident System

AEGIS is a guarded incident telemetry and remediation platform.

- **Phase 1 (Complete):** FastAPI backend, PostgreSQL 16, SQLAlchemy 2.x (sync + Psycopg 3), Alembic migrations, Argon2 password hashing, PyJWT authentication, Docker Compose, and automated tests.
- **Phase 2 (Complete):** End-to-end telemetry pipeline for **logs and distributed traces** — monitored demo app → authenticated ingestion API → validation & normalization → fail-closed secret/PII redaction → deterministic fingerprinting → RabbitMQ durable queueing (with tiered retries + DLQ) → background worker → PostgreSQL JSONB storage → live authenticated WebSocket streaming + historical REST API + OpenTelemetry/Jaeger tracing.
- **Not yet implemented (Phase 3+):** AI/LLM root-cause analysis, anomaly detection, incident grouping, patch generation/sandboxing, GitHub PR automation, metrics ingestion, and frontend dashboard.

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
- [docs/security/telemetry-security.md](docs/security/telemetry-security.md)
- [docs/api/telemetry.md](docs/api/telemetry.md)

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
- **OpenTelemetry:** `OTEL_ENABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`
- **Demo App:** `DEMO_APP_ENV`, `DEMO_APP_INGEST_API_KEY`

> Never commit `.env` or print secret values in terminal output.

---

## Services and Host Ports

| Service | Image / Build | Host Port | Exposure |
|---|---|---|---|
| `backend` | `./backend` (`python:3.12-slim`) | `8000` | API + Swagger (`/docs`) + WebSocket |
| `demo-app` | `./monitored-demo-app` (`python:3.12-slim`) | `127.0.0.1:8001` | Localhost only |
| `db` | `postgres:16` | `127.0.0.1:5432` | Localhost only |
| `rabbitmq` | `rabbitmq:4.0.9-management` | `127.0.0.1:15672` | Management UI only (AMQP `5672` is internal only) |
| `jaeger` | `jaegertracing/jaeger:2.5.0` | `127.0.0.1:16686` | Tracing UI/API only (OTLP ports internal only) |
| `otel-collector` | `otel/opentelemetry-collector-contrib:0.120.0` | *(none)* | Internal only (`4317`, `4318`) |
| `worker` | `./backend` (`python:3.12-slim`) | *(none)* | Internal background consumer |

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
docker compose logs -f backend worker demo-app
```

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
```

> **Warning — Live E2E Test Side Effects:**
> - E2E tests run against the **live development stack** and require `APP_ENV=development` (guarded fail-closed).
> - Running `pytest -m e2e` generates telemetry events in the development PostgreSQL database (`aegis_db`).
> - Generated events use identifiable markers such as `e2e-marker-...` (and `sec-proof-...` in the security proof test).
> - These records are **intentionally retained** for inspection; the E2E suite does not automatically delete telemetry records.
> - Inspect the generated records in `aegis_db` before considering any manual cleanup.

---

## Troubleshooting

- **RabbitMQ just restarted and `/health/queue` briefly returns `503`:** `rabbitmq-diagnostics ping` reports ready a few seconds before the AMQP TCP listener binds port `5672`. Wait ~5 seconds; `aio-pika` reconnects automatically without restarting `backend`.
- **Integration tests complain `database "aegis_test" does not exist`:** Create the isolated test database once:
  `docker compose exec db psql -U aegis_user -d postgres -c "CREATE DATABASE aegis_test OWNER aegis_user;"`
- **Simulated routes on `demo-app` return `404`:** Ensure `DEMO_APP_ENV=development` is set in `.env` and recreate `demo-app`.
- **Docker Desktop not running:** Start Docker Desktop and wait for `docker info` to succeed before running `docker compose` commands.
