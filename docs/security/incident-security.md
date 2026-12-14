# Incident & Detection Security Model

Phase 3 enforces defense-in-depth across ingestion, detection, persistence, REST APIs, and live WebSocket streaming.

## 1. Authentication & RBAC

- **User JWT required everywhere**: Every `/api/v1/incidents/*`, `/api/v1/services/*`, and `/api/v1/detection/*` endpoint and `/api/v1/incidents/stream` requires an active user JWT (`require_role`).
- **Role separation**:
  - `analyst`: Read incidents, services, dependencies, rules, worker status; acknowledge, assign, and resolve incidents.
  - `admin` (inherits `analyst`): Close incidents (`reason` required), override severity (`reason` required), change service criticality tier, create/update detection rules.
  - Self-registration (`/auth/register`) always creates `analyst` accounts. Promotion to `admin` is performed exclusively via the operator CLI (`python -m app.scripts.set_user_role --email <email> --role admin`).
- **Credential isolation**: Service ingestion keys (`aegis_ing_*`) are strictly rejected (`401` on REST, `1008` on WebSocket) on all user endpoints. Inactive users (`is_active=False`) are rejected everywhere.
- **Mutation rate limiting**: All mutating incident, service, and rule endpoints share a per-user `TokenBucketRateLimiter` (`DETECTION_MUTATION_RATE_LIMIT_PER_MINUTE`, returning `429` with `Retry-After`).

## 2. Untrusted Telemetry & Prompt-Injection Immunity

- **Log content is data, never instructions**: Detectors, correlation, and severity policies never inspect raw log message text to determine thresholds, severity, state transitions, or rule changes. `SeverityInputs` accepts numeric/enum fields only and rejects arbitrary text fields.
- **Adversarial input sanitization**:
  - Normalization ([normalization.py](../../backend/app/processing/normalization.py)) strips ANSI escape sequences and C0 control characters (including NUL `\x00`) from messages, stack traces, optional fields, and metadata strings before redaction and storage.
  - Oversized payloads (`> MAX_MESSAGE_CHARS`, `> MAX_METADATA_BYTES`, excessive depth/keys) are rejected with `422` without echoing submitted values (`safe_request_validation_exception_handler`).
  - All SQL queries use SQLAlchemy parameterized bindings; sort fields and filter enums are strictly allow-listed.

## 3. Secret Redaction & Bounded Evidence

- **Fail-closed redaction**: Incoming telemetry is redacted before reaching RabbitMQ or PostgreSQL. Incident event excerpts (`/incidents/{id}/events`) are re-redacted and truncated to 500 characters.
- **Evidence sanitization**: Incident API responses strip sensitive keys (`message`, `raw_message`, `stack_trace`, `sanitized_stack_trace`, `metadata`, `headers`, `token`, `secret`, `password`, or any key containing `secret`/`token`/`password`) and bound JSON depth/size (`MAX_INCIDENT_EVIDENCE_BYTES = 32768`, setting `truncated=True` on overflow).
- **WebSocket frame minimization**: `/api/v1/incidents/stream` emits compact summaries only (`incident_id`, `incident_key`, `service`, `rule_id`, `status`, `severity`, `action`, `last_seen_at`) — never raw logs or metadata.
- **Verified fake-secret proof**: `tests/e2e/test_phase3_detection_e2e.py` proves that injected fake passwords, Bearer tokens, database URLs, and emails never appear in `incidents`, `incident_history`, REST API responses, WebSocket frames, or container logs.

## 4. Auditability & Integrity

- **Append-only `incident_history`**: PostgreSQL triggers reject `UPDATE` and `DELETE` on `incident_history`.
- **Immutable `detection_rule_versions`**: Every rule creation or edit writes a new versioned snapshot with `updated_by`.
- **Rule validation**: Rule `POST`/`PATCH` validates detector-specific parameter schemas and `SeverityPolicy` fields; arbitrary expressions or executable code are rejected.

## 5. WebSocket Hardening (`/api/v1/incidents/stream`)

- Rejects `?token=` and `?access_token=` query-string tokens (`1008`).
- Accepts user JWT only via `Authorization: Bearer` header or first JSON message (`{"type":"auth","token":"..."}`) within `WS_AUTH_TIMEOUT_SECONDS`.
- Enforces `Origin` allow-list (`WS_ALLOWED_ORIGINS`), global and per-user connection limits (`WS_MAX_CONNECTIONS`, `WS_MAX_CONNECTIONS_PER_USER`), message size limits (`WS_MAX_CLIENT_MESSAGE_BYTES`), idle timeout, heartbeat pings, and bounded per-client queues (slow consumers are disconnected with `1008`).

## 6. Known Security Limitations

- **Single-instance WebSocket limits**: Connection limits are tracked in-process per backend instance.
- **Shared database role**: `backend`, `worker`, and `detection-worker` share one PostgreSQL user (`aegis_user`); least-privilege per-service DB roles are planned for a later phase.
- **No new published host ports**: `detection-worker` and `demo-inventory` publish no host ports; all host-bound ports remain restricted to `127.0.0.1`.
