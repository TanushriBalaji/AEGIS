# AEGIS Phase 2 Telemetry API Reference

Base URL (local development): `http://localhost:8000`
Interactive OpenAPI docs: `http://localhost:8000/docs`

---

## 1. Queue Health Check

### `GET /health/queue`
Checks live connectivity to the RabbitMQ broker (vhost `aegis`, exchange `aegis.telemetry`).

- **Auth:** None
- **Responses:**
  - `200 OK`: `{"status": "healthy", "queue": "connected"}`
  - `503 Service Unavailable`: `{"detail": "Message broker unavailable"}`

---

## 2. Log Ingestion

### `POST /api/v1/telemetry/logs`
Ingests a single log event or a batch (`{"events": [...]}`). Events are validated, normalized, redacted (fail-closed), fingerprinted, and published to RabbitMQ with broker publisher confirms.

- **Auth:** Service ingestion API key **only** (user JWTs are rejected with `401`):
  - `X-API-Key: aegis_ing_<prefix>_<secret>` **or**
  - `Authorization: Bearer aegis_ing_<prefix>_<secret>`
- **Required Header:** `Content-Type: application/json`

#### Single Event Request Schema (`LogEventIn`, `extra="forbid"`)
```json
{
  "timestamp": "2026-12-12T06:00:00Z",
  "service_name": "demo-app",
  "environment": "development",
  "severity": "ERROR",
  "message": "Database call failed",
  "logger_name": "demo_app.api",
  "event_type": "unhandled_exception",
  "trace_id": "0123456789abcdef0123456789abcdef",
  "span_id": "0123456789abcdef",
  "correlation_id": "corr-123",
  "request_id": "req-456",
  "exception_type": "RuntimeError",
  "stack_trace": "Traceback ...",
  "source": "main.simulate_error",
  "metadata": {"scenario": "http_500"},
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "schema_version": "1"
}
```

#### Batch Request Schema (`LogBatchIn`, `extra="forbid"`)
```json
{
  "events": [ { "...LogEventIn..." } ]
}
```

#### Validation & Size Limits (configurable via `.env`)
- Body size: `INGEST_MAX_BODY_BYTES` (default `1048576` bytes)
- Batch size: `1` to `INGEST_MAX_BATCH_SIZE` (default `100`)
- `message`: ≤ `MAX_MESSAGE_CHARS` (`8192`)
- `stack_trace`: ≤ `MAX_STACK_TRACE_CHARS` (`16384`)
- `metadata`: depth ≤ `MAX_METADATA_DEPTH` (`5`), total keys ≤ `MAX_METADATA_KEYS` (`100`), UTF-8 JSON size ≤ `MAX_METADATA_BYTES` (`16384`)
- `timestamp`: ISO 8601 (naive assumed UTC); rejected if further ahead than `MAX_FUTURE_SKEW_SECONDS` (`300`)
- `service_name`: must match `^[a-z0-9][a-z0-9._-]{0,99}$` and match the authenticated client's bound service
- `severity`: accepts `TRACE`, `DEBUG`, `INFO`, `WARNING`/`WARN`, `ERROR`/`ERR`, `CRITICAL`/`FATAL`/`CRIT`
- `environment`: normalized (`dev`→`development`, `prod`→`production`, `stg`→`staging`, `test`) and allowlisted
- `trace_id`: 32 hex chars (optional); `span_id`: 16 hex chars (optional)
- `schema_version`: `"1"` only

#### Status Codes
| Code | Meaning | Notes |
|---|---|---|
| `202 Accepted` | Broker confirmed all events | `{"status": "accepted", "accepted_count": N, "event_ids": [...]}` |
| `400 Bad Request` | Malformed JSON or non-object payload | Generic message |
| `401 Unauthorized` | Missing, malformed, unknown, or wrong-type credential (e.g., user JWT) | Includes `WWW-Authenticate: Bearer` |
| `403 Forbidden` | Inactive client or `service_name` mismatch | Whole batch rejected before publish |
| `413 Payload Too Large` | Body exceeds `INGEST_MAX_BODY_BYTES` | Checked on `Content-Length` and chunked streams |
| `415 Unsupported Media Type` | `Content-Type` is not `application/json` | — |
| `422 Unprocessable Content` | Schema/limit validation failure | Per-index `loc`/`msg`/`type` only — **never echoes submitted values** |
| `429 Too Many Requests` | Per-client token bucket exhausted | Includes `Retry-After` header |
| `503 Service Unavailable` | RabbitMQ down or publish confirm timed out | Includes `Retry-After: 5`, `accepted_count`, `accepted_event_ids` (retries rely on idempotent `event_id`s) |

---

## 3. Historical Telemetry Queries

### `GET /api/v1/telemetry/events`
Returns sanitized persisted telemetry events ordered by `timestamp DESC, id DESC`.

- **Auth:** Phase 1 User JWT (`Authorization: Bearer <jwt>`). Ingestion API keys are rejected (`401`).
- **Query Parameters:**
  - `start` (ISO 8601 datetime, optional)
  - `end` (ISO 8601 datetime, optional; must be `>= start`)
  - `service_name` (string, optional)
  - `severity` (string, optional; aliases normalized)
  - `fingerprint` (64-char hex string, optional)
  - `trace_id` (32-char hex string, optional)
  - `limit` (int, default `50`, min `1`, hard max `200`)
  - `offset` (int, default `0`, min `0`)
- **Response (`200 OK`):**
```json
{
  "items": [
    {
      "id": 1,
      "event_id": "550e8400-e29b-41d4-a716-446655440000",
      "timestamp": "2026-12-12T06:00:00Z",
      "ingested_at": "2026-12-12T06:00:01Z",
      "service_name": "demo-app",
      "environment": "development",
      "severity": "ERROR",
      "message": "Simulated HTTP 500 failure password=[REDACTED]",
      "logger_name": "demo_app.api",
      "event_type": "unhandled_exception",
      "trace_id": "0123456789abcdef0123456789abcdef",
      "span_id": "0123456789abcdef",
      "correlation_id": "corr-123",
      "request_id": "req-456",
      "exception_type": "RuntimeError",
      "sanitized_stack_trace": "Traceback ...",
      "source": "main.correlation_middleware",
      "fingerprint": "a3f1...",
      "grouping_key": "demo-app:RuntimeError",
      "schema_version": 1,
      "redaction_applied": true,
      "redaction_summary": {"unquoted_secret_kv": 1},
      "metadata": {"method": "POST", "path": "/simulate/error"}
    }
  ],
  "limit": 50,
  "offset": 0,
  "has_more": false
}
```

### `GET /api/v1/telemetry/events/{event_id}`
Fetches a single persisted telemetry event by UUID.

- **Auth:** Phase 1 User JWT (`Authorization: Bearer <jwt>`).
- **Responses:** `200 OK` (`TelemetryEventResponse`), `401 Unauthorized`, `404 Not Found`, `422 Unprocessable Content`.

---

## 4. Live Telemetry WebSocket Stream

### `WS /api/v1/telemetry/stream`
Streams newly persisted, sanitized `TelemetryEventResponse` events in real time via the RabbitMQ fanout exchange `aegis.telemetry.live`.

- **Origin check:** If an `Origin` header is present, it must match `WS_ALLOWED_ORIGINS` (else closed with `1008`).
- **Authentication (Phase 1 User JWT only — ingestion keys and `?token=` query params rejected with `1008`):**
  - Header: `Authorization: Bearer <jwt>`, **or**
  - First message within `WS_AUTH_TIMEOUT_SECONDS` (default 5s):
    `{"type": "auth", "token": "<jwt>"}`
- **Server → Client Frames:**
  - `{"type": "auth_ok", "user_id": 1}`
  - `{"type": "telemetry_event", "event": { "...TelemetryEventResponse..." }}`
  - `{"type": "ping"}` / `{"type": "pong"}`
  - `{"type": "filter_ok", "service_name": "demo-app", "min_severity_rank": 50}`
- **Client → Server Frames (max `WS_MAX_CLIENT_MESSAGE_BYTES`, default 4096 bytes):**
  - `{"type": "auth", "token": "<jwt>"}` (if not using header auth)
  - `{"type": "filter", "service_name": "demo-app", "min_severity": "ERROR"}` (pass `null` to clear a filter)
  - `{"type": "ping"}` / `{"type": "pong"}`
- **Close Codes:**
  - `1000`: Idle timeout (`WS_IDLE_TIMEOUT_SECONDS`)
  - `1008`: Auth failure, query-string token, disallowed origin, connection limit exceeded, or slow consumer queue overflow
  - `1009`: Client message exceeds `WS_MAX_CLIENT_MESSAGE_BYTES`
