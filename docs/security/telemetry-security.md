# AEGIS Phase 2 Security Architecture & Threat Model

## 1. Sanitization-First, Fail-Closed Pipeline

All telemetry events pass through **Validate → Normalize → Redact → Fingerprint** inside the ingestion service **before** any bytes are published to RabbitMQ, persisted in PostgreSQL, or broadcast over WebSockets.

- **Complete field coverage:** Redaction runs over `message`, `stack_trace`, `exception_type`, `logger_name`, `source`, `event_type`, `correlation_id`, `request_id`, and recursively over all keys and values inside `metadata` (with a strict depth cap).
- **Sensitive key-name redaction:** Any metadata key matching sensitive names (case- and separator-insensitive: `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `authorization`, `cookie`, `set-cookie`, `private_key`, `client_secret`, `credentials`) has its entire value replaced with `[REDACTED]` regardless of pattern match.
- **Credential-bearing URLs:** Connection strings such as `postgresql://user:pass@db:5432/x` are rewritten to `postgresql://[REDACTED]@db:5432/x`, removing credentials while preserving host/port/database for troubleshooting.
- **Fail-closed guarantee:** If any redactor raises an unexpected exception or encounters nesting exceeding the redaction depth limit, `RedactionError` aborts processing and rejects the request. Unredacted telemetry is never published or persisted.
- **Linear-time regexes:** All built-in rules avoid catastrophic backtracking (no nested unbounded quantifiers) and are validated under adversarial 50KB ReDoS unit tests.
- **Audit logging without secret echoes:** When redaction occurs, `aegis.audit` logs only `event_id`, `service_name`, `client_name`, and `{rule_name: count}` — never matched strings.

### Redaction Limitations (Explicit)
Regex-based redaction is defense-in-depth, **not a guarantee of zero leakage for novel formats**:
- Custom proprietary token formats, base64-encoded secrets without recognizable headers/keys, split/obfuscated credentials, and unstructured free-text PII (e.g., personal names, physical addresses, medical notes) can evade deterministic regular expressions.
- To support stronger detection later without changing pipeline callers, `app/processing/redaction.py` defines a pluggable `Redactor` `Protocol` and `CompositeRedactor` so an NLP/NER PII engine (e.g., Microsoft Presidio) can be chained behind `RegexRedactor` in a future phase.
- Upstream services should still avoid logging raw secrets in the first place.

---

## 2. Authentication, Authorization & Token Separation

| Credential Type | Format | Storage | Accepted Endpoints | Rejected Endpoints |
|---|---|---|---|---|
| User JWT (Phase 1) | HS256 JWT (`sub=<user_id>`) | Stateless signed token; user verified active in `users` | `/auth/me`, `GET /api/v1/telemetry/events*`, `WS /api/v1/telemetry/stream` | `POST /api/v1/telemetry/logs` (401) |
| Ingestion API Key (Phase 2) | `aegis_ing_<12-hex-prefix>_<urlsafe-32B-secret>` | Only SHA-256 hash stored in `ingestion_clients`; lookup by `key_prefix`, compared with `hmac.compare_digest` | `POST /api/v1/telemetry/logs` | `/auth/me`, `GET /api/v1/telemetry/events*` (401), `WS /api/v1/telemetry/stream` (1008) |

- **Service scoping:** Every ingestion client is bound to a single `service_name`. Submitting any event (single or inside a batch) with a different `service_name` fails the entire request with `403 Forbidden` before publishing.
- **Inactive clients:** Deactivated clients (`is_active=false`) are rejected with `403 Forbidden`.
- **Key provisioning & rotation:** `python -m app.scripts.create_ingestion_client` writes newly generated keys directly to root `.env` without printing them and refuses to overwrite existing keys unless `--rotate` is explicitly passed.
- **Write amplification control:** `last_used_at` updates are throttled to at most once every 60 seconds per client.
- **Demo app secret isolation:** `demo-app` does **not** mount or receive root `.env` via `env_file`; Compose passes only `DEMO_APP_INGEST_API_KEY` and demo-specific settings via `environment`.

---

## 3. Input Validation, Payload Guardrails & Error Hygiene

- **Body size limit (`INGEST_MAX_BODY_BYTES`, default 1 MiB):** Enforced in ASGI `MaxBodySizeMiddleware` using both the `Content-Length` header and streamed byte counting (protecting against chunked transfer encoding and spoofed headers) → `413 Payload Too Large`.
- **Media type enforcement:** Requires `Content-Type: application/json` → `415 Unsupported Media Type` otherwise.
- **Sanitized 422 errors:** FastAPI's default `RequestValidationError` echoes submitted `input` values. AEGIS overrides this handler globally (`main.py`) and inside `TelemetryIngestionService` to strip `input` and `ctx`, emitting only `loc`, `msg`, and `type`.
- **Logging hygiene:** `SecretHygieneFilter` scrubs API keys, `Authorization`/`X-API-Key` headers, Bearer tokens, JWTs, and URL credentials across backend and worker logs (including third-party libraries such as `aio-pika`).

---

## 4. Queue, Network & Tracing Security

- **Dedicated RabbitMQ vhost & credentials:** Isolated `aegis` vhost with a randomly generated password (no `guest/guest`).
- **Minimal host port exposure:**
  - RabbitMQ AMQP (`5672`) is **internal only**; Management UI is bound strictly to `127.0.0.1:15672`.
  - OTel Collector OTLP ports (`4317`, `4318`) are **internal only**.
  - PostgreSQL (`127.0.0.1:5432`), Jaeger UI (`127.0.0.1:16686`), and Demo App (`127.0.0.1:8001`) are bound to localhost only.
- **OpenTelemetry span hygiene:** `FastAPIInstrumentor` excludes `/health*` and explicitly captures **no** request or response headers (`http_capture_headers_server_request=[]`, `http_capture_headers_server_response=[]`) and no bodies.
- **DLQ safety:** Dead-letter headers record only exception class names (`x-error-type`), reason codes, retry counts, and message IDs.

---

## 5. WebSocket Security Rationale

- **No query-string JWTs:** Tokens in URL query parameters (`?token=...`) leak into reverse-proxy logs, browser history, and referrer headers. `/api/v1/telemetry/stream` explicitly rejects requests containing `token` or `access_token` query parameters with WebSocket close code `1008`.
- **Supported auth flows:** Standard `Authorization: Bearer <jwt>` header (non-browser clients) OR first-message JSON `{"type": "auth", "token": "<jwt>"}` within `WS_AUTH_TIMEOUT_SECONDS` (default 5s, for browser clients).
- **Origin enforcement:** When an `Origin` header is present, it must match `WS_ALLOWED_ORIGINS` or the connection is closed with `1008`.
- **Abuse & DoS protection:** Enforces global (`WS_MAX_CONNECTIONS`) and per-user (`WS_MAX_CONNECTIONS_PER_USER`) limits, client message byte cap (`WS_MAX_CLIENT_MESSAGE_BYTES`), heartbeat pings, idle timeouts, and bounded per-client queues (`WS_CLIENT_QUEUE_SIZE`) that disconnect slow consumers instead of causing unbounded memory growth or blocking healthy clients.

---

## 6. Threat-Model Assumptions & Known Limitations

- **Untrusted telemetry data:** All ingested log text, stack traces, and metadata are treated strictly as untrusted data — never as instructions, never executed, and never transmitted to external services or LLMs in Phase 2.
- **Single-instance rate limiting:** `TokenBucketRateLimiter` stores state in process memory. In a multi-replica deployment, each instance enforces its own bucket independently; shared distributed rate limiting (e.g., Redis or API gateway) is deferred until multi-replica scaling.
- **Shared PostgreSQL role:** `backend`, `worker`, and Alembic migrations currently share one PostgreSQL user (`aegis_user`) because PostgreSQL container init scripts do not re-execute on existing persistent volumes (`aegis_postgres_data`). Splitting least-privilege runtime vs. migration DB roles is documented for Phase 3/hardening.
- **Container network TLS:** Traffic between containers over the local Docker bridge network uses plaintext HTTP/AMQP/PostgreSQL. Production deployments require TLS termination and mTLS/TLS for Postgres, RabbitMQ, and OTLP links.
- **Development binding on port 8000:** `backend` publishes `8000:8000` (carried over from Phase 1); bind `127.0.0.1:8000:8000` or place behind a TLS reverse proxy outside local development.
