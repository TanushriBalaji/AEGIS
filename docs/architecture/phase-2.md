# AEGIS Phase 2 Architecture — Telemetry Pipeline

## 1. End-to-End Pipeline

```mermaid
flowchart LR
    Demo["monitored-demo-app (:8001)<br/>JSON Logger + Bounded Shipper"] -->|"POST /api/v1/telemetry/logs<br/>X-API-Key"| API["AEGIS Backend (:8000)<br/>Body-Size / Rate-Limit / Auth"]
    Demo -->|"OTLP HTTP :4318"| Collector["OTel Collector<br/>(internal only)"]
    API -->|"OTLP HTTP :4318"| Collector
    Collector -->|"OTLP gRPC :4317"| Jaeger["Jaeger (:16686)"]

    API --> Pipe["Pure Processing Pipeline<br/>Normalize -> Redact (Fail-Closed) -> Fingerprint"]
    Pipe -->|"Publisher Confirms + Mandatory"| RMQ["RabbitMQ (vhost: aegis)<br/>aegis.telemetry -> telemetry.events"]
    RMQ --> Worker["AEGIS Worker<br/>Manual Ack After DB Commit"]
    Worker -->|"INSERT ... ON CONFLICT DO NOTHING"| PG[("PostgreSQL 16<br/>telemetry_events")]
    Worker -->|"Transient Failure"| Retry["Retry Tiers<br/>5s / 30s / 120s (±20% jitter)"]
    Retry -->|"Dead-Letter Back"| RMQ
    Worker -->|"Poison / Max Retries"| DLQ["telemetry.events.dlq"]
    Worker -->|"Best-Effort Fanout"| Fanout["aegis.telemetry.live<br/>(non-durable fanout)"]
    Fanout --> Sub["Backend LiveSubscriber<br/>(exclusive auto-delete queue)"]
    Sub --> WS["WebSocketStreamManager<br/>WS /api/v1/telemetry/stream (JWT)"]
    PG --> Hist["Historical API<br/>GET /api/v1/telemetry/events (JWT)"]
```

## 2. Component Responsibilities

| Component | Module / Service | Responsibility |
|---|---|---|
| Monitored Demo App | `monitored-demo-app/` | Generates realistic logs, traces, correlation IDs, and dev-only simulated failures; ships batches (`≤50` or `2s`) via a non-blocking bounded background thread without ever blocking requests. |
| Ingestion Guardrails | `app/ingestion/{middleware,rate_limit,auth,schemas,service}.py` | Enforces payload byte limits (`Content-Length` + chunked streaming), per-client token-bucket rate limits, service-bound API-key authentication, strict Pydantic v2 validation (`extra="forbid"`), and sanitized 422 responses. |
| Processing Pipeline | `app/processing/{normalization,redaction,fingerprinting,pipeline}.py` | Pure, infrastructure-free pipeline: canonicalizes timestamps/severities/environments/exceptions, applies fail-closed secret & PII redaction across all string fields and recursive metadata, logs redaction counts only to `aegis.audit`, and computes deterministic SHA-256 fingerprints from already-redacted values. |
| RabbitMQ Publisher | `app/messaging/{topology,publisher}.py` | Declares durable topology idempotently; publishes persistent JSON messages with publisher confirms, `mandatory=True`, and a 5s confirm timeout. Returns 202 only after broker confirmation. |
| Telemetry Worker | `app/messaging/consumer.py`, `app/workers/telemetry_worker.py` | Consumes `telemetry.events` with manual ack and `prefetch_count = WORKER_CONCURRENCY`. Runs sync SQLAlchemy writes via `asyncio.to_thread` (one session per message), acks strictly after commit, routes poison/exhausted failures to DLQ and transient failures to retry tiers, and broadcasts newly persisted events to the live fanout exchange. |
| Telemetry Repository | `app/repositories/telemetry_repository.py` | Idempotent `INSERT ... ON CONFLICT (event_id) DO NOTHING` persistence and parameterized filtered/paginated queries over `telemetry_events`. |
| Live Streaming | `app/streaming/{live_subscriber,ws_manager}.py`, `app/api/stream_routes.py` | Subscribes each backend instance to `aegis.telemetry.live` via an exclusive auto-delete queue and fans out sanitized events to authenticated WebSocket clients with bounded queues and slow-client protection. |
| Distributed Tracing | `app/telemetry/tracing.py`, `infrastructure/otel/otel-collector-config.yaml` | Exports OTLP HTTP spans via `BatchSpanProcessor` to the internal OTel Collector → Jaeger, excluding `/health*` and capturing no request/response headers or bodies. |

## 3. RabbitMQ Queue Topology (vhost `aegis`)

All core exchanges and queues are declared idempotently (`durable=True`) by both the publisher and worker:

| Entity | Type | Durable | Binding / Arguments |
|---|---|---|---|
| `aegis.telemetry` | Direct exchange | Yes | Primary ingestion exchange |
| `telemetry.events` | Queue | Yes | Bound to `aegis.telemetry` with routing key `events.v1` |
| `aegis.telemetry.retry` | Direct exchange | Yes | Receives transient worker failures |
| `telemetry.events.retry.5s` | Queue | Yes | Bound to `retry.5s`; DLX=`aegis.telemetry`, DLK=`events.v1` |
| `telemetry.events.retry.30s` | Queue | Yes | Bound to `retry.30s`; DLX=`aegis.telemetry`, DLK=`events.v1` |
| `telemetry.events.retry.120s` | Queue | Yes | Bound to `retry.120s`; DLX=`aegis.telemetry`, DLK=`events.v1` |
| `aegis.telemetry.dlq` | Direct exchange | Yes | Receives poison messages and exhausted retries |
| `telemetry.events.dlq` | Queue | Yes | Bound to `aegis.telemetry.dlq` with routing key `events.dlq` |
| `aegis.telemetry.live` | Fanout exchange | **No** | Ephemeral live event broadcast to backend WebSocket subscribers |

### Retry & Dead-Letter Policy
- **Poison messages** (malformed UTF-8/JSON, invalid `SanitizedEvent` schema, unsupported `schema_version`) go straight to `telemetry.events.dlq` with `x-retry-count=0` and `x-reason=poison_message`.
- **Transient failures** (DB connectivity errors, operational exceptions) increment `x-retry-count`, select tier `min(retry_count, len(tiers)-1)`, apply ±20% per-message `expiration` jitter within the tier, publish to `aegis.telemetry.retry`, and ack the original message only after retry confirmation.
- After `MAX_RETRIES` (default `5`), failures route to `telemetry.events.dlq` with `x-reason=max_retries_exceeded`.
- DLQ headers carry ONLY the exception class name (`x-error-type`), reason, retry count, and message ID — never message payloads or raw exception text.

## 4. Why Fanout Is Used for Live WebSocket Streaming

The telemetry worker runs in a **separate OS process/container** (`worker`) from the FastAPI server (`backend`). Because memory is not shared between processes, the worker cannot directly invoke `WebSocketStreamManager` in `backend`.

Publishing persisted events (best-effort) to the non-durable fanout exchange `aegis.telemetry.live` solves two problems cleanly:
1. **Process decoupling:** `worker` has no HTTP/WebSocket dependency on `backend` and never fails persistence if no subscriber is attached.
2. **Horizontal scaling:** Each `backend` instance binds its own `exclusive=True, auto_delete=True` queue to `aegis.telemetry.live`. Scaling `backend` to N replicas delivers every persisted event to all connected WebSocket clients regardless of which replica holds their socket.

## 5. Idempotency Design

- Every event receives a UUID `event_id` (client-supplied or server-generated at ingestion).
- `telemetry_events.event_id` enforces a PostgreSQL `UNIQUE` constraint.
- `insert_event_idempotent()` executes `INSERT INTO telemetry_events ... ON CONFLICT (event_id) DO NOTHING RETURNING id`.
- The worker sends AMQP `basic.ack` **only after `db.commit()` succeeds**.
- If RabbitMQ redelivers a message (e.g., crash after commit before ack, or client retrying after a partial batch 503), `ON CONFLICT DO NOTHING` returns no row, the worker acks cleanly, and **skips live fanout re-broadcast** so clients never see duplicate frames.
- Equal `fingerprint` values are **never** deduplicated or merged in Phase 2 — every distinct occurrence is preserved for Phase 3 incident correlation.

## 6. Indexed Access Patterns

Six targeted indexes exist on `telemetry_events` (plus the primary key):
1. `telemetry_events_event_id_key` (UNIQUE on `event_id`) — idempotent writes & single-event lookups.
2. `ix_telemetry_events_service_timestamp` (`(service_name, timestamp)`) — primary service-scoped time-range queries.
3. `ix_telemetry_events_timestamp` (`timestamp`) — global time-ordered pagination (`ORDER BY timestamp DESC`).
4. `ix_telemetry_events_severity` (`severity`) — severity filtering.
5. `ix_telemetry_events_fingerprint` (`fingerprint`) — recurring error signature lookups for Phase 3.
6. `ix_telemetry_events_trace_id` (`trace_id`) — log-to-Jaeger trace correlation.

## 7. Retention Considerations (Design Notes Only — Not Implemented)

Phase 2 intentionally performs **no automatic deletion** of telemetry rows. Before production volume scales:
- **Declarative partitioning:** Partition `telemetry_events` by `RANGE (timestamp)` (daily or weekly partitions) so retention drops old partitions with instant `DROP TABLE` instead of expensive `DELETE` + vacuum bloat. Note that PostgreSQL requires partition keys to be included in `UNIQUE` constraints (`UNIQUE (event_id, timestamp)`).
- **Tiered TTL / archival:** Export aged partitions (e.g., >30 days) to compressed Parquet/object storage before detaching/dropping partitions, retaining high-severity or incident-linked events longer.
- **DLQ retention:** Monitor `telemetry.events.dlq` depth and enforce an operator replay/expiry workflow with a maximum message TTL policy at the RabbitMQ vhost policy level.
