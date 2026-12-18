# AEGIS Phase 3 Architecture — Anomaly Detection, Correlation & Incident Management

Phase 3 adds deterministic anomaly detection, bounded multi-service correlation, transactional incident lifecycle management, RBAC-protected REST APIs, and live incident WebSocket streaming on top of the Phase 1/2 telemetry pipeline. No LLM calls and no external ML services are used.

## End-to-End Data Flow

```text
demo-app (127.0.0.1:8001) + demo-inventory (internal)
        │  POST /api/v1/telemetry/logs (per-service X-API-Key)
        ▼
AEGIS backend (127.0.0.1:8000)
        │  Normalize (strip NUL/control/ANSI) -> Fail-closed Redact -> Fingerprint
        │  Publisher-confirmed publish -> RabbitMQ (aegis.telemetry)
        ▼
AEGIS telemetry worker (internal, no host port)
        │  Single PostgreSQL transaction per event:
        │   1. INSERT telemetry_events (ON CONFLICT DO NOTHING)
        │   2. Incremental upsert into metric_buckets, metric_exception_counts,
        │      service_registry, and observed service_dependencies
        │  Manual ack after commit
        ▼
PostgreSQL 16 (aegis_db — 13 Phase 3 tables, Alembic head 1813a1f6ffed)
        │  Read-only closed-window queries (never mutates telemetry_events)
        ▼
AEGIS detection-worker (internal, no host port)
   ├── Evaluator loop (every DETECTION_EVAL_INTERVAL_SECONDS, injected Clock):
   │    • Evaluates closed minute windows (with grace period, <= 15 min catch-up)
   │    • Pure detectors + numeric-only severity + bounded correlation
   │    • Evaluates recovery hysteresis for active incidents
   │    • Publishes IncidentSignalInput -> aegis.detection.signals (confirmed)
   └── Incident Manager consumer (aegis.incident.manager, manual ack):
        • Signal idempotency via pg_advisory_xact_lock + incident_signals PK
        • Concurrency-safe upsert via partial unique index uq_incidents_active_key
        • Append-only incident_history (enforced by DB trigger)
        • Tiered retry queues (5s / 30s / 120s ±20% jitter) -> aegis.incident.manager.dlq
        • Post-commit best-effort fanout -> aegis.incidents.live (non-durable)
                │
                ▼
AEGIS backend (IncidentLiveStream subscriber)
   ├── WS  /api/v1/incidents/stream (User JWT via header or first message)
   └── REST /api/v1/incidents/*, /api/v1/services/*, /api/v1/detection/* (RBAC)
```

## Schema & Concurrency Boundaries

Alembic migration `1813a1f6ffed` owns all 13 Phase 3 tables (`service_registry`, `service_dependencies`, `metric_buckets`, `metric_exception_counts`, `detection_rules`, `detection_rule_versions`, `incidents`, `incident_events`, `incident_signals`, `incident_history`, `incident_correlations`, `incident_links`, `detection_worker_status`):

- **Active incident uniqueness**: Partial unique index `uq_incidents_active_key` on `incidents(incident_key) WHERE status NOT IN ('RESOLVED', 'CLOSED')` guarantees at most one active incident per deterministic `(rule_id, primary_service, scope, fingerprint)` key under concurrent writers.
- **Signal idempotency**: `apply_signal_in_transaction` acquires a transaction-scoped advisory lock (`pg_advisory_xact_lock`) on `signal_id` and records applied signals in `incident_signals` so redeliveries never duplicate counts or history.
- **Immutable audit trail**: PostgreSQL triggers prevent `UPDATE` and `DELETE` on `incident_history`.
- **Immutable rule versions**: Every `POST`/`PATCH` on `/api/v1/detection/rules` inserts a new snapshot row in `detection_rule_versions` attributed to the admin user.

## Correlation & Severity Design

- **Correlation** (`backend/app/correlation/`): Operates strictly on sanitized metadata (`trace_id`, `request_id`, `correlation_id`, `fingerprint`, stack frame hashes, numeric metrics, observed dependency edges). Message text is excluded. `DIRECT` shared-identifier pairs are indexed first so `WEAK` temporal-only pairs cannot starve them out under the `max_results` cap. `WEAK` pairs never add unrelated services to `affected_services` and cannot escalate severity.
- **Severity** (`backend/app/detection/severity.py`): Deterministic, numeric-only policy with immediate escalation and 3-evaluation downgrade hysteresis. `SEV-1` requires sustained active duration (`>= 300s` since `first_seen_at`), critical-tier or multi-service impact, and `DIRECT` or `STRONG` evidence.
- **Lifecycle** (`backend/app/incidents/lifecycle.py`): Explicit state machine (`DETECTED`, `INVESTIGATING`, `ACKNOWLEDGED`, `MITIGATING`, `RESOLVED`, `CLOSED`). Closure requires a manual admin transition with a reason; auto-resolution requires consecutive healthy data-bearing windows (no-data is never treated as healthy).

## Known Limitations

1. **15-minute evaluator catch-up cap**: After a `detection-worker` outage, `_evaluate_tick_sync` catches up at most the most recent 15 minutes of closed windows. Longer outages leave older windows unevaluated.
2. **Telemetry-pipeline outages can raise `service_unavailable` incidents**: Missing expected heartbeats are indirect evidence; a RabbitMQ, backend, or collector outage can trigger `builtin.service_unavailable.v1` on healthy services. That rule reports `INFORMATIONAL` severity by design unless independent numeric impact metrics apply.
3. **Historical development database artifact (Incident 16)**: Incident `16` (`builtin.http_5xx_spike.v1` on `demo-app`) was generated prior to fixing two evaluator bugs (initial-detection duration bypass and healthy `INFO` traffic correlation) and should not be treated as valid `SEV-1` evidence.
4. **Retained E2E records and `e2e-admin-*` users**: Live E2E tests (`pytest -m e2e`, gated to `APP_ENV=development`) intentionally do not delete rows from `aegis_db`; they retain `e2e-*` (`is_test=true`, hidden by default) telemetry/incidents, disabled `e2e.*` rules, and `e2e-admin-*@example.com` test accounts.
5. **Single-instance WebSocket connection limits**: `IncidentStreamManager` and `WebSocketStreamManager` enforce `WS_MAX_CONNECTIONS` and `WS_MAX_CONNECTIONS_PER_USER` in process memory. Multi-replica backend deployments would require shared external coordination (e.g., Redis) for global limits.
6. **Shared PostgreSQL role**: `backend`, `worker`, and `detection-worker` currently share one PostgreSQL role (`POSTGRES_USER` / `aegis_user`). Least-privilege per-component DB roles are deferred to a later hardening phase.
7. **`service_registry` row-lock serialization & per-event commit latency**: `aggregate_event` (`backend/app/detection/metrics.py`) executes an `ON CONFLICT DO UPDATE` against `service_registry(service_name)` for every persisted telemetry event inside each per-event transaction. A 369-event 1-service vs 10-service benchmark (`13.04s`/`14.98s` vs `14.83s`/`14.22s` drain time) showed that per-event commit/WAL disk latency on Docker Desktop WSL2 dominates at this volume, while `service_registry` row-locking remains a serialization bottleneck under higher single-service concurrency.
