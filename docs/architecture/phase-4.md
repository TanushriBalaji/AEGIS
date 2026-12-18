# AEGIS Phase 4: AI Investigation Engine Architecture

## Overview

Phase 4 adds an asynchronous, read-only, evidence-driven investigation engine on top of Phase 1–3. An incident triggers an investigation job via RabbitMQ (`aegis.investigation`), processed by an isolated `investigation-worker` container executing a deterministic 12-node LangGraph workflow.

**Strict Read-Only Boundary:** Phase 4 never generates patches/diffs for execution, never modifies Git repositories, never modifies `telemetry_events`, never alters incident status or severity, and never modifies detection rules.

---

## Data Flow & Async Queue Topology (D11)

```text
POST /api/v1/incidents/{id}/investigate (JWT analyst/admin, rate-limited + daily cap)
  │  1. Enforce uq_investigations_active_incident (409 on duplicate active)
  │  2. Commit Investigation(status=QUEUED)
  │  3. Publisher-confirmed publish (mandatory=True)
  ▼
RabbitMQ Exchange: aegis.investigation (direct, durable)
  ├── Queue: aegis.investigation (consumed by investigation-worker, prefetch=1, manual ack after commit)
  ├── Retry Exchange: aegis.investigation.retry -> .retry.5s / .retry.30s / .retry.120s (DLX back to main)
  └── DLQ Exchange: aegis.investigation.dlq -> aegis.investigation.dlq
  ▼
investigation-worker (no published ports, heartbeat healthcheck)
  └── LangGraph StateGraph (phase4-graph-v1, 12 deterministic nodes)
       ├── Reads: PostgreSQL (incidents, incident_events, telemetry_events, metric_buckets, service_dependencies, code_chunks)
       ├── Reads: Qdrant (internal-only http://qdrant:6333, hybrid RAG)
       ├── Reads: Local Git repo (/repos:ro via RestrictedGitRunner, zero write ops)
       ├── Optional LLM: Zero-tool structured JSON call (or deterministic fallback when LLM_ENABLED=false)
       └── Writes: investigations, investigation_hypotheses, investigation_evidence, investigation_tool_audit (append-only)
```

---

## LangGraph Workflow & Typed State (`graph.py`)

`GRAPH_VERSION = "phase4-graph-v1"` uses typed `InvestigationState` and deterministic linear routing with early abort to `persist_results` on cancellation or budget exhaustion:

1. `load_incident` — Loads `Incident` and resolves matching registered `Repository` (by `repository_id` or `primary_service`).
2. `build_context` — Runs `IncidentContextBuilder` (injected `Clock`, capped linked events, deduplicated sanitized stack traces, Phase 3 `get_window()` baseline/before/during/after metrics, correlations, dependency edges).
3. `collect_telemetry_evidence` — Converts context into provenance-hashed `LOG`, `TRACE`, `METRIC`, `STACK_TRACE`, and `SERVICE_DEPENDENCY` records (references only, no raw event duplication).
4. `retrieve_code` — Loads indexed `CodeChunk` rows for `(repository_id, indexed_commit)` and queries `HybridRetriever` (Qdrant + Postgres `'simple'` tsvector). Degrades safely if Qdrant is unreachable.
5. `analyze_stack_traces` — Parses Python tracebacks, applies `path_mappings` + suffix fallback, separates `exception_location` from `probable_causal_location`, records explicit confidence and limitations.
6. `analyze_git` — Inspects recent commits via `RestrictedGitRunner` (D5) and ranks suspicious commits (`is_causal_assertion=False`). Degrades safely if Git is unavailable.
7. `build_dependency_context` — Summarizes incoming/outgoing `ServiceDependency` edges.
8. `generate_hypotheses` — If `LLM_ENABLED=true`, builds a D2 boundary-framed, fail-closed redacted prompt and calls the zero-tool `LLMProvider`. If `LLM_ENABLED=false` or the provider fails, synthesizes a deterministic fallback (`completed_without_llm=True`).
9. `validate_hypotheses` — Deterministic D3 anti-fabrication validation against `ValidationCatalog`.
10. `score_confidence` — Deterministic D4 confidence scoring (`HIGH` / `MEDIUM` / `LOW` / `INSUFFICIENT`), ignoring LLM self-certainty.
11. `assemble_report` — Builds bounded JSON report (`<= 64 KB`), sanitized plain text only.
12. `persist_results` — Idempotently persists `InvestigationEvidence`, `InvestigationHypothesis`, and updates `Investigation` status atomically before RabbitMQ `ack`.

Every node checks `cancel_requested`, `max_graph_steps`, and `wall_clock_timeout_seconds`, and writes an immutable `InvestigationToolAudit` row (metadata sizes & SHA-256 hashes only).

---

## Known Limitations

1. **Whole-file secret exclusion:** Any high-confidence secret match during repository scanning skips the entire file rather than redacting individual lines.
2. **Single hand-built fixture calibration:** Git commit ranking weights and E2E benchmark measurements were calibrated on `.fixtures/demo-shop` (small-sample, 4 commits).
3. **Retained test data:** E2E tests use `e2e-<random>-*` services marked `is_test=True` and never delete rows from `aegis_db`, causing `users`, `incidents`, and `telemetry_events` to accumulate across runs.
4. **Evaluation time growth with registered services:** Phase 3 detection evaluation iterates over registered services in `service_registry` and experiences row-lock contention under concentrated single-service bursts (documented in [phase-3.md](phase-3.md)).
5. **Dashboard UI deferred:** Investigation UI pages (Milestone 11) are explicitly deferred to a separate frontend step.
