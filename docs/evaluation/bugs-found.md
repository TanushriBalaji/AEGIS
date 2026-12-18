# Bugs Found & Fixed (Phases 3–4) and Known Limitations

## Bugs Found and Fixed

| Phase / Milestone | Area | Bug Observed | Root Cause & Fix |
|---|---|---|---|
| Phase 3 / M1 | E2E rule teardown (`test_phase3_detection_e2e.py`) | Cloned `e2e.*` detection rules remained enabled if an early wait timed out | Moved rule-disable cleanup into an outer `try/finally` block so cloned rules are always disabled on failure. |
| Phase 3 / M1 | RabbitMQ CPU spin (`docker-compose.yml`) | RabbitMQ consumed 357–428% CPU at idle | Healthcheck ran `rabbitmq-diagnostics ping` every `5s` (spawning an Erlang VM each time). Changed interval to `30s`, dropping CPU to `~2.7%`. |
| Phase 3 / M1 | Worker AMQP frame logging (`logging.py`) | DEBUG-level `aio_pika`/`aiormq`/`pamqp` logs slowed telemetry draining | Set `aio_pika`, `aiormq`, and `pamqp` loggers to `WARNING`. |
| Phase 4 / M1 | SQLite unit tests (`connection.py`) | `create_engine(..., pool_size=..., max_overflow=...)` failed on SQLite | Guarded pool kwargs with `if not settings.database_url.startswith("sqlite"):`. |
| Phase 4 / M1 | Qdrant healthcheck (`docker-compose.yml`) | `CMD-SHELL` `/dev/tcp` failed in `qdrant/qdrant:v1.20.3` | `/bin/sh` is `dash` (no `/dev/tcp`). Switched healthcheck to `["CMD", "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/6333 ..."]`. |
| Phase 4 / M1 | OpenAI key redaction performance (`redaction.py`) | Lookbehind `(?<![A-Za-z0-9_-])sk-` disabled Python `re` literal prefix fast-skip (`2.5s` on ReDoS test) | Rewrote with `\b` + possessive quantifier `{20,255}+` → `~0.001s` linear time. |
| Phase 4 / M3 | Empty `__init__.py` re-indexing (`indexer.py`) | Empty files counted as `files_indexed=1` on idempotent re-index | Added early skip when both previous and new chunk lists are empty (`files_skipped += 1`). |
| Phase 4 / M5 | Git root commit ranking (`git_analyzer.py`) | Initial/root commit (`c731959`) scored `0.87`, nearly tying bug commit (`b764118`, `0.88`) | Added `--name-status` + `%P` parent check; penalized root (`-0.20`) and add-only overlap (`-0.15`), establishing a `0.36` margin (`>= 0.25`). |
| Phase 4 / M8 | Handoff citation filtering (`investigation_routes.py`) | `/handoff` copied `code_references` / `commit_hashes` directly from hypothesis row | Hardened `/handoff` to intersect files and commits strictly against validated `InvestigationEvidence` rows. |
| Phase 4 / M9 | Deterministic no-LLM fallback (`graph.py`) | Fallback cited only `probable_causal_location` (`app/store.py`), omitting `exception_location` (`app/pricing.py`) | Updated fallback to cite both `exception_location` and `probable_causal_location` (deduplicated, mapped & validated chunks only). |
| Phase 4 / M9 | Defense-in-depth evidence redaction (`evidence.py`) | Raw unredacted text passed directly to `EvidenceBuilder` was not re-redacted before storage | Added `RegexRedactor` inside `EvidenceBuilder.add(...)` before hashing and persisting explanations/excerpts. |

---

## Known Limitations

1. **Whole-file secret skipping:** During repository indexing, any file matching a high-confidence secret pattern is skipped in its entirety rather than having individual lines redacted.
2. **Single hand-built fixture calibration:** Git suspicious-commit weights and Phase 4 E2E evaluation numbers were calibrated and measured on a single hand-built fixture repository (`.fixtures/demo-shop`, 4 commits) and have not been benchmarked on diverse production repositories.
3. **Retained test data in `aegis_db`:** E2E tests use `e2e-<random>-*` services marked `is_test=True` and never delete rows, so `users`, `incidents`, `telemetry_events`, and `investigations` accumulate across E2E runs.
4. **Evaluation time growing with registered services:** Phase 3 detection evaluation scales with the number of registered services in `service_registry` and can experience `service_registry` row-lock contention under concentrated single-service ingestion bursts (see [docs/architecture/phase-3.md](../architecture/phase-3.md)).
5. **Dashboard UI deferred (Milestone 11):** Investigation UI pages are intentionally deferred to a separate frontend step.
