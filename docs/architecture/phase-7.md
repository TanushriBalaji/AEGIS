# AEGIS Phase 7 Architecture — GitHub Integration & Guarded Pull Request Publishing

> **Live GitHub Verification Status:** **NOT VERIFIED — requires manual setup and testing by the repository owner.** All automated tests in Phase 7 execute against the in-repo local Fake GitHub Server (`backend/tests/support/fake_github/`). Zero live calls to `github.com` were performed.

## 1. End-to-End Flow

```
Phase 6 Validated Patch (HMAC-SHA256 signed handoff)
  -> POST /api/v1/integrations/github/publications (Eligibility D4 + Repo binding + Rate/Daily cap)
  -> Human Admin Approval (Exact bound-fact verification + Separation of Duties + Dev-Isolation Ack)
  -> RabbitMQ durable exchange `aegis.github` (retry tiers 5s/30s/120s + DLQ)
  -> `github-worker` -> Reconciliation-First Publisher (`app/github/publisher.py`)
     1. Row lock (`SELECT ... FOR UPDATE`), TOCTOU auth & eligibility re-check
     2. Remote base SHA drift check (no rebase / no patch regeneration)
     3. Pure-Python diff application + scope/symlink/binary/SHA-256 verification
     4. Reconcile existing branch/commit/PR on GitHub before any write
     5. Git Database API: blobs -> tree -> single commit (sole parent = base SHA) -> non-force ref -> draft PR
     6. Persist checkpoints (`commit_created`, `branch_created`, `pr_created`), PR mirror & audit event
  -> GitHub Webhooks (`POST /api/v1/integrations/github/webhooks`)
     - Raw body cap + constant-time HMAC-SHA256 BEFORE JSON parse
     - Unique delivery persistence -> RabbitMQ `aegis.github` -> `github-worker`
     - Timestamp-ordered, API-reverified PR / review / check-run mirror sync
```

## 2. Component Responsibilities

| Component | Path | Responsibility |
|---|---|---|
| GitHub App Auth | `backend/app/github/auth.py` | RS256 App JWT (9-min TTL, `-60s` iat), in-memory-only installation token cache, secret-free key errors |
| Restricted HTTP Client | `backend/app/github/client.py` | Typed `httpx` client (`GET`/`POST` only), 403 rate-limit vs permission classification, `retry_transient=False` on non-idempotent ref/PR creates |
| Pure Policy & Lifecycle | `backend/app/github/{lifecycle,branch_policy,eligibility,authorization,pr_body}.py` | Injected-`Clock` transition table, safe branch naming with `publication_key`, D4 eligibility, D5 fact-bound approval & separation of duties, sanitized fixed-template PR body |
| Reconciliation Publisher | `backend/app/github/publisher.py` | Git Database API publishing without working trees or code execution; checkpoints & mid-flight revocation |
| Webhook Processor | `backend/app/github/webhooks.py` | Constant-time HMAC verification, idempotent handlers (`installation`, `installation_repositories`, `pull_request`, `pull_request_review`, `check_run`), API re-verification of `CLOSED`/`MERGED` |
| Audit Writer | `backend/app/github/audit.py` | Metadata-only `github_audit_events` writer with fail-closed secret redaction |
| RabbitMQ Topology | `backend/app/messaging/github_topology.py` | Durable `aegis.github`, `aegis.github.retry.{5s,30s,120s}`, `aegis.github.dlq`, publisher confirms |
| Async Worker | `backend/app/workers/github_worker.py` | Consumes `aegis.github`, manual ack strictly after DB commit, retry tiers & DLQ, graceful shutdown, no published ports, no Docker socket |
| REST APIs | `backend/app/api/github_routes.py`, `backend/app/api/github_webhook_routes.py` | JWT+RBAC management endpoints & HMAC-verified webhook ingestion |

## 3. Database Schema & Migration

Additive Alembic revision `e2a8f4c1b705_add_phase_7_github_publishing_schema.py` adds 9 tables with `ON DELETE RESTRICT` foreign keys, bounded JSONB size checks, and zero token/private-key columns:

1. `github_installations` — connected GitHub App installations (`ACTIVE`, `SUSPENDED`, `REVOKED`).
2. `github_repositories` — immutable `github_repo_id` (unique) mapped to Phase 4–6 `repositories.id`.
3. `github_webhook_deliveries` — unique `delivery_id` deduplication ledger (`RECEIVED`, `PROCESSED`, `IGNORED`, `FAILED`).
4. `github_publications` — publication workflow state, checkpoints, composite FK to `validation_runs (id, proposal_id, patch_version_id)`, partial unique active index `uq_github_publications_active_repo_version` (`NULLS NOT DISTINCT`), unique `(github_repository_id, branch_name)`, and `CHECK (position(publication_key in branch_name) > 0)`.
5. `github_publication_authorizations` — **append-only** (UPDATE/DELETE/TRUNCATE trigger), partial unique decision index `uq_github_pub_auth_one_decision` (`APPROVED`/`REJECTED`), `REVOKED` rows appended.
6. `github_pull_requests` — read-only observation mirror with `CHECK (NOT merged_externally OR state = 'MERGED')`.
7. `github_pull_request_reviews` — mirrored reviews keyed by unique `github_review_id`.
8. `github_check_runs` — mirrored CI checks keyed by unique `github_check_run_id`.
9. `github_audit_events` — **append-only** (UPDATE/DELETE/TRUNCATE trigger) audit log for `USER`, `SYSTEM`, and `WEBHOOK` actors.

## 4. Non-Goals & Strict Boundaries

AEGIS **never** merges pull requests, approves pull requests, modifies branch protection rules, force-pushes refs, executes repository code during publishing, or deploys changes. GitHub PR state is strictly an observation-only mirror.
