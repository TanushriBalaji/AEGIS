# Phase 7 Guarded Publication Workflow & Failure Recovery

> **Live GitHub Status:** **NOT VERIFIED — requires manual setup and testing by the repository owner.** Automated verification uses only the local Fake GitHub Server.

## 1. Publication Lifecycle

`DRAFT` -> `ELIGIBILITY_CHECK` -> `AWAITING_APPROVAL` -> `APPROVED` -> `PUBLISHING` -> `PUBLISHED`

Terminal non-published states: `BLOCKED`, `REJECTED`, `REVOKED`, `EXPIRED`, `CANCELLED`, `CONFLICT`, `FAILED`. All transitions are validated by the pure state machine in `backend/app/github/lifecycle.py`.

## 2. Eligibility & Fact-Bound Authorization

- **Eligibility (`app/github/eligibility.py`):** Re-verifies active installation and repository, Phase 6 HMAC-signed handoff (`verify_phase7_handoff`), report SHA-256 (`verify_report_hash`), patch SHA-256 and base commit consistency across proposal/version/run/handoff, `plan.allowed_files` scope, validation age (`<= PUBLISH_MAX_VALIDATION_AGE_HOURS`), single active publication per `(repository, patch_version)`, and remote base branch head SHA.
- **VERIFIED_WITH_WARNINGS & Development-Only Isolation:** When validation ran under `docker_hardened_dev` (no gVisor) and produced `VERIFIED_WITH_WARNINGS`:
  - `PUBLISH_ALLOW_WARNINGS=true` is required.
  - The approving `admin` must explicitly submit `dev_isolation_acknowledged: true`.
  - The PR body prominently displays the **Development-Only Isolation Notice** and **Mandatory No-Merge Notice**.
- **Separation of Duties (`app/github/authorization.py`):** Approver must be `admin`, cannot be the proposal requester, cannot be the publication requester, and (when `PUBLISH_REQUIRE_SEPARATE_PHASE5_REVIEWER=true`) cannot be the Phase 5 sandbox-acceptance reviewer.
- **Exact Fact Binding:** Approval submits and verifies all 7 bound facts (`github_repo_id`, `base_commit_sha`, `patch_version_id`, `patch_sha256`, `validation_run_id`, `report_sha256`, `validation_outcome`). Any mismatch returns `409 BOUND_FACT_MISMATCH`.
- **Expiry & Revocation:** Every `APPROVED` row has an explicit `expires_at` (`PUBLISH_AUTHORIZATION_TTL_HOURS`). Revocation appends an immutable `REVOKED` row; mid-flight fresh DB checks halt publishing before Git writes, before ref creation, and before PR creation.

## 3. Git Database API & Reconciliation-First Idempotency

`app/github/publisher.py` never clones repositories or executes code:
1. Fetches base commit/tree and base file contents at exact `base_commit_sha`; rejects symlinks (`SYMLINK_REJECTED`), binary/non-UTF-8 files (`BINARY_FILE_REJECTED`), and out-of-scope files (`OUT_OF_SCOPE_FILE`).
2. Applies `unified_diff` in memory via Phase 5 `parse_unified_diff` + `reapply_parsed_diff` and verifies every patched file's SHA-256 against `PatchArtifact.sha256`.
3. **Reconciles before writing:**
   - `GET /git/ref/heads/{branch_name}`: if branch exists with the expected sole parent & exact patched file hashes, persists `commit_created=True`, `branch_created=True` and resumes at the PR step; if it points to a different commit, transitions to `CONFLICT` and never overwrites or force-pushes.
   - `GET /pulls?state=all&head={owner}:{branch_name}`: if a PR already exists, reuses it and never creates a duplicate.
4. `POST /git/refs` and `POST /pulls` use `retry_transient=False` so `504`/timeouts after mutation trigger worker retry + reconciliation rather than blind duplicate writes.

## 4. Webhook Verification & RabbitMQ Failure Recovery

- **Ingestion (`POST /api/v1/integrations/github/webhooks`):** Enforces `application/json`, required headers, streaming body-size cap (`413`), and constant-time HMAC-SHA256 (`401`) **before** `json.loads`.
- **Transactional Outbox Safety:** Flushes `GitHubWebhookDelivery` (catching duplicates -> `200 {"status":"duplicate"}`), publishes to durable `aegis.github` with publisher confirms **before** `db.commit()`, and rolls back on RabbitMQ failure (`503`) so redelivery with the same `delivery_id` is never silently dropped.
- **Worker Recovery (`github-worker`):** Manual ack strictly after DB commit; transient errors route through durable retry tiers (`5s`, `30s`, `120s`); malformed/exhausted messages route to `aegis.github.dlq`; worker crash/SIGKILL redeliveries are idempotent no-ops once committed.
- **Ordering & API Re-Verification:** Stale events (`updated_at < github_updated_at`, older `submitted_at`, or `completed -> in_progress` check regressions) are ignored. Sensitive `CLOSED`/`MERGED` PR webhook claims are re-verified via `GET /repos/{owner}/{repo}/pulls/{pr_number}` before updating `github_pull_requests`.
