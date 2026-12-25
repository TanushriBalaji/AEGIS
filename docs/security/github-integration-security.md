# Phase 7 Security Architecture & Limitations

## 1. Security Controls Implemented & Verified

1. **Zero Persisted Credentials:** GitHub App private keys live only in `.env`/mounted secret files (read via `Settings`, `repr=False`); installation access tokens are cached strictly in memory and refreshed before expiry. Static AST guards confirm zero token/key columns in `app/models/github.py` and zero secret variable names in `logger.*` calls.
2. **Pre-Parse Webhook Authentication:** `POST /api/v1/integrations/github/webhooks` enforces streaming body-size limits (`GITHUB_WEBHOOK_MAX_BODY_BYTES`, default 1 MiB) and constant-time `hmac.compare_digest` over `X-Hub-Signature-256` strictly **before** `json.loads(...)`.
3. **Least-Privilege GitHub Operations:** Static AST guards across `backend/app/github/` confirm only `GET` and `POST` HTTP methods are used; zero `PATCH`/`PUT`/`DELETE` ref mutations, zero `force` flags, zero `/merge` calls, zero PR approval calls, and zero `/protection` calls exist.
4. **No Code Execution or Working Trees:** Publishing operates exclusively over the GitHub Git Database API and pure-Python diff reconstruction with SHA-256 verification against Phase 5/6 artifacts. Symlinks and binary files are rejected fail-closed.
5. **Untrusted Data Sanitization & Leak Prevention:** PR bodies use a fixed template (`app/github/pr_body.py`) that redacts secrets (Phase 2 redactor), strips raw HTML/control chars, neutralizes `@mentions` and `#issue` auto-links, and truncates bounded fields. G7 leak proofs verified runtime-constructed fake secrets (`sk-proj-...`, `ghp_...`, webhook secret, test RSA private key) never appear in PR bodies, commit messages, logs, API responses, `github_audit_events`, or Fake GitHub request logs.
6. **Separation of Duties & TOCTOU Locking:** Publication approvals enforce admin role, non-self-approval, separate Phase 5 reviewer, exact bound-fact matching, and `SELECT ... FOR UPDATE` row locks + mid-flight revocation checks.
7. **Append-Only Auditability:** PostgreSQL triggers reject `UPDATE`, `DELETE`, and `TRUNCATE` on `github_publication_authorizations` and `github_audit_events`.
8. **Network & Container Isolation:** `github-worker` publishes zero host ports and is NOT attached to `aegis_sandbox_control` (zero access to `docker-socket-proxy` or the Docker socket).

## 2. Known Security & Functional Limitations

- **Real GitHub App Integration — NOT VERIFIED:** All automated tests use the local Fake GitHub Server (`backend/tests/support/fake_github/`). Real `github.com` App auth, PR creation, and webhook delivery require manual verification by the repository owner.
- **Development-Only Sandbox Isolation:** Local Docker Desktop lacks gVisor/AppArmor; patches validated under `docker_hardened_dev` produce `VERIFIED_WITH_WARNINGS` and require explicit `PUBLISH_ALLOW_WARNINGS=true` plus admin `dev_isolation_acknowledged=true`.
- **No Workspace-Based Multi-Tenancy:** Access control is role-based (`analyst`/`admin`) plus active repository mapping; organization/workspace-scoped tenant isolation is not implemented.
- **No GitHub Checks Publishing:** AEGIS observes external CI `check_run` webhooks read-only and does not publish Check Runs back to GitHub.
- **No Automatic PR Merge or Approval:** By design, AEGIS opens draft PRs for human review only and never merges or approves PRs.
- **Observation-Only PR Mirror:** `github_pull_requests`, `github_pull_request_reviews`, and `github_check_runs` are passive mirrors synced from webhooks/read APIs; one `APPROVED_RECORDED` review never implies branch-protection satisfaction.
- **In-Memory Rate Limiter:** `publish_rate_limiter` is process-local (consistent with Phases 2–6); multi-replica deployments would require shared Redis/DB rate limiting.
- **No Phase 7 Dashboard UI:** Frontend UI for GitHub installations, publications, approvals, and PR mirrors is intentionally deferred to a subsequent dashboard milestone.
- **Retained `is_test` Rows:** Integration/E2E tests intentionally retain `e2e-<random>` rows in `aegis_test` (and `aegis_db` for Phase 3–6 E2E) to respect append-only audit triggers.
