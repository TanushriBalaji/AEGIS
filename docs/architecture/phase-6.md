# AEGIS Phase 6 — Sandbox Execution & Patch Validation Architecture

## Overview

Phase 6 validates human-accepted Phase 5 remediation proposals by executing untrusted generated code and regression tests inside disposable, locked-down Docker containers with **zero network access** and **zero host bind mounts**.

```
Signed Phase 5 Handoff (HMAC-SHA256)
  -> POST /api/v1/remediation-proposals/{id}/validate (202, JWT only, backend has NO Docker access)
  -> RabbitMQ (aegis.validation, publisher confirms, retry tiers 5s/30s/120s, DLQ)
  -> sandbox-worker (typed validation state machine)
     1. PACKAGE_VERIFICATION   : Independent HMAC + DB + acceptance + separation-of-duties + scope check
     2. SANDBOX_PROVISIONING   : git archive <base_commit> (read-only runner) + manifest SHA-256
     3. BASELINE_TESTING       : Regression test on ORIGINAL tree (expect EXPECTED_FAILURE)
     4. PATCH_APPLICATION      : Pure-Python in-memory patch apply + independent SHA-256 verification
     5. REGRESSION_TESTING     : Regression test on PATCHED tree (expect PASSES)
     6. FULL_TESTING           : Existing test suite baseline vs patched (or NO_BASELINE_TESTS)
     7. SECURITY_SCANNING      : Offline Semgrep + Gitleaks + Trivy (baseline vs patched; pip-audit skipped)
     8. RESULT_ANALYSIS        : Deterministic D9 decision engine (injected Clock, no LLM) + report SHA-256
     9. CLEANUP                : Guaranteed container/volume removal + periodic reconciler
  -> Signed, read-only Phase 7 Handoff (GET /api/v1/validations/{id}/handoff)
```

## Security & Trust Boundaries

1. **Docker Socket Isolation:** Only `docker-socket-proxy` (`tecnativa/docker-socket-proxy:0.3.0`) mounts `/var/run/docker.sock:ro` and listens exclusively on the internal `aegis_sandbox_control` network (no published ports). Only `sandbox-worker` joins `aegis_sandbox_control`. The `backend` API, all other workers, and all sandboxes have zero Docker access.
2. **Single Creation Point + Fail-Closed Inspect:** `backend/app/sandbox/container_runtime.py` is the **only** module under `backend/app/` permitted to import the `docker` SDK (enforced by static AST test), and `_create_locked_container()` is the single container creation function. Every created container (including staging helpers) is immediately inspected via `verify_container_inspect()` and destroyed fail-closed on any deviation.
3. **No Working-Tree Access & No Host Bind Mounts:** Source comes solely from `git archive <base_commit>` via `RestrictedGitRunner.archive_commit_tar()` (blocking `--remote`, `--output`, `-o`, `--exec`). Files enter/exit sandboxes strictly through Docker archive tar streams validated by `tar_validator.py` and per-execution labelled volumes (`aegis.sandbox=1`). Registered repositories under `/repos` are mounted read-only and verified byte-identical before and after runs.
4. **Offline Execution & Pinned Images:**
   - `aegis-sandbox-python-demo-shop:1.0.0` (253 MB) — prebuilt Python 3.12 runtime with `pytest` and fixture dependencies baked in.
   - `aegis-sandbox-scanner:1.0.0` (2.88 GB) — offline Semgrep `1.116.0`, Gitleaks `8.24.2`, Trivy `0.77.0` + vendored vulnerability database downloaded at image build time.
   - All sandbox containers run with `network_mode=none`.
5. **Immutable Persistence (Alembic `c9d4e2a7f318`):** 8 additive tables (`validation_runs`, `sandbox_executions`, `test_executions`, `test_case_results`, `security_findings`, `sandbox_audit_events`, `validation_reports`, `execution_lifecycle_history`) with `RESTRICT` FKs, bounded JSONB/text byte checks, partial unique index `uq_validation_runs_active_proposal_version` (`NULLS NOT DISTINCT`), `retry_of_run_id` self-FK (retry always creates a new run), 12 append-only triggers across 6 tables, and `trg_validation_runs_outcome_immutable` preventing mutation of `validation_runs.outcome` once set.

## Known Limitations

- **Development-only isolation (`docker_hardened_dev`):** Docker Desktop WSL2 lacks gVisor (`runsc`) and AppArmor; all runs are flagged `development_only_isolation=true`, capped at `VERIFIED_WITH_WARNINGS`, and require `HUMAN_DEV_ISOLATION_ACK` in the Phase 7 handoff (`AEGIS_SANDBOX_REQUIRE_GVISOR=true` refuses execution without `runsc`).
- **No runtime network -> prebuilt images per repository:** Dependencies cannot be installed inside sandboxes; each target repository requires a pinned profile image recipe under `infrastructure/sandbox/`.
- **Python only:** Only Python 3.12 repositories and `pytest` are supported in Phase 6.
- **Profile D not implemented:** Service-integration testing with network access (Profile D) is designed but intentionally unimplemented in Phase 6.
- **`pip-audit` not run offline:** `pip-audit` requires network access to OSV/PyPI; it is explicitly recorded under `skipped_scanners: {"pip-audit": "not run (requires network)"}` and dependency CVE coverage comes solely from Trivy's vendored offline DB.
- **Scanner DB freshness:** Trivy DB age > 7 days emits a warning; > 30 days ends `ENVIRONMENT_FAILURE`. Refreshing requires rebuilding the pinned scanner image.
- **Scripted patches only:** All Phase 6 validation and E2E tests ran with scripted patches (no live LLM calls).
- **Retained test data:** Live E2E runs retain `is_test=true` rows in `aegis_db` (never deleted automatically).
- **Unsigned/unscanned sandbox images:** Local sandbox images are pinned by tag but not cosign-signed or externally scanned in CI.
- **OneDrive workspace risk:** Host workspace under OneDrive can experience file locks or corruption during host restarts; keep `git config gc.auto 0`.
