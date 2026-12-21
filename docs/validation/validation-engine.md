# Phase 6 Validation Engine

## State Machine Design

Phase 6 uses a **plain deterministic typed state machine** (`backend/app/sandbox/orchestrator.py`) rather than LangGraph because Phase 6 has zero LLM calls, no cyclic agentic retries, and strict linear stage progression with explicit cancellation and cleanup invariants:

1. **`REQUESTED` -> `PACKAGE_VERIFICATION`:** Independently verifies the Phase 5 signed handoff (`handoff_verifier.py`): HMAC-SHA256 signature, canonical `payload_sha256`, DB row matching (`proposal_id`, `patch_version_id`, `repository_id`), `ProposalStatus.VALIDATED_FOR_SANDBOX`, human `ACCEPT_FOR_SANDBOX` review with separation of duties (`reviewer_id != requested_by`), base commit match, artifact byte/path limits, and plan scope coverage. Any failure ends `BLOCKED` with **zero** containers created.
2. **`SANDBOX_PROVISIONING`:** Extracts the exact base commit tree via `RestrictedGitRunner.archive_commit_tar()` (`git archive <commit>`, blocking `--remote`, `--output`, `-o`, `--exec`), validates the tar stream via `tar_validator.py` (no `.git`, no `.env`, no symlinks/traversal), and computes `checkout_manifest_sha256`.
3. **`BASELINE_TESTING`:** Runs the generated regression test against the **original** tree inside a locked sandbox (`pytest -c /dev/null -o addopts= -q -p no:cacheprovider --junitxml=/aegis-out/artifacts/junit.xml`). Passing `-c /dev/null -o addopts=` neutralizes hostile repository `pytest.ini`/`pyproject.toml`/`setup.cfg` options. Parses JUnit XML from the validated output archive with an XXE guard (never trusts stdout).
4. **`PATCH_APPLICATION`:** Applies the Phase 5 unified diff in memory via the pure-Python Phase 5 diff engine (`checkout_and_patch.py`), independently recomputes SHA-256 digests of every patched file, and blocks if any hash disagrees with Phase 5's persisted `PatchArtifact` hashes.
5. **`REGRESSION_TESTING`:** Runs the regression test on the **patched** tree (`PASSES` required for verification).
6. **`FULL_TESTING`:** Runs the repository's existing test suite on baseline and patched trees for per-test comparison. When the baseline repository collects zero tests (e.g. `demo-shop`), both runs are recorded as `NO_BASELINE_TESTS` — never treated as a passing suite, and stated explicitly in the report so the regression test is clearly the only test signal.
7. **`SECURITY_SCANNING`:** Runs `aegis-sandbox-scanner:1.0.0` offline (`network_mode=none`, `read_only=true`) against both baseline and patched trees:
   - **Executed:** Semgrep `1.116.0`, Gitleaks `8.24.2`, Trivy `0.77.0` (`fs --scanners vuln,misconfig --offline-scan`).
   - **Skipped:** `pip-audit` is **not run** because it requires network access; it is recorded in `skipped_scanners: {"pip-audit": "not run (requires network)"}` so it can never appear as passed. Dependency CVE coverage comes solely from Trivy's vendored offline DB.
   - **Freshness rule:** Trivy DB age `> 7` days adds a warning; `> 30` days fails the run with `ENVIRONMENT_FAILURE`.
   - Every finding is passed through the Phase 2 `RegexRedactor` + secret masker before normalization and `NEW / EXISTING / RESOLVED` comparison.
8. **`RESULT_ANALYSIS` & `CLEANUP`:** Evaluates the pure D9 decision engine (injected `Clock`), builds the immutable bounded `ValidationReport` with `report_sha256`, transitions to terminal status, and destroys all containers/volumes.

## Worker, Queue, Redelivery & Reconciler

- **RabbitMQ Topology (`validation_topology.py`):** Durable `aegis.validation` exchange/queue, publisher confirms, retry tiers `5s / 30s / 120s`, and `aegis.validation.dlq`. Messages are manually acked **only after DB commit**.
- **In-Flight Redelivery Guard (`sandbox_worker.py`):** Tracks `_IN_FLIGHT_RUN_IDS` in-process so a RabbitMQ reconnect redelivery for a run still actively executing in the same worker is ignored (`in_flight_noop`) instead of clobbering the live thread. After a genuine worker crash/restart, `_IN_FLIGHT_RUN_IDS` is empty and redelivery cleanly sweeps orphaned resources and marks the interrupted run `FAILED / ENVIRONMENT_FAILURE (WorkerInterrupted)`.
- **Periodic Reconciler (`reconciler.py`):** Sweeps **only** containers and volumes carrying `aegis.sandbox=1` (never unlabelled resources). Expired resources (`aegis.expires_at < now`) are **always** swept regardless of `aegis.db_scope`; unexpired resources are only matched against runs belonging to the worker's own `aegis.db_scope`. Active runs past `expires_at` are marked `FAILED / ENVIRONMENT_FAILURE (WorkerCrashOrExpiredError)`.
- **Retry Semantics:** Retrying (`POST /api/v1/validations/{id}/retry`, admin only) always creates a brand-new `ValidationRun` linked via `retry_of_run_id` and never mutates prior append-only results or outcomes.
