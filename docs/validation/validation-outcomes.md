# Phase 6 Validation Outcomes & Decision Rules

All test classifications, security finding comparisons, and final validation outcomes are **100% deterministic** pure functions with an injected `Clock` (`result_classifier.py`, `findings.py`, `decision_engine.py`). No LLM is ever consulted.

## 1. Test Classification (D7)

### Baseline Regression Test (Original Code)
- `EXPECTED_FAILURE`: Test failed with an error type/message consistent with the regression test artifact's recorded `expected_result`. **Only this classification proves the test reproduces the defect.**
- `DEFECT_NOT_REPRODUCED`: Test passed on unpatched code (cannot validate a fix).
- `UNEXPECTED_FAILURE`: Test failed for an unrelated reason (e.g., `ImportError`, `SyntaxError`, wrong exception).
- `TEST_ENVIRONMENT_FAILURE`: Collection error, fixture error, missing JUnit XML, or OOM kill.
- `TIMEOUT` / `CRASH`: Exceeded timeout or killed by signal.

### Patched Regression Test (Patched Code)
- `PASSES`: Exit code `0`, `>= 1` test collected, `0` failures/errors.
- `STILL_FAILS`: Test still fails on patched code.
- `TEST_ENVIRONMENT_FAILURE` / `TIMEOUT` / `CRASH`.

### Full Suite (Baseline vs Patched)
- `NO_BASELINE_TESTS`: Baseline collected `0` tests (e.g. `demo-shop` has no `tests/` directory). Never treated as a passing full suite; reported explicitly.
- Per-test diff flags any previously passing baseline test that fails/errors on patched code as a **new regression**. Pre-existing baseline failures are **not** blamed on the patch.

## 2. Security Finding Comparison (D8)
- `NEW`: Fingerprint present on patched tree and absent on baseline tree.
- `EXISTING`: Fingerprint present on both baseline and patched trees (not blamed on the patch).
- `RESOLVED`: Fingerprint present on baseline tree and absent on patched tree.

## 3. Deterministic Decision Precedence (D9)

Evaluated top-to-bottom in `evaluate_validation_decision()`:

| Priority | Condition | Outcome |
|---|---|---|
| 1 | `cancelled == True` | `CANCELLED` |
| 2 | Handoff invalid, inspect verification failed, patch hash mismatch, or scope violation | `BLOCKED` |
| 3 | Any `NEW` secret finding (Gitleaks) or `NEW` `HIGH`/`CRITICAL` security finding (Semgrep/Trivy) | `BLOCKED` |
| 4 | Infrastructure error (`SandboxRuntimeError`, proxy outage, worker crash), scanner crash/missing output, required check skipped, or scanner DB age `> 30` days | `ENVIRONMENT_FAILURE` |
| 5 | `BASELINE_REGRESSION == DEFECT_NOT_REPRODUCED` | `INCONCLUSIVE` |
| 6 | `BASELINE_REGRESSION` in (`UNEXPECTED_FAILURE`, `TEST_ENVIRONMENT_FAILURE`, `TIMEOUT`, `CRASH`) | `INCONCLUSIVE` |
| 7 | `PATCHED_REGRESSION != PASSES` (`STILL_FAILS`, `TIMEOUT`, `CRASH`) or any new full-suite regression | `FAILED` |
| 8 | All checks passed, **and** `development_only_isolation == True` (e.g. `docker_hardened_dev` without gVisor), or `NEW` `LOW`/`MEDIUM` findings, or `NO_BASELINE_TESTS`, or scanner DB age `> 7` days | `VERIFIED_WITH_WARNINGS` |
| 9 | All checks passed with full gVisor isolation (`development_only_isolation == False`), zero new findings, fresh scanner DB, and passing full suite | `VERIFIED` |

**Key invariants:**
- Infrastructure failures **never** become patch `FAILED` or `VERIFIED`; they always end as `ENVIRONMENT_FAILURE`.
- Under `docker_hardened_dev` (no gVisor), no run can ever produce plain `VERIFIED` — the maximum outcome is `VERIFIED_WITH_WARNINGS`.
- `validation_runs.outcome` is immutable once non-NULL (enforced by PostgreSQL trigger `trg_validation_runs_outcome_immutable`).

## 4. Signed, Read-Only Phase 7 Handoff

`GET /api/v1/validations/{id}/handoff` (`handoff_phase7.py`) is issued **only** for `VERIFIED` or `VERIFIED_WITH_WARNINGS` runs (`409` otherwise). It is HMAC-SHA256 signed with `REMEDIATION_HANDOFF_SIGNING_KEY`, carries `read_only=true` and `authorizes_merge_or_deploy=false`, includes `isolation_mode`, `development_only_isolation`, `validated_patch_sha256`, `report_sha256`, findings summary, `executed_scanners`, `skipped_scanners`, and `required_approvals` (`["HUMAN_DEV_ISOLATION_ACK", "HUMAN_PR_APPROVAL"]` whenever `development_only_isolation=true`).
