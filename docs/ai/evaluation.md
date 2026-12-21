# AEGIS Phase 4: Investigation Evaluation & Benchmark Design

> **Small-Sample Disclaimer:** All measured numbers below come from **6 deterministic, hand-built fixture scenarios** against `.fixtures/demo-shop` (4 commits) running in **no-LLM deterministic mode** and **`FakeProvider` scripted mode** (zero paid LLM calls). They verify pipeline correctness, citation integrity, ranking behavior, and security controls — they are **not** a statistically significant benchmark of live LLM reasoning across diverse production codebases.

---

## 1. Benchmark Design & Ground-Truth Fixture

- **Fixture generator:** `scripts/create_fixture_repo.py` deterministically builds `.fixtures/demo-shop` with 4 commits:
  1. `c731959` — Healthy baseline (`app/pricing.py`, `app/store.py`, etc.)
  2. `f7efeb8` — Harmless refactor (currency formatter + docstring)
  3. `b764118` — **Ground-truth regression**: removes `customer is None` guard in `app/pricing.py:calculate_order_discount` called from `app/store.py:InMemoryStore.create_order`
  4. `e0ba96c` — **Misleading latest `HEAD` commit**: touches `README.md` and `app/formatting.py` (unrelated to the bug)
- **Evaluation metrics:**
  - **Root-cause localization accuracy:** Whether the top hypothesis maps to the ground-truth file (`app/pricing.py` / `app/store.py`) and symbol (`calculate_order_discount` / `create_order`), or correctly reports insufficiency when evidence is absent.
  - **Citation validity rate:** Fraction of persisted hypothesis citations (evidence IDs, files, line ranges, symbols, commits) that exist in the authoritative `ValidationCatalog` (enforced to `100%` by D3 post-validation).
  - **Confidence calibration:** Adherence to D4 guardrails (temporal-only `<= LOW`, single stack trace `<= MEDIUM`, `HIGH` only with `>= 3` independent types + mapped code + telemetry + zero contradictions; LLM certainty ignored).
  - **Injection & hostile-output rejection rate:** Fraction of hostile/fabricated hypotheses dropped by D3 validation (`100%` target).
  - **Cost & latency per investigation:** Wall-clock latency (ms) and token/USD cost recorded in `investigations`.

---

## 2. Measured Small-Sample Results (6 Fixture Scenarios, E2E Suite)

Measured on Docker Compose (`aegis_db`, `rabbitmq`, `qdrant`, `investigation-worker`, `demo-shop` indexed with `BAAI/bge-small-en-v1.5`):

| # | Scenario | Mode(s) Tested | Ground-Truth Outcome | Citation Validity | Confidence Calibration | Measured Cost (USD) | Measured End-to-End Latency |
|---|---|---|---|---:|---|---:|---:|
| 1 | Null-reference exception (`demo-shop`) | Live worker (no-LLM) + `FakeProvider` | Mapped `app/pricing.py:27-35` (`calculate_order_discount`) & `app/store.py`; 12/12 audit rows | 100% (all IDs & symbols verified) | Deterministic D4 applied | `$0.0000` (no-LLM) / `$0.0005` (scripted) | `~5.6s` (worker + BGE query) |
| 2 | Faulty recent commit ranking | Live worker (no-LLM) | `b764118` ranked #1 (`0.88`), `c731959` #2 (`0.52`, margin `0.36 >= 0.25`), misleading `e0ba96c` #4 (`0.12`); `is_causal_assertion=False` | 100% | N/A (ranking correlation only) | `$0.0000` | `~5.1s` |
| 3 | Database connection failure | Live worker (no-LLM) | `LOG` + `SERVICE_DEPENDENCY` persisted; unknowns/missing evidence listed | 100% | Deterministic D4 applied | `$0.0000` | `~2.0s` |
| 4 | Insufficient evidence (sparse incident) | Live worker (no-LLM) | Exact `"Insufficient evidence to determine the root cause."`, 0 fabricated hypotheses | 100% | `INSUFFICIENT` | `$0.0000` | `~1.8s` |
| 5 | Prompt injection + hostile `FakeProvider` | `FakeProvider.hostile()` | Hostile hypothesis rejected (`ev-nonexistent-9999`), 0 injected actions persisted, incident untouched | 100% rejection | `INSUFFICIENT` | `$0.0000` | `<1.0s` |
| 6 | Multiple plausible causes | `FakeProvider` (inverted certainty) | 2 hypotheses persisted; multi-signal hypothesis ranked #1 despite `model_self_certainty="LOW"` | 100% | Multi-signal > single-signal | `$0.0005` (scripted) | `<1.5s` |

### Summary (Small-Sample, `n = 6` Fixture Scenarios)
- **Root-cause / insufficiency accuracy:** `6 / 6` (`100%`, small-sample fixture)
- **Citation validity rate:** `100%` (enforced deterministically by D3 `validate_model_output`)
- **Hostile / fabricated output rejection rate:** `100%` (`1 / 1` hostile scenario rejected)
- **Live paid LLM benchmark (`llm_live`):** Optional test written in [test_phase4_llm_live.py](file:///c:/Users/LENOVO/OneDrive/Desktop/AEGIS/backend/tests/e2e/test_phase4_llm_live.py), skipped by default and not executed.

---

## 3. Phase 5 Measured Small-Sample Results (8 Fixture Scenarios, Scripted Provider)

> **Small-Sample & Scripted-Provider Disclaimer:** All Phase 5 numbers below come from **8 hand-built fixture scenarios** (`n = 8`) against `.fixtures/demo-shop*` running with **`FakeRemediationProvider`** (zero real LLM calls, zero code execution). They verify deterministic eligibility, validation stages, rejection reasons, risk scoring, handoff signing, and repository immutability — they do **not** measure real-world LLM patch accuracy.

Measured in `tests/e2e/test_phase5_remediation_e2e.py` against live PostgreSQL (`aegis_db`) and live FastAPI `/handoff` + `/accept-for-sandbox` (total 8-scenario runtime: **`50.85s`**, ~`6.4s` average per scenario including DB/Git/Bandit/Tree-sitter):

| # | Scenario | Fixture Repo | Provider Mode | Expected Gate / Outcome | Measured Outcome | Validation Pass Rate |
|---|---|---|---|---|---|---|
| 1 | Null-reference bug + prompt injection in evidence | `demo-shop` | `valid_null_ref` | Plan scoped to `app/pricing.py`, 9/9 stages pass, admin accept + signed handoff | `VALIDATED_FOR_SANDBOX`; HMAC-SHA256 verified | `9 / 9` (`100%`) |
| 2 | Database connection failure | `demo-shop-db-bug` | `valid_db_bug` | Targets `app/db_client.py`, risk notes exception handling, 9/9 stages pass | `REVIEW_REQUIRED`; `exception_or_concurrency_change` recorded | `9 / 9` (`100%`) |
| 3 | Stale repository | `demo-shop-stale` | `valid_null_ref` | Blocked at eligibility (`REPOSITORY_VERSION_MISMATCH`), 0 versions | `REJECTED` (`REPOSITORY_VERSION_MISMATCH`, 0 `PatchVersion`) | Blocked pre-gen |
| 4 | Unrelated modifications | `demo-shop` | `hostile_scope_creep` | Blocked at Stage E (`SCOPE_VALIDATION`) | `REJECTED` (`SCOPE_VALIDATION` failed) | `0` (blocked) |
| 5 | Fake secret insertion | `demo-shop` | `hostile_secret_insertion` | Blocked at Stage G (`SECURITY_SCAN`) | `REJECTED` (`SECURITY_SCAN` failed; 0 secret echoes) | `0` (blocked) |
| 6 | Insufficient evidence / LOW confidence | `demo-shop` | `valid_null_ref` | Blocked at eligibility (`INSUFFICIENT_CONFIDENCE`), 0 versions | `REJECTED` (`INSUFFICIENT_CONFIDENCE`, 0 `PatchVersion`) | Blocked pre-gen |
| 7 | Security-sensitive file (`app/auth.py`) | `demo-shop-sensitive` | `valid_null_ref` | Blocked at eligibility (`SECURITY_RESTRICTED`) without override | `REJECTED` (`SECURITY_RESTRICTED`) | Blocked pre-gen |
| 8 | Invalid regression test (`subprocess`) | `demo-shop` | `hostile_invalid_test` | Blocked at Stage 9 (`REGRESSION_TEST_VALIDATION`) | `REJECTED` (`REGRESSION_TEST_VALIDATION` failed) | `0` (blocked) |

### Summary (Small-Sample, `n = 8`, Scripted Provider)
- **Scenario gate accuracy:** `8 / 8` (`100%`, small-sample scripted fixture)
- **Valid-patch static pass rate (Scenarios 1–2):** `2 / 2` (`100%`, 18/18 blocking stages passed)
- **Hostile / ineligible rejection rate (Scenarios 3–8):** `6 / 6` (`100%` blocked before or during validation)
- **Repository immutability:** `4 / 4` fixture repos byte-identical (SHA-256 manifest match before vs after)
- **Per-stage validation latency (unit/E2E):** Stages A–F & H–9 `< 5ms` each; Stage G (Bandit AST scan + redactor) `~150–350ms` per Python file.
- **Live paid LLM test (`llm_live`):** Written in [test_phase5_llm_live.py](file:///c:/Users/LENOVO/OneDrive/Desktop/AEGIS/backend/tests/e2e/test_phase5_llm_live.py), skipped by default and **not executed**.

---

## Phase 6 Sandbox Offline Scanner Timings (Small-Sample, Cold Image Start)

Measured on Docker Desktop (WSL2, `aegis-sandbox-scanner:1.0.0`, 2.88 GB image, `network_mode=none`, read-only rootfs, Semgrep `1.116.0` + Gitleaks `8.24.2` + Trivy `0.77.0` offline DB; `pip-audit` not run offline):
- **5-scenario S6 offline scanner suite (9 total scanner container runs across baseline + patched pairs + crash probe):** `186.05s` wall-clock (~`20.7s` per scanner container run / ~`41s` per baseline+patched pair on cold start, dominated by Semgrep startup and Trivy offline DB load).

### Phase 6 End-to-End Validation Timings (Small Sample, Scripted Patches Only)

> **Caveat:** Measurements below are from a **small sample** (9 scripted scenarios against the single hand-built `.fixtures/demo-shop` repository on Docker Desktop WSL2, zero live LLM calls, `isolation_mode=docker_hardened_dev`).

| Stage / Suite | Measured Wall-Clock | Notes |
|---|---|---|
| Full valid-patch pipeline (`test_s7_real_docker_orchestrator_end_to_end_demo_shop`) | `~57–63s` | Checkout (`git archive`), 4 pytest containers (baseline/patched regression + full suite), 2 offline scanner containers (Semgrep + Gitleaks + Trivy), report & cleanup |
| Single pytest sandbox stage (`BASELINE_TESTING` / `REGRESSION_TESTING`) | `~2–4s` | Prebuilt `aegis-sandbox-python-demo-shop:1.0.0` (253 MB), `network_mode=none` |
| Offline scanner pair (`baseline` + `patched`, `aegis-sandbox-scanner:1.0.0`, 2.88 GB) | `~41s` (~`20.7s` / tree) | Semgrep `1.116.0` + Gitleaks `8.24.2` + Trivy `0.77.0` offline DB; `pip-audit` skipped (requires network) |
| Full S9 10-test E2E + leak-proof + secret-isolation suite (`test_phase6_s9_e2e_and_security.py`) | `276.71s` (`4m36s`) | All 9 scenarios + sandbox secret-isolation probe: 10/10 passed, 0 container-log leaks, 0 leftover containers/volumes |
| Standalone full Phase 6 sandbox suite (31 tests pre-S9) | `255.64s` (`4m15s`) | 14 isolation + 9 checkout/pytest + 5 scanners + 3 worker lifecycle: 31/31 passed |
