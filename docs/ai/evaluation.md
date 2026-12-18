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
