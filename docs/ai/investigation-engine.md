# AEGIS Phase 4: AI Investigation Engine

This document specifies the deterministic scoring models, evidence rules, citation validation, and provider abstraction for the AEGIS Phase 4 Investigation Engine.

---

## 1. Git Suspicious-Commit Ranking (`git_analyzer.py`)

`rank_suspicious_commits(...)` ranks recent commits deterministically without assuming the latest commit is the root cause. Every ranked entry sets `is_causal_assertion = False`; Git history is correlation evidence, never proof of causality.

### Scoring Weights (Bounded to `[0.0, 1.0]`)

| Signal | Rule | Weight / Adjustment |
|---|---|---|
| **Mapped file overlap** | Commit touches `k` of `N` mapped stack-trace / evidence files (`k >= 1`) | `+0.30 + 0.20 * (k / N)` (capped at `+0.50`) |
| **Mapped symbol overlap** | Commit diff modifies `m` mapped functions/methods/classes (`m >= 1`) | `+0.25 + 0.10 * min(1.0, m / 2)` (capped at `+0.35`) |
| **Temporal relation** | Committed `<= 24h` before `incident_first_seen_at` | `+0.12` |
| **Temporal relation** | Committed `<= 7d` before `incident_first_seen_at` | `+0.08` |
| **Temporal relation** | Committed `> 7d` before `incident_first_seen_at` | `+0.02` |
| **Temporal relation** | Committed **after** `incident_first_seen_at` | `-0.30` |
| **Docs-only change** | Only `.md`/`.rst`/`.txt` files changed and zero mapped file overlap | `-0.10` |
| **Initial / root commit** | Commit has no parents (`is_root_commit = True`) | `-0.20` |
| **Add-only file overlap** | Every overlapping file has Git status `A` (added, not modified) | `-0.15` |

### Fixture Calibration Note (Single Hand-Built Fixture Scenario)

> **Scope disclaimer:** The weights above were calibrated and verified on a **single hand-built fixture scenario** (`.fixtures/demo-shop`, 4 commits) and have not been tuned against a multi-repo production benchmark.

On `.fixtures/demo-shop` for a stack trace through `app/pricing.py` (`calculate_order_discount`) and `app/store.py` (`InMemoryStore.create_order`):
- `b764118` (targeted modification introducing the null-reference bug): **`0.9200`** (or `0.8800` at >24h) — Rank #1
- `c731959` (initial/root baseline commit that added all files): **`0.5200`** — Rank #2 (margin `>= 0.25`, chosen so an initial baseline commit that creates the entire repo cannot tie with a targeted regression commit)
- `f7efeb8` (harmless refactor touching `app/pricing.py` only): **`0.4200`** — Rank #3
- `e0ba96c` (misleading latest `HEAD` commit touching `README.md` and `app/formatting.py`): **`0.0800`** — Rank #4

## 4. Evidence Model & Provenance (`evidence.py`)

Every evidence item collected by the context builder, RAG retriever, stack-trace mapper, or Git analyzer is stored as an immutable `EvidenceRecord` with:
- Deterministic sequential ID (`EVID-001`, `EVID-002`, ...)
- Typed `InvestigationEvidenceType` (`LOG`, `TRACE`, `METRIC`, `SOURCE_CODE`, `STACK_TRACE`, `GIT_COMMIT`, `GIT_DIFF`, `SERVICE_DEPENDENCY`, `DOCUMENTATION`)
- Reference pointer (`telemetry_event:<uuid>`, `metric_window:...`, `code_chunk:<sha256>`, `git_commit:<sha>`, `service_dependency:<src>-><dst>`) — raw telemetry events are **never duplicated**
- 64-character SHA-256 `provenance_hash` over canonical fields
- Defense-in-depth `RegexRedactor` + plain-text control-character stripping and length caps on explanations and excerpts

---

## 5. LLM Provider Abstraction & Zero-Tool Contract (`llm/`, `prompts.py`, D1, D2, D12)

- **Zero tools (D1):** `LLMRequest` has no tool/function fields, and `OpenAIProvider.generate_structured` never passes `tools`, `functions`, or `tool_choice` to `client.chat.completions.create`.
- **Untrusted-data prompt framing (D2):** `build_investigation_prompt(...)` (`PROMPT_VERSION = "phase4-inv-v1"`) wraps all telemetry, stack traces, code chunks, and Git excerpts inside a per-call random boundary (`<<<UNTRUSTED_DATA_<24-hex-token>>>>`), enforces a prompt token/byte budget, runs Phase 2 `RegexRedactor` over the full outbound payload (**fail-closed** via `PromptRedactionError`), and logs metadata only (sizes, SHA-256 hash, token estimate).
- **Provider configuration (D12):** `LLM_ENABLED` defaults to `false`; `LLM_MODEL` has no hardcoded default. `OpenAIProvider` verifies model existence via `client.models.retrieve(model)` on first use, retries transient errors with exponential backoff + jitter, validates JSON output strictly against `StructuredInvestigationOutput` (`extra="forbid"`), and tracks token usage and estimated USD cost.
- **No-LLM & Failure Fallback (D12):** When `LLM_ENABLED=false` or any provider/redaction error occurs, the graph falls back to `_build_deterministic_fallback_output(...)` citing only mapped, validated code locations and evidence (`completed_without_llm=true`), with safe `error_class` metadata.
- **Testability:** `FakeProvider` (including `FakeProvider.hostile()`) drives all unit, integration, and E2E tests with zero network calls.


---

## 2. Deterministic Confidence Scoring (`confidence.py`, D4)

Confidence (`HIGH`, `MEDIUM`, `LOW`, `INSUFFICIENT`) is computed deterministically by `score_hypothesis_confidence(...)` using an injected `Clock`. Any certainty string emitted by an LLM (`llm_claimed_certainty`) may be stored for audit, but is **never used** in the score or level calculation.

### Additive Scoring Table (Bounded to `[0.0, 1.0]`)

| Factor | Rule | Weight / Adjustment |
|---|---|---|
| **Independent evidence types** | `+0.10` per distinct supporting `InvestigationEvidenceType` | `0.00` to `+0.30` (max 3) |
| **Stack-trace mapping quality** | `EXACT`: `+0.22`, `HIGH`: `+0.18`, `MEDIUM`: `+0.10`, `LOW`: `+0.04`, `UNMAPPED`/`None`: `0.00` | `0.00` to `+0.22` |
| **Telemetry signal** | At least one telemetry signal (`LOG`, `TRACE`, `METRIC`, `STACK_TRACE`) | `+0.12` |
| **Trace / request consistency** | Correlated `trace_id` or `request_id` across events | `+0.08` |
| **Verified code relationship** | Mapped source code verified against exception / caller chain | `+0.12` |
| **Git change relevance** | `0.12 * git_change_relevance` (clamped `[0.0, 1.0]`) | `0.00` to `+0.12` |
| **Temporal consistency** | Code/metric anomaly temporally consistent with incident start | `+0.04` |
| **Contradicting evidence** | `-0.20` per contradicting evidence item (or `-0.20` if unresolved flag set) | `0.00` to `-0.50` |
| **Missing information** | `-0.04` per missing critical signal | `0.00` to `-0.16` |

### Band Mapping & Hard D4 Guardrails

- **Bands:** `< 0.20` → `INSUFFICIENT`, `0.20..0.45` → `LOW`, `0.46..0.74` → `MEDIUM`, `>= 0.75` → `HIGH`.
- **No supporting evidence:** Always `INSUFFICIENT` (`score = 0.0`).
- **Temporal proximity alone:** Never exceeds `LOW` (score capped `<= 0.45`).
- **Single stack trace alone:** Never exceeds `MEDIUM` (score capped `<= 0.69`).
- **HIGH confidence prerequisites:** Requires `score >= 0.75`, **at least 3 independent supporting evidence types**, **mapped source code**, **at least one telemetry signal**, and **no unresolved contradiction** (`contradicting_evidence_count == 0`). If any prerequisite fails, confidence is capped at `MEDIUM` (`<= 0.74`).

---

## 3. Deterministic Anti-Fabrication Validation (`validator.py`, D3)

Every structured JSON response from an LLM (or `FakeProvider`) is validated deterministically against a `ValidationCatalog` constructed from the real `EvidenceSet`, Postgres `code_chunks` index (scoped to repository + commit), and verified Git commit hashes:

1. **Strict schema (`extra="forbid"`):** Unknown top-level or nested JSON fields are rejected immediately.
2. **Evidence ID verification:** Every hypothesis must cite at least one `evidence_id`, and every supporting or contradicting `evidence_id` must exist in `ValidationCatalog.valid_evidence_ids`.
3. **File & line-range verification:** Every cited `path` must exist in the index for that repository and commit, with `1 <= start_line <= end_line <= max_end_line`.
4. **Symbol verification:** If `symbol_name` is cited, a matching indexed symbol must overlap `[start_line, end_line]` in that file.
5. **Commit verification:** Every cited commit hash must match a commit present in the repository's verified history.
6. **Plain-text sanitization:** Control characters are stripped and lengths are capped on all surviving text fields; markup is never rendered.
7. **Zero-survivor fallback:** If no hypothesis survives validation, `insufficient_evidence = True` and `summary` is set to `"Insufficient evidence to determine the root cause."`

