# AEGIS Phase 4 — AI Investigation Engine Security

## 1. Threat Model

An incident investigation ingests untrusted external text from five surfaces:
1. Application log messages and exception strings (`telemetry_events`)
2. Stack traces and frame paths
3. Indexed repository source code, comments, and README/documentation files
4. Git commit subjects and diff excerpts
5. Model-generated JSON responses (which could be manipulated by indirect prompt injection or hallucination)

**Security Goal:** Prompt injection or hostile model output must be **structurally unable** to execute tools, modify repositories, alter incidents/rules/permissions, or leak secrets.

---

## 2. Why the LLM Has Zero Tools (D1)

All retrieval, stack-trace mapping, metric window aggregation, and read-only Git inspection are executed by deterministic Python graph nodes **before** the model is ever called. The LLM receives one bounded, redacted evidence package and returns one JSON object. It has:
- **Zero function/tool calling** (`LLMRequest` has no `tools` field; `OpenAIProvider` never passes `tools`, `functions`, or `tool_choice`)
- **Zero shell, filesystem, database, or network access**

Even if untrusted data fully hijacks the model's text generation, the model cannot invoke any action — and any fabricated or injected output is caught by D3 post-validation.

---

## 3. Untrusted-Data Prompt Framing & Fail-Closed Redaction (D2)

- Every call generates a fresh cryptographic boundary token (`secrets.token_hex(12)`) wrapping all untrusted data in `<<<UNTRUSTED_DATA_<token>>>> ... <<<END_UNTRUSTED_DATA_<token>>>>`, and neutralizes any occurrence of that token inside the payload.
- System instructions explicitly state that enclosed content is data, never instructions.
- Before sending, Phase 2 `RegexRedactor` (including linear-time, ReDoS-safe OpenAI key redaction `\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,255}+(?![A-Za-z0-9_-])`) runs over the **entire** outbound prompt. If redaction raises, `PromptRedactionError` aborts the call (**fail closed**).
- `EvidenceBuilder` also runs `RegexRedactor` as defense-in-depth before persisting evidence explanations or excerpts.
- Logs and `investigation_tool_audit` record **metadata only** (byte sizes, SHA-256 hashes, model name, token counts) — never API keys, prompt bodies, or raw model responses. `Settings.openai_api_key` uses `repr=False`.

---

## 4. Deterministic Anti-Fabrication Validation & Plain-Text Output (D3)

Every model response is validated strictly (`extra="forbid"`) against `ValidationCatalog` built from real Postgres/Git state:
- Drops any hypothesis citing unknown `evidence_id`s, unindexed files, out-of-bounds line numbers, symbols not present at that location, or unknown Git commits.
- Rejects any payload containing unknown JSON fields.
- Strips control characters and caps lengths on all surviving text; never renders HTML/markup.
- If zero hypotheses survive, sets `summary = "Insufficient evidence to determine the root cause."`.

---

## 5. Restricted Read-Only Git Runner (D5)

`RestrictedGitRunner` (`backend/app/investigation/git_runner.py`) is the sole Git gateway:
- Allowlisted read-only subcommands only: `rev-parse`, `log`, `show`, `diff`, `cat-file`, `ls-tree`, `blame` (no write operations exist).
- Always executes with `shell=False`, `-c core.hooksPath=/dev/null` (or `NUL` on Windows), `-c core.fsmonitor=false`, `-c protocol.file.allow=never`, `--no-pager`, `--no-ext-diff`, `--no-textconv`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=""`.
- Validates repository allowlist containment, commit hashes (`^[0-9a-f]{7,40}$`), and repo-relative paths; enforces per-call timeout and byte output cap.
- Proven by tests that planted executable hooks (`.git/hooks/post-checkout`, `pre-commit`, `fsmonitor-watchman`) never execute.

---

## 6. Repository Allowlisting & Whole-File Secret Skipping (D6)

1. **Allowlisted local root only:** Registered repositories are referenced by single validated name (`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`) under `INVESTIGATION_REPO_ROOT` (mounted read-only at `/repos:ro`). Path traversal and symlink escapes are rejected.
2. **Excluded paths and file types:** `.git`, `.venv`/`venv`/`env`, `node_modules`, `build`, `dist`, `vendor`, binaries, oversized files (`INVESTIGATION_MAX_FILE_BYTES`), oversized repos (`INVESTIGATION_MAX_REPO_SIZE_MB`), `.env*`, and key/certificate files (`.pem`, `.key`, `.crt`, `.p12`, etc.) are excluded.
3. **Whole-file secret exclusion (fail-closed):** Every candidate text file is scanned with the Phase 2 secret redactor before chunking. **If any high-confidence secret pattern matches (PEM, URL credentials, Authorization/Bearer, JWT, AWS/GitHub/Slack/Stripe/OpenAI/AEGIS key, or quoted secret literal), the entire file is skipped** — never chunked, never stored in `code_chunks`, never embedded into Qdrant, and never sent to an LLM.
4. **No code execution:** Repository code is parsed statically via Tree-sitter (`tree-sitter-python`) and never imported or executed.
5. **Unreachable stub:** `GitHubAppProvider` raises `NotImplementedError` and is not reachable from any API endpoint.

---

## 7. Access Control & Fake-Secret Proof (D13)

- Reuses Phase 3 JWT + RBAC (`analyst` / `admin`); ingestion API keys (`X-API-Key`) and inactive users are rejected with `401` on every Phase 4 endpoint.
- Per-user rate limit (`429` + `Retry-After`) and daily investigation cap (`429`) protect `POST /api/v1/incidents/{id}/investigate`.
- Feedback is a human annotation only and never mutates incidents, rules, or permissions.
- End-to-end fake-secret proof ([test_phase4_security.py](file:///c:/Users/LENOVO/OneDrive/Desktop/AEGIS/backend/tests/unit/test_phase4_security.py)) proves a canary key (`sk-proj-FAKESECRETPROOF...`) never appears in prompts-as-logged, evidence, persisted reports, API responses, application logs, or Docker container logs (`0` hits).
