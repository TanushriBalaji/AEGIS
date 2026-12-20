# AEGIS Phase 5 — Patch Security Model & Governance

## 1. Threat Model & Core Controls

| Threat | Control |
|---|---|
| Prompt injection in source comments, README, commit messages, or investigation evidence | Zero tools for the LLM (`OpenAIRemediationProvider` reuses Phase 4 `OpenAIProvider.generate_json_object` with zero `tools`/`functions`); random per-call boundary tokens (`BEGIN_UNTRUSTED_DATA_<hex>`); plan scope (`allowed_files`) derived deterministically before generation; `extra="forbid"` rejects unexpected fields. |
| Repository mutation or working-tree tampering | Base-commit reads use `RestrictedGitRunner` (`git show`, `ls-tree`, `cat-file`, `log` only; hooks/network disabled; `/repos:ro` read-only container mount). All edits apply strictly in memory. E2E verifies SHA-256 manifests of all 4 fixture repos remain byte-identical. |
| Arbitrary code execution via generated patches or tests | Static AST analysis over `backend/app/remediation/*.py` proves zero `exec`/`eval`/`compile`/`__import__`/`import_module`/`subprocess` calls. Bandit 1.9.4 analyzes synthetic temp files (`target_{idx}.py`) via AST without importing or executing them. |
| Secret leakage into prompts, DB, API, or logs | Phase 2 `RegexRedactor` runs fail-closed over the entire prompt payload; Stage G scans added diff lines and reports only rule names (never echoing secrets); `REMEDIATION_HANDOFF_SIGNING_KEY` and `OPENAI_API_KEY` use `repr=False`; signing-key CLI writes directly to `.env` without printing and refuses overwrite without `--rotate`. |
| Unauthorized approval or self-approval | Admin-only `accept-for-sandbox` and `reject`; separation of duties (`REMEDIATION_REQUIRE_SEPARATE_REVIEWER=true`) blocks the requester from accepting their own proposal (`403`); `CRITICAL` risk requires a recorded admin override and 2 distinct reviewers; ingestion keys rejected everywhere (`401`). |
| Tampering with Phase 6 handoff package | Manifest signed with `HMAC-SHA256` using `REMEDIATION_HANDOFF_SIGNING_KEY` (`>= 32` bytes); `verify_handoff()` checks HMAC, `payload_sha256`, `diff_sha256`, every test SHA-256, `artifact_hashes`, and the no-execution statement in constant time. |

---

## 2. Scope & Sensitive-Area Policy

- **Forbidden paths (`REMEDIATION_FORBIDDEN_PATHS`):** CI workflows (`.github/`, `.gitlab-ci.yml`, `.circleci/`, `Jenkinsfile`), `.env` and key/cert files (`.pem`, `.key`, `.p12`, `.pfx`, `.crt`, `id_rsa`, `id_ed25519`, `secrets/`), lockfiles & dependency manifests (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `package.json`, `pnpm-lock.yaml`, etc.), migrations (`alembic/versions/`, `migrations/`), and deployment configs (`Dockerfile`, `docker-compose`, `k8s/`, `helm/`, `terraform/`, `.tf`, `deploy/`). Always `REJECTED`.
- **Sensitive paths & symbols (`REMEDIATION_SENSITIVE_*_PATTERNS`):** auth, authorization, rbac, permission, crypto, cipher, token, jwt, payment, billing, secret, credential, migration, deploy, ci, workflow, k8s, terraform, and destructive/auth symbols. Matcher splits paths on `/`, `-`, `_`, `.` and matches exact tokens or prefix (`len >= 4`). **Strict over-matching** (e.g., `app/tokenizer.py` matching `token`) is intentional and documented as a known false-positive tradeoff.

---

## 3. Deterministic Risk Scoring Table (D7, Tuned Defaults)

The LLM's own risk commentary is never an input. Scores are additive and clamped to `[0.0, 1.0]`:

| Factor | Weight | Special Rule |
|---|---:|---|
| Changed files: `1` / `2–3` / `>= 4` | `+0.05` / `+0.12` / `+0.22` | — |
| Changed lines: `<= 20` / `21–80` / `81–150` / `> 150` | `+0.05` / `+0.12` / `+0.20` / `+0.30` | — |
| Security-sensitive path or symbol | `+0.30` | Floor `HIGH` |
| Forbidden path / dependency / schema change | `+0.45` | Forces `CRITICAL` |
| Public function signature change (AST-detected) | `+0.20` | — |
| Exception-handling or async/concurrency change (AST-detected) | `+0.10` | — |
| Security scan finding (non-high / blocking HIGH) | `+0.15` / `+0.45` | Blocking HIGH forces `CRITICAL` |

**Category thresholds (tuned defaults):**
- `< 0.25` → `LOW` (1 reviewer)
- `0.25 – 0.49` → `MEDIUM` (1 reviewer)
- `0.50 – 0.74` → `HIGH` (1 admin reviewer + extra verification)
- `>= 0.75` or CRITICAL trigger → `CRITICAL` (`auto_advance_blocked=True`, requires admin override + 2 distinct admin reviewers)

---

## 4. Scanner Scope & Limitations
- Phase 5 uses the Phase 2 `RegexRedactor` secret patterns, **Bandit 1.9.4** (pure-Python AST analyzer), and Tree-sitter/`ast.parse` rules. **Semgrep and Gitleaks are intentionally not bundled** (heavy runtime/rule-download dependencies); they remain future options for Phase 6 sandboxes.
- Signing key rotation (`python -m app.scripts.generate_remediation_signing_key --rotate`) immediately invalidates previously issued unverified handoffs because Phase 5 stores a single active key (multi-key keyring rotation is deferred to Phase 6).
