# AEGIS Phase 5 — Patch Generation, Eligibility & Validation

## 1. Deterministic Eligibility Policy (D3)

No LLM is used in eligibility. `model_self_certainty` is never an input.

| Condition | Resulting `EligibilityStatus` | Proposal Outcome |
|---|---|---|
| Investigation does not belong to `incident_id` | `REJECTED` | `REJECTED` |
| Investigation status != `COMPLETED` | `INVESTIGATION_INCOMPLETE` | `REJECTED` |
| No validated hypothesis or no cited files/repository | `NEEDS_MORE_EVIDENCE` | `REJECTED` |
| Confidence `LOW` or `INSUFFICIENT`, or `MEDIUM` without human `CONFIRM_ROOT_CAUSE` | `INSUFFICIENT_CONFIDENCE` | `REJECTED` |
| Repository not `READY`, or cited commits missing/invalid/disagreeing (**fail-closed**), or `base_commit` not equal to or verified ancestor of `indexed_commit` with byte-identical cited files, or cited file/symbol missing | `REPOSITORY_VERSION_MISMATCH` | `REJECTED` |
| Cited path matches `REMEDIATION_FORBIDDEN_PATHS` (CI, `.env`/keys, lockfiles, manifests, migrations, deployment configs) | `REJECTED` | `REJECTED` (cannot be overridden) |
| Cited path or symbol matches `REMEDIATION_SENSITIVE_PATH_PATTERNS` / `REMEDIATION_SENSITIVE_SYMBOL_PATTERNS` without admin override | `SECURITY_RESTRICTED` | `REJECTED` (unlockable only by admin override recorded in `proposal_reviews`) |
| All checks pass (`HIGH`, or `MEDIUM` + `CONFIRM_ROOT_CAUSE`) | `ELIGIBLE` | Proceeds to `PLANNING` |

---

## 2. Structured Edit Schema & Deterministic Diff Construction (D1/D2)

- The LLM has **zero tools** and emits a strict `extra="forbid"` JSON object (`StructuredRemediationOutput`) containing `edits` (`modify` or `add` only; no `delete`, no line numbers), `regression_tests`, `risks`, `expected_behavior`, and `uncertainties`.
- With `LLM_ENABLED=false` or on provider failure, the proposal ends `FAILED` (`LLM_UNAVAILABLE` / provider error class) — **never** a template patch (D4).
- Source files are read strictly from Git commit objects via `RestrictedGitRunner` (`ls-tree`, `cat-file -s`, `show`, `log`) with zero working-tree access.
- `apply_structured_edits` requires `old_snippet` to match **exactly once** in the base file (0 or `>1` matches are rejected), constructs a deterministic unified diff (including standard `\ No newline at end of file` markers), and round-trip verifies it with `parse_unified_diff` + `reapply_parsed_diff`.

---

## 3. Nine-Stage Deterministic Validation Pipeline (D5 A–H + D6)

Every stage runs without silent skipping and persists a `PatchValidationResult` row. Passing all 9 stages means **structurally valid and statically scanned — never proven correct**.

| # | Stage | Checks |
|---:|---|---|
| 1 | `DIFF_CONSTRUCTION` (A) | Exact-once snippet match, non-empty diff, unified diff parse + in-memory round-trip re-apply equality |
| 2 | `PATH_VALIDATION` (B) | Relative POSIX path, no `..`, `/`, drive letters, NUL bytes, `.git/`, symlinks, allowed extensions, forbidden paths, sensitive paths (unless admin override) |
| 3 | `BASE_VERIFICATION` (C) | Base commit matches plan; `old_snippet` exists verbatim in base-commit content |
| 4 | `IN_MEMORY_APPLY` (D) | Patched content derived strictly from base + edits; no NUL bytes or unplanned mutations |
| 5 | `SCOPE_VALIDATION` (E) | All changed files inside `plan.allowed_files`; enforces `remediation_max_files` (5), `remediation_max_changed_lines` (200), `remediation_max_patch_bytes` (65,536) |
| 6 | `SYNTAX_VALIDATION` (F) | Tree-sitter Python parser + `ast.parse` (zero execution) + expected target symbols present |
| 7 | `SECURITY_SCAN` (G) | Phase 2 `RegexRedactor` on added lines only (pre-existing base secrets do not block unrelated edits), dangerous patterns (`eval`, `exec`, `subprocess`, `os.system`, `pickle`, `shell=True`, `verify=False`, `chmod 777`, hardcoded passwords, new network/external imports), and **Bandit 1.9.4** AST static scan on synthetic temp files (`target_{idx}.py`, zero execution) |
| 8 | `QUALITY_CHECK` (H) | Rejects duplicate edits, empty no-op edits, whitespace-only churn, `TODO`/`FIXME`/`NotImplementedError`, and mass reformatting (**tuned default:** `>80%` of lines changed in a file with `>=20` lines when `changed_lines > 30`) |
| 9 | `REGRESSION_TEST_VALIDATION` (D6) | Static AST validation of all generated regression tests (see [regression-testing.md](regression-testing.md)) |
