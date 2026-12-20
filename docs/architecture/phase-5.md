# AEGIS Phase 5 Architecture — Remediation Proposal Engine

## Overview

Phase 5 converts a completed Phase 4 investigation into a **controlled, versioned, statically validated remediation proposal** and an **HMAC-SHA256 signed, read-only Phase 6 handoff package**.

**Hard safety boundary:** Phase 5 **never executes** generated code or regression tests, **never modifies** registered repositories on disk, and **never creates** Git commits, branches, or pull requests.

```text
POST /api/v1/incidents/{id}/remediation-proposals (202 Accepted)
  ├── Commit RemediationProposal (REQUESTED) + ProposalLifecycleHistory
  └── Publisher-confirmed publish ──▶ RabbitMQ (aegis.remediation / remediation.run.v1)
                                            │
                                            ▼
                                 remediation-worker (manual ack after commit)
                                  ├── Retry tiers (5s / 30s / 120s) ──▶ DLQ (aegis.remediation.dlq)
                                  └── 12-Node LangGraph Workflow (phase5-graph-v1)
                                       1. load_investigation
                                       2. check_eligibility (pure D3 + fail-closed base commit)
                                       3. verify_version (git show via RestrictedGitRunner)
                                       4. retrieve_context (optional Phase 4 HybridRetriever; degrades safely)
                                       5. build_plan (persisted before generation)
                                       6. generate_edits (zero-tool LLM or FAILED/LLM_UNAVAILABLE)
                                       7. extract_tests (structured test drafts, never executed)
                                       8. build_diff (exact-once in-memory applier + unified diff)
                                       9. validate_patch (D5 stages A-H + D6 test validator)
                                      10. assess_risk (pure D7 scoring engine)
                                      11. package_artifacts (SHA-256 manifests)
                                      12. persist_proposal (immutable PatchVersion + artifacts + audit)
                                            │
                                            ▼
                         Human Review (Admin + Separation of Duties)
                                            │
                                            ▼
                   GET /api/v1/remediation-proposals/{id}/handoff (HMAC-SHA256 signed)
```

---

## Database Schema (Revision `b7e3d1f4c902`)

9 additive PostgreSQL tables (all foreign keys `ON DELETE RESTRICT`, bounded JSONB/text checks, zero columns named `metadata`):

| Table | Role | Mutability |
|---|---|---|
| `remediation_proposals` | Parent aggregate, status, eligibility, token/cost totals | Mutable; partial unique index `uq_remediation_proposals_active_scope` (`NULLS NOT DISTINCT`) enforces one active proposal per `(incident_id, hypothesis_id, base_commit_hash)` |
| `remediation_plans` | Persisted before generation (`(proposal_id, version_number)` unique) | Write-once per version |
| `patch_versions` | Immutable generation snapshots (`unified_diff`, `diff_sha256`, `risk_assessment`, `version_sha256`) | **Append-only** (`BEFORE UPDATE OR DELETE` + `BEFORE TRUNCATE` triggers) |
| `patch_artifacts` | Immutable `UNIFIED_DIFF` / `PATCHED_FILE` / `HANDOFF_MANIFEST` rows with SHA-256 | **Append-only** |
| `regression_test_artifacts` | Immutable generated pytest files (`requires_phase6_verification=true`, never executed) | **Append-only** |
| `patch_validation_results` | Immutable per-stage D5/D6 results (`(patch_version_id, stage)` unique) | **Append-only** |
| `proposal_lifecycle_history` | Immutable D9 state transition audit (`SYSTEM` vs `USER`) | **Append-only** |
| `proposal_reviews` | Immutable human review records (`ACCEPT_FOR_SANDBOX`, `REJECT`, `COMMENT`, `SECURITY_OVERRIDE`) | **Append-only** |
| `remediation_tool_audit` | Immutable per-node workflow audit (byte sizes and SHA-256 hashes only; zero prompt text) | **Append-only** |

---

## Lifecycle State Machine (D9)

States: `REQUESTED` → `ELIGIBILITY_CHECK` → `PLANNING` → `GENERATING` → `TEST_GENERATING` → `VALIDATING` → `REVIEW_REQUIRED` → `VALIDATED_FOR_SANDBOX` (plus terminal states `REJECTED`, `FAILED`, `CANCELLED`, `SUPERSEDED`).

- `VALIDATED_FOR_SANDBOX` requires all blocking validation stages passed **and** explicit admin acceptance with separation of duties (`requester != reviewer`).
- Regenerate transitions the proposal through `SUPERSEDED` → `REQUESTED` and creates immutable version `N+1` while preserving version `N` byte-identical.

---

## Services & Isolation
- `remediation-worker`: runs `python -m app.workers.remediation_worker` from the shared `./backend` image, mounts `/repos:ro` (read-only), exposes **no published host ports**, and reports health via `/tmp/aegis_remediation_worker_heartbeat`.
- Worst-case PostgreSQL connections across 5 backend/worker processes: `5 × (10 + 5) = 75 < max_connections (100)`.
- Qdrant outage degrades `retrieve_context` safely and records an explicit uncertainty on `PatchVersion`; RabbitMQ outage returns `503` on dispatch without affecting incidents or investigations.
