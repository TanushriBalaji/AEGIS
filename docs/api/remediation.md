# AEGIS Phase 5 — Remediation Proposal & Signed Handoff API

All endpoints require a valid user JWT (`Authorization: Bearer <token>`). Ingestion API keys (`X-API-Key`) and inactive users are rejected with `401 Unauthorized`.

No code or regression test is ever executed in Phase 5. Responses contain sanitized, truncated plain-text excerpts and never include raw LLM prompts.

---

## Endpoints & RBAC Matrix

| Method | Path | Analyst | Admin | Notes |
|---|---|:---:|:---:|---|
| `POST` | `/api/v1/incidents/{incident_id}/remediation-proposals` | 202 | 202 | Rate-limited + daily cap; 409 on duplicate active; `security_override_reason` is admin-only (403 for analyst) |
| `GET` | `/api/v1/remediation-proposals` | 200 | 200 | Filters: `status`, `incident_id`, `investigation_id`, `risk_level`, `is_test`; pagination `limit` (default 50, max 200), `offset` |
| `GET` | `/api/v1/remediation-proposals/{proposal_id}` | 200 | 200 | Proposal summary, immutable reviews, and lifecycle history |
| `GET` | `/api/v1/remediation-proposals/{proposal_id}/plan` | 200 | 200 | Persisted remediation plan (`?version=N` optional) |
| `GET` | `/api/v1/remediation-proposals/{proposal_id}/versions` | 200 | 200 | All immutable `patch_versions` ordered by `version_number` |
| `GET` | `/api/v1/remediation-proposals/{proposal_id}/diff` | 200 | 200 | Unified diff, SHA-256, file/line/byte counts (`?version=N` optional) |
| `GET` | `/api/v1/remediation-proposals/{proposal_id}/tests` | 200 | 200 | Generated regression tests (`code_executed_in_phase5: false`, `requires_phase6_verification: true`) |
| `GET` | `/api/v1/remediation-proposals/{proposal_id}/validation` | 200 | 200 | All 9 deterministic validation stage results |
| `GET` | `/api/v1/remediation-proposals/{proposal_id}/risk` | 200 | 200 | Deterministic D7 risk level, score, and contributing factors |
| `GET` | `/api/v1/remediation-proposals/{proposal_id}/handoff` | 200 | 200 | HMAC-SHA256 signed, read-only Phase 6 handoff manifest |
| `POST` | `/api/v1/remediation-proposals/{proposal_id}/regenerate` | 202 | 202 | Supersedes version `N` and queues version `N+1` (rate-limited + daily cap) |
| `POST` | `/api/v1/remediation-proposals/{proposal_id}/accept-for-sandbox` | 403 | 200 | Admin-only; enforces separation of duties (`requester != reviewer`), all blocking validation stages passed, and 2 reviewers + override for `CRITICAL` |
| `POST` | `/api/v1/remediation-proposals/{proposal_id}/reject` | 403 | 200 | Admin-only; records immutable `REJECT` review and transitions to `REJECTED` |
| `POST` | `/api/v1/remediation-proposals/{proposal_id}/comments` | 201 | 201 | Records immutable `COMMENT` review |
| `POST` | `/api/v1/remediation-proposals/{proposal_id}/cancel` | Own only (200/403) | Any (200) | Sets `cancel_requested=true` and transitions active proposals |

---

## Rate Limits & Governance
- **Per-user rate limit**: `REMEDIATION_RATE_LIMIT_PER_MINUTE` (default `10`), returning `429 Too Many Requests` with `Retry-After`.
- **Per-user daily cap**: `REMEDIATION_DAILY_CAP_PER_USER` (default `25` per rolling 24h), returning `429 Too Many Requests`.
- **Separation of duties**: when `REMEDIATION_REQUIRE_SEPARATE_REVIEWER=true` (default), the user who requested the proposal cannot call `accept-for-sandbox` (`403 Forbidden`).
- **Validation errors**: `422 Unprocessable Content` responses use `sanitize_validation_errors` and never echo user input.

---

## Signed Phase 6 Handoff Verification
`GET /api/v1/remediation-proposals/{id}/handoff` returns:
```json
{
  "payload": {
    "manifest_version": "phase6-handoff-v1",
    "read_only": true,
    "code_executed_in_phase5": false,
    "execution_statement": "NO CODE OR TESTS HAVE BEEN EXECUTED IN PHASE 5...",
    "proposal_id": 1,
    "patch_version_id": 1,
    "version_number": 1,
    "base_commit_hash": "...",
    "unified_diff": "...",
    "diff_sha256": "...",
    "artifact_hashes": {},
    "regression_tests": [],
    "plan": {},
    "risk_assessment": {},
    "validation_results": [],
    "scan_findings": [],
    "uncertainties": [],
    "required_sandbox_resources": {},
    "expected_validation_criteria": []
  },
  "payload_sha256": "...",
  "signature_algorithm": "HMAC-SHA256",
  "hmac_sha256": "..."
}
```
Phase 6 must call `app.remediation.handoff.verify_handoff(manifest, signing_key=...)` and verify the repository base commit before unpacking or executing anything in a sandbox.
