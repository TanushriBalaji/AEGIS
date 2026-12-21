# Phase 6 Sandbox Validation APIs

All Phase 6 validation endpoints require JWT authentication (`Authorization: Bearer <token>`). Ingestion API keys (`X-API-Key`) are rejected with `401 Unauthorized` on every endpoint.

The `backend` API service **never** accesses the Docker socket or `docker-socket-proxy`. Validation runs are queued to RabbitMQ (`aegis.validation`) with publisher confirms and executed exclusively by `sandbox-worker`.

## Endpoints

| Method | Path | Roles | Status | Description |
|---|---|---|---|---|
| `POST` | `/api/v1/remediation-proposals/{proposal_id}/validate` | `analyst`, `admin` | `202` | Queue sandbox validation for a `VALIDATED_FOR_SANDBOX` proposal. Enforces per-user rate limit (`429` + `Retry-After`), daily cap (`429`), concurrency quotas (`429`), and DB active uniqueness (`409`). |
| `GET` | `/api/v1/validations` | `analyst`, `admin` | `200` | List validation runs (`limit` default `50`, max `200`; `offset`; filters: `proposal_id`, `incident_id`, `status`, `outcome`, `include_test=false`). |
| `GET` | `/api/v1/sandbox/profiles` | `analyst`, `admin` | `200` | List configured allowlisted sandbox profiles and resource/security limits (notes Profile D is not implemented). |
| `GET` | `/api/v1/sandbox/health` | `admin` | `200` | DB-backed sandbox health summary (`backend_docker_access: false`, active runs/executions, cleanup failures, 24h environment failures, last observed isolation mode). |
| `GET` | `/api/v1/sandbox/executions` | `admin` | `200` | Paginated sandbox container executions (`limit` default `50`, max `200`) with bounded, redacted log excerpts (`<= 4096` chars). |
| `GET` | `/api/v1/validations/{validation_id}` | `analyst`, `admin` | `200` | Retrieve a validation run with test, finding, and execution counts. |
| `GET` | `/api/v1/validations/{validation_id}/status` | `analyst`, `admin` | `200` | Lightweight status, outcome, isolation mode, warnings, decision reasons, and immutable lifecycle history. |
| `GET` | `/api/v1/validations/{validation_id}/report` | `analyst`, `admin` | `200` | Immutable validation report payload, `report_sha256`, and `scanner_manifest` (`404` if not yet generated). |
| `GET` | `/api/v1/validations/{validation_id}/tests` | `analyst`, `admin` | `200` | Baseline and patched regression + full-suite test executions and individual test case results. |
| `GET` | `/api/v1/validations/{validation_id}/security-findings` | `analyst`, `admin` | `200` | Paginated normalized, secret-masked security findings (`NEW`, `EXISTING`, `RESOLVED`) with `comparison_status`, `severity`, and `scanner` filters. |
| `GET` | `/api/v1/validations/{validation_id}/resources` | `analyst`, `admin` | `200` | Sandbox container executions (bounded redacted excerpts, `inspect_verified`, `inspect_snapshot`) and append-only audit events (sizes and SHA-256 hashes only). |
| `GET` | `/api/v1/validations/{validation_id}/handoff` | `analyst`, `admin` | `200` | Signed, read-only Phase 7 handoff manifest (HMAC-SHA256). Returns `409` unless outcome is `VERIFIED` or `VERIFIED_WITH_WARNINGS`. |
| `POST` | `/api/v1/validations/{validation_id}/cancel` | `analyst` (own), `admin` (any) | `200` | Cancel an active validation run (`403` if analyst targets another user's run; `409` if already terminal). |
| `POST` | `/api/v1/validations/{validation_id}/retry` | `admin` | `202` | Create a brand-new `ValidationRun` linked via `retry_of_run_id` (never mutates the prior run) and publish to `aegis.validation`. |

## Signed Phase 7 Handoff Schema

`GET /api/v1/validations/{validation_id}/handoff` returns:

```json
{
  "payload": {
    "manifest_version": "phase7-handoff-v1",
    "generated_at": "2026-12-21T00:00:00+00:00",
    "read_only": true,
    "authorizes_merge_or_deploy": false,
    "authorization_statement": "READ-ONLY PHASE 7 HANDOFF. Validation NEVER authorizes merge, branch creation, PR creation, or deployment without explicit human approval.",
    "validation_run_id": 1,
    "proposal_id": 1,
    "patch_version_id": 1,
    "incident_id": 1,
    "investigation_id": 1,
    "repository_id": 1,
    "base_commit_hash": "...",
    "outcome": "VERIFIED_WITH_WARNINGS",
    "isolation_mode": "docker_hardened_dev",
    "development_only_isolation": true,
    "phase7_requires_dev_isolation_ack": true,
    "validated_patch_sha256": "...",
    "checkout_manifest_sha256": "...",
    "report_sha256": "...",
    "findings_summary": {},
    "warnings": [],
    "executed_scanners": ["semgrep", "gitleaks", "trivy"],
    "skipped_scanners": {"pip-audit": "not run (requires network)"},
    "required_approvals": ["HUMAN_DEV_ISOLATION_ACK", "HUMAN_PR_APPROVAL"]
  },
  "payload_sha256": "<64-char SHA-256 hex>",
  "signature_algorithm": "HMAC-SHA256",
  "hmac_sha256": "<64-char HMAC-SHA256 hex>"
}
```

Verification is performed by `app.sandbox.handoff_phase7.verify_phase7_handoff(manifest, signing_key=...)`, which verifies canonical JSON SHA-256, constant-time HMAC-SHA256, `read_only=true`, `authorizes_merge_or_deploy=false`, and that `development_only_isolation=true` never carries plain `VERIFIED` or omits `HUMAN_DEV_ISOLATION_ACK`.
