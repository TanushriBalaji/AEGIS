# Phase 7 GitHub Integration & Guarded Publishing API

All endpoints live under `/api/v1/integrations/github`.

## Authentication & RBAC

- **JWT Bearer authentication** (`Authorization: Bearer <token>`) is required for every endpoint **except** `POST /api/v1/integrations/github/webhooks` (which uses HMAC-SHA256 `X-Hub-Signature-256`).
- **Ingestion API keys (`X-API-Key`)** are rejected everywhere.
- **Inactive users** are denied everywhere (`401`/`403`).
- **Repository access** is enforced on every publication and PR operation: analysts may only access active repositories belonging to active installations, and publication requests must match the validation run's local repository (`403 CROSS_REPOSITORY_ACCESS_DENIED` otherwise).

| Endpoint | Method | Analyst | Admin | Notes |
|---|---|---|---|---|
| `/installations` | `GET` | Allow (active only) | Allow (all) | Paginated (`limit` 1..200, default 50; `offset` >= 0) |
| `/installations` | `POST` | Deny (`403`) | Allow (`201`) | Registers GitHub App installation |
| `/installations/{installation_id}` | `GET` | Allow (active only) | Allow (all) | Installation detail |
| `/repositories` | `GET` | Allow (active only) | Allow (all) | Paginated |
| `/repositories` | `POST` | Deny (`403`) | Allow (`201`) | Maps GitHub repo ID to local repository |
| `/repositories/{repository_id}` | `GET` | Allow (active only) | Allow (all) | Repository detail |
| `/repositories/{repository_id}` | `DELETE` | Deny (`403`) | Allow (`200`) | Soft-deactivates (`is_active=false`); never deletes rows |
| `/publications` | `GET` | Allow (accessible repos) | Allow (all) | Paginated; optional `status`, `github_repository_id`, `proposal_id` |
| `/publications` | `POST` | Allow (`201`) | Allow (`201`) | Rate-limited + daily cap; evaluates D4 eligibility |
| `/publications/{publication_id}` | `GET` | Allow (accessible repo) | Allow (all) | Includes `bound_facts`, `authorizations`, `authorization_active` |
| `/publications/{publication_id}/approve` | `POST` | Deny (`403`) | Allow (`202`) | Exact bound-fact verification + separation of duties |
| `/publications/{publication_id}/reject` | `POST` | Deny (`403`) | Allow (`200`) | Records immutable `REJECTED` decision |
| `/publications/{publication_id}/revoke` | `POST` | Deny (`403`) | Allow (`200`) | Revokes `APPROVED`/`PUBLISHING` authorization |
| `/publications/{publication_id}/cancel` | `POST` | Allow (own only) | Allow (any) | Cancels non-terminal publication |
| `/pull-requests` | `GET` | Allow (accessible repos) | Allow (all) | Paginated; optional `state`, `github_repository_id` |
| `/pull-requests/{pull_request_id}` | `GET` | Allow (accessible repo) | Allow (all) | Includes mirrored `reviews` and `check_runs` |
| `/webhooks` | `POST` | HMAC-SHA256 | HMAC-SHA256 | Exempt from JWT; raw body size cap + constant-time HMAC before JSON parse |

## Pagination

List endpoints accept `limit` (default `50`, min `1`, max `200`) and `offset` (default `0`, min `0`) and return:

```json
{
  "items": [],
  "total": 0,
  "limit": 50,
  "offset": 0
}
```

## Fact-Bound Approval & Separation of Duties

`POST /api/v1/integrations/github/publications/{publication_id}/approve` requires an `admin` who is **neither**:
- the proposal requester (`APPROVER_CANNOT_BE_PROPOSAL_REQUESTER`),
- the publication requester (`APPROVER_CANNOT_BE_PUBLICATION_REQUESTER`), nor
- the Phase 5 sandbox-acceptance reviewer when `PUBLISH_REQUIRE_SEPARATE_PHASE5_REVIEWER=true` (`APPROVER_CANNOT_BE_PHASE5_REVIEWER`).

The request body must echo and match every currently bound fact (`github_repo_id`, `base_commit_sha`, `patch_version_id`, `patch_sha256`, `validation_run_id`, `report_sha256`, `validation_outcome`). Any mismatch returns `409 Conflict` with `BOUND_FACT_MISMATCH:<field>`.

For `VERIFIED_WITH_WARNINGS`:
- Requires `PUBLISH_ALLOW_WARNINGS=true` (`403 WARNINGS_DISALLOWED_BY_POLICY` otherwise).
- Requires `dev_isolation_acknowledged: true` when `development_only_isolation` is true (`403 DEV_ISOLATION_ACK_REQUIRED` otherwise).

Every recorded `APPROVED` authorization receives an explicit `expires_at` (`PUBLISH_AUTHORIZATION_TTL_HOURS`, default 24 h). Revoking appends an immutable `REVOKED` row and transitions the publication to `REVOKED`.

## Rate Limits & Error Codes

- `POST /publications` enforces both a per-user token-bucket rate limit (`PUBLISH_RATE_LIMIT_PER_MINUTE`, default 10/min) and a 24-hour per-user cap (`PUBLISH_DAILY_CAP_PER_USER`, default 20/day), returning `429 Too Many Requests` with `Retry-After`.
- Request schemas use `extra="forbid"`; validation failures return `422` without echoing untrusted input values.
- Common error codes: `CROSS_REPOSITORY_ACCESS_DENIED` (`403`), `REPOSITORY_UNAVAILABLE` (`403`), `PUBLICATION_INELIGIBLE` (`422`), `BOUND_FACT_MISMATCH` (`409`), `APPROVAL_DENIED` (`403`), `GITHUB_NOT_CONFIGURED` (`503`).
- AEGIS never exposes installation tokens, private keys, webhook secrets, or raw GitHub error bodies in any API response, and exposes **no** merge, PR approval, or force-push endpoints.
