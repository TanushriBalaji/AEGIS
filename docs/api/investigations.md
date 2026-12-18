# AEGIS Phase 4 API: Investigations & Repositories

All Phase 4 endpoints require JWT Bearer authentication (`Authorization: Bearer <token>`). Ingestion API keys (`X-API-Key`) and inactive users are rejected with `401 Unauthorized`. Validation errors (`422`) never echo raw user input.

## Access Control (RBAC, D13)

- **Analyst (`analyst`)**: Trigger investigations, read investigations/hypotheses/evidence/report/handoff, submit feedback, cancel investigations they triggered, list/read repositories and index status.
- **Admin (`admin`)**: Inherits all Analyst permissions, plus register repositories, trigger repository indexing, and cancel **any** investigation.

## Pagination

All list endpoints accept `limit` (default `50`, min `1`, max `200`) and `offset` (default `0`, min `0`), returning `{ "items": [...], "total": int, "limit": int, "offset": int }`.

---

## Investigation Endpoints

| Method | Path | Role | Status | Description |
|---|---|---|---|---|
| `POST` | `/api/v1/incidents/{incident_id}/investigate` | Analyst / Admin | `202` | Enqueue an async investigation via RabbitMQ (`aegis.investigation`). Enforces per-user rate limit (`429`), daily cap (`429`), and one active investigation per incident (`409`). |
| `GET` | `/api/v1/investigations` | Analyst / Admin | `200` | List investigations with optional filters: `incident_id`, `status`, `confidence`, `completed_without_llm`. |
| `GET` | `/api/v1/investigations/{investigation_id}` | Analyst / Admin | `200` | Get investigation metadata, status, budgets/usage, confidence, and sanitized summary. |
| `GET` | `/api/v1/investigations/{investigation_id}/hypotheses` | Analyst / Admin | `200` | Paginated ranked hypotheses with deterministic confidence breakdowns, verified evidence IDs, and code references. |
| `GET` | `/api/v1/investigations/{investigation_id}/evidence` | Analyst / Admin | `200` | Paginated provenance-hashed evidence records with sanitized, truncated excerpts (`<= 600` chars). |
| `GET` | `/api/v1/investigations/{investigation_id}/report` | Analyst / Admin | `200` | Structured persisted investigation report (observed facts, unknowns, rejected hypotheses, Git summary). |
| `GET` | `/api/v1/investigations/{investigation_id}/handoff` | Analyst / Admin | `200` | **Read-only** structured Phase 5 handoff (`read_only: true`, `phase5_execution_enabled: false`) with selected hypothesis, confidence, evidence refs, repo metadata, files, symbols, sanitized truncated excerpts, commits, recommended actions/tests, uncertainties, and security notes. |
| `POST` | `/api/v1/investigations/{investigation_id}/feedback` | Analyst / Admin | `201` | Record human annotation (`USEFUL`, `INCORRECT`, `NEEDS_MORE_INVESTIGATION`, `CONFIRM_ROOT_CAUSE`, optional `hypothesis_id` and `comment`). Never alters incident status, rules, or permissions. |
| `POST` | `/api/v1/investigations/{investigation_id}/cancel` | Analyst (own) / Admin (any) | `200` | Sets `cancel_requested = true` (and immediately transitions `QUEUED` investigations to `CANCELLED`). |

---

## Repository Endpoints

| Method | Path | Role | Status | Description |
|---|---|---|---|---|
| `GET` | `/api/v1/repositories` | Analyst / Admin | `200` | List registered repositories. |
| `POST` | `/api/v1/repositories` | **Admin only** | `201` | Register a repository by single allowlisted name under `INVESTIGATION_REPO_ROOT` (`/repos`). Rejects path traversal, symlink escape, non-allowlisted names, and traversal in `path_mappings`. |
| `GET` | `/api/v1/repositories/{repository_id}` | Analyst / Admin | `200` | Get repository metadata and indexing status. |
| `POST` | `/api/v1/repositories/{repository_id}/index` | **Admin only** | `202` | Queue an asynchronous incremental repository index run. |
| `GET` | `/api/v1/repositories/{repository_id}/index-status` | Analyst / Admin | `200` | Get repository index status and latest `RepositoryIndexRun` metrics. |
