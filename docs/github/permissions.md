# Phase 7 GitHub App — Required & Forbidden Permissions

AEGIS connects to GitHub exclusively as a **GitHub App** using short-lived RS256 App JWTs (9-minute TTL) exchanged for in-memory installation access tokens (1-hour TTL, refreshed before expiry, never persisted or logged).

## Minimum Required Repository Permissions

| Permission | Access Level | Justification |
|---|---|---|
| **Metadata** | Read-only | Mandatory for GitHub Apps; inspect repository identity, default branch, and visibility. |
| **Contents** | Read & Write | Read base-commit file contents and create blobs, trees, commits, and new `refs/heads/*` branches via the Git Database API (no force-push, no ref PATCH). |
| **Pull requests** | Read & Write | Open Pull Requests for human review and read PR state/reviews during reconciliation and webhook sync. |
| **Checks** | Read-only | Mirror external CI check-run status as read-only observation (AEGIS never publishes or overrides checks). |

## Required Webhook Events

- `installation` — track installation creation, suspension, unsuspension, and deletion/revocation.
- `installation_repositories` — track repositories added to or removed from an installation.
- `pull_request` — mirror PR state (`OPEN`, `DRAFT`, `CLOSED`, `MERGED`), re-verified via GitHub API on sensitive transitions.
- `pull_request_review` — mirror human review state as read-only observation.
- `check_run` — mirror external CI check outcomes as read-only observation.

## Explicitly Forbidden Permissions & Actions

Do **NOT** grant any of the following permissions to the AEGIS GitHub App:
- `Administration` (branch protection, repo settings, deletion)
- `Workflows` / `Actions` (modifying `.github/workflows/` or triggering pipelines)
- `Deployments` / `Environments`
- `Statuses` (write) / `Checks` (write)
- `Secrets` / `Variables`

By design, AEGIS **never** calls GitHub merge endpoints, **never** approves PRs, **never** uses `force=true` or `PATCH /git/refs/*`, and **never** pushes to default/protected branches.
