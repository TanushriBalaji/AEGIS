# GitHub App Setup & Manual Live Verification Procedure

> **IMPORTANT — NOT VERIFIED:** Real GitHub App setup, installation token exchange against `https://api.github.com`, live Pull Request creation, and live webhook delivery from GitHub are **NOT VERIFIED — requires manual setup and testing by the repository owner.** Automated verification in this repository uses only the local Fake GitHub Server (`backend/tests/support/fake_github/`).

## 1. GitHub App Permissions & Subscribed Webhook Events

See also [permissions.md](permissions.md). Configure the GitHub App with least-privilege permissions only:

- **Repository permissions:**
  - `Metadata`: Read-only
  - `Contents`: Read & write (for Git Database API blobs, trees, commits, and non-force branch refs)
  - `Pull requests`: Read & write (for opening draft PRs and reading PR/review state; AEGIS never merges or approves)
  - `Checks`: Read-only (for observing external CI check runs)
- **Explicitly NOT granted:** Administration, Branch Protection, Workflows, Actions write, Deployments, Merge/Auto-merge.
- **Subscribed Webhook Events:**
  - `installation`
  - `installation_repositories`
  - `pull_request`
  - `pull_request_review`
  - `check_run`

## 2. Environment Configuration (`.env`)

Phase 7 degrades cleanly when unset: the backend starts normally and GitHub webhook/publishing endpoints return `503 GITHUB_NOT_CONFIGURED`.

Set these variables in `.env` (never commit `.env` or private keys):

```dotenv
GITHUB_API_BASE_URL=https://api.github.com
GITHUB_APP_ID=<numeric-app-id>
# Supply either a mounted secret file path (recommended) or PEM text:
GITHUB_APP_PRIVATE_KEY_PATH=/run/secrets/github_app_private_key.pem
GITHUB_WEBHOOK_SECRET=<high-entropy-random-secret>
GITHUB_BOT_NAME=aegis-bot[bot]
GITHUB_BOT_EMAIL=aegis-bot[bot]@users.noreply.github.com
PUBLISH_ALLOW_WARNINGS=false
PUBLISH_MAX_VALIDATION_AGE_HOURS=24
PUBLISH_AUTHORIZATION_TTL_HOURS=24
PUBLISH_REQUIRE_SEPARATE_PHASE5_REVIEWER=true
PUBLISH_RATE_LIMIT_PER_MINUTE=10
PUBLISH_DAILY_CAP_PER_USER=20
PUBLISH_BRANCH_PREFIX=aegis/fix
```

## 3. Admin Installation & Repository Registration

1. Install the GitHub App onto a dedicated **test/staging repository** (never start on a production repository).
2. As an AEGIS `admin` user (JWT), register the installation:
   - `POST /api/v1/integrations/github/installations` with `github_installation_id`, `account_login`, `account_type`.
3. Map the immutable GitHub repository ID to the Phase 4–6 local repository record:
   - `POST /api/v1/integrations/github/repositories` with `installation_id`, `github_repo_id`, `local_repository_id`, `owner`, `repo_name`, `default_branch`.

## 4. Manual Live Verification Checklist (**NOT VERIFIED**)

Perform these steps manually against a throwaway test repository:
1. Configure the GitHub App webhook URL to `https://<your-public-https-ingress>/api/v1/integrations/github/webhooks` with `application/json` and `GITHUB_WEBHOOK_SECRET`.
2. Send a test webhook delivery and verify `202 Accepted` and a `PROCESSED` row in `github_webhook_deliveries`.
3. Redeliver the same webhook from GitHub UI and verify `200 {"status": "duplicate"}`.
4. Complete a Phase 6 validated patch on the test repo, request a publication (`POST /publications`), approve it with a separate `admin` account (`POST /publications/{id}/approve`), and confirm a single draft PR opens on GitHub with the exact base commit as sole parent.
5. Submit a review and close/merge the PR manually on GitHub; verify `github_pull_requests`, `github_pull_request_reviews`, and `github_check_runs` sync accurately without AEGIS performing any merge or approval.
