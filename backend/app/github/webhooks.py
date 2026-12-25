"""GitHub webhook HMAC-SHA256 verification and idempotent event synchronization (G5).

Security invariants:
- ``verify_webhook_signature`` runs on the raw bytes BEFORE any JSON parsing
  using ``hmac.compare_digest`` (constant-time).
- Never logs raw webhook payloads, headers containing secrets, or webhook secrets.
- Enforces monotonic timestamp ordering (stale events cannot overwrite newer state).
- Re-verifies sensitive CLOSED and MERGED PR transitions via the GitHub API.
- Never infers that one approving review satisfies branch-protection requirements.
- Never merges, approves, or mutates any PR or repository.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import logging
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.github.audit import record_github_audit_event
from app.github.client import GitHubClient
from app.models.github import (
    GitHubCheckRun,
    GitHubInstallation,
    GitHubInstallationStatus,
    GitHubPullRequest,
    GitHubPullRequestReview,
    GitHubRepository,
    GitHubWebhookDelivery,
    PullRequestState,
    WebhookDeliveryStatus,
)

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SUPPORTED_WEBHOOK_EVENTS: frozenset[str] = frozenset(
    {
        "installation",
        "installation_repositories",
        "pull_request",
        "pull_request_review",
        "check_run",
    }
)


@dataclass(frozen=True)
class WebhookProcessResult:
    delivery_id: str
    event_name: str
    status: WebhookDeliveryStatus
    detail: str
    skipped_duplicate: bool = False


def compute_webhook_signature(secret: str, raw_body: bytes) -> str:
    """Compute GitHub's ``sha256=<hex>`` HMAC-SHA256 signature over raw bytes."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(
    secret: str,
    raw_body: bytes,
    signature_header: str | None,
) -> bool:
    """Verify ``X-Hub-Signature-256`` in constant time before JSON parsing."""
    if not secret or not signature_header:
        return False
    provided = signature_header.strip()
    if not provided.startswith("sha256="):
        return False
    hex_part = provided.removeprefix("sha256=").lower()
    if not _HEX64_RE.fullmatch(hex_part):
        return False
    expected = compute_webhook_signature(secret, raw_body)
    return hmac.compare_digest(expected, f"sha256={hex_part}")


def _parse_iso_dt(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _find_pr_for_payload(
    db: Session,
    *,
    github_pr_id: int | None = None,
    github_repo_id: int | None = None,
    pr_number: int | None = None,
    head_sha: str | None = None,
) -> GitHubPullRequest | None:
    if github_pr_id is not None:
        pr = db.scalar(
            select(GitHubPullRequest).where(GitHubPullRequest.github_pr_id == int(github_pr_id))
        )
        if pr is not None:
            return pr
    if github_repo_id is not None and pr_number is not None:
        gh_repo = db.scalar(
            select(GitHubRepository).where(GitHubRepository.github_repo_id == int(github_repo_id))
        )
        if gh_repo is not None:
            pr = db.scalar(
                select(GitHubPullRequest).where(
                    GitHubPullRequest.github_repository_id == gh_repo.id,
                    GitHubPullRequest.pr_number == int(pr_number),
                )
            )
            if pr is not None:
                return pr
    if head_sha:
        return db.scalar(
            select(GitHubPullRequest).where(GitHubPullRequest.head_sha == str(head_sha))
        )
    return None


def _recompute_review_state(db: Session, pull_request_id: int) -> str:
    """Conservatively summarize observed reviews without ever claiming merge readiness."""
    rows = list(
        db.scalars(
            select(GitHubPullRequestReview)
            .where(GitHubPullRequestReview.pull_request_id == pull_request_id)
            .order_by(GitHubPullRequestReview.submitted_at.asc(), GitHubPullRequestReview.id.asc())
        )
    )
    if not rows:
        return "PENDING"
    latest_by_reviewer: dict[str, str] = {}
    for row in rows:
        state_up = (row.state or "").upper()
        if state_up in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED", "COMMENTED"):
            latest_by_reviewer[row.reviewer_login.lower()] = state_up
    states = set(latest_by_reviewer.values())
    if "CHANGES_REQUESTED" in states:
        return "CHANGES_REQUESTED"
    if "APPROVED" in states:
        # Never infer that a single approval satisfies all branch-protection rules.
        return "APPROVED_RECORDED"
    if "COMMENTED" in states:
        return "COMMENTED"
    return "PENDING"


def _recompute_checks_state(db: Session, pull_request_id: int, head_sha: str) -> str:
    rows = list(
        db.scalars(
            select(GitHubCheckRun).where(
                GitHubCheckRun.pull_request_id == pull_request_id,
                GitHubCheckRun.head_sha == head_sha,
            )
        )
    )
    if not rows:
        return "PENDING"
    fail_conclusions = {"failure", "timed_out", "cancelled", "action_required", "startup_failure"}
    if any((r.conclusion or "").lower() in fail_conclusions for r in rows):
        return "FAILED"
    if any((r.status or "").lower() != "completed" for r in rows):
        return "PENDING"
    return "SUCCESS"


def _handle_installation_event(
    db: Session,
    delivery_id: str,
    payload: dict[str, Any],
    now: datetime,
) -> tuple[WebhookDeliveryStatus, str]:
    action = str(payload.get("action") or "").lower()
    inst_obj = payload.get("installation") or {}
    gh_inst_id = inst_obj.get("id")
    if not gh_inst_id:
        return WebhookDeliveryStatus.IGNORED, "missing_installation_id"

    inst = db.scalar(
        select(GitHubInstallation).where(
            GitHubInstallation.github_installation_id == int(gh_inst_id)
        )
    )
    if inst is None:
        return WebhookDeliveryStatus.IGNORED, "unknown_installation"

    if action == "deleted":
        inst.status = GitHubInstallationStatus.REVOKED
        inst.revoked_at = now
        repos = list(
            db.scalars(
                select(GitHubRepository).where(GitHubRepository.installation_id == inst.id)
            )
        )
        for repo in repos:
            repo.is_active = False
    elif action == "suspend":
        inst.status = GitHubInstallationStatus.SUSPENDED
        inst.suspended_at = now
    elif action in ("unsuspend", "created"):
        inst.status = GitHubInstallationStatus.ACTIVE
        inst.suspended_at = None
    else:
        return WebhookDeliveryStatus.IGNORED, f"unhandled_installation_action:{action}"

    record_github_audit_event(
        db,
        correlation_id=delivery_id,
        actor_type="WEBHOOK",
        action=f"webhook_installation_{action}",
        outcome=inst.status.value,
        installation_id=inst.id,
        details={"github_installation_id": int(gh_inst_id), "action": action},
    )
    return WebhookDeliveryStatus.PROCESSED, f"installation_{action}"


def _handle_installation_repositories_event(
    db: Session,
    delivery_id: str,
    payload: dict[str, Any],
) -> tuple[WebhookDeliveryStatus, str]:
    action = str(payload.get("action") or "").lower()
    inst_obj = payload.get("installation") or {}
    gh_inst_id = inst_obj.get("id")
    if not gh_inst_id:
        return WebhookDeliveryStatus.IGNORED, "missing_installation_id"

    inst = db.scalar(
        select(GitHubInstallation).where(
            GitHubInstallation.github_installation_id == int(gh_inst_id)
        )
    )
    if inst is None:
        return WebhookDeliveryStatus.IGNORED, "unknown_installation"

    removed_ids = {
        int(r["id"]) for r in (payload.get("repositories_removed") or []) if isinstance(r, dict) and r.get("id")
    }
    added_ids = {
        int(r["id"]) for r in (payload.get("repositories_added") or []) if isinstance(r, dict) and r.get("id")
    }

    changed = 0
    if removed_ids:
        for repo in db.scalars(
            select(GitHubRepository).where(
                GitHubRepository.installation_id == inst.id,
                GitHubRepository.github_repo_id.in_(removed_ids),
            )
        ):
            repo.is_active = False
            changed += 1
    if added_ids:
        for repo in db.scalars(
            select(GitHubRepository).where(
                GitHubRepository.installation_id == inst.id,
                GitHubRepository.github_repo_id.in_(added_ids),
            )
        ):
            repo.is_active = True
            changed += 1

    record_github_audit_event(
        db,
        correlation_id=delivery_id,
        actor_type="WEBHOOK",
        action=f"webhook_installation_repositories_{action or 'updated'}",
        outcome="PROCESSED",
        installation_id=inst.id,
        details={
            "removed_count": len(removed_ids),
            "added_count": len(added_ids),
            "updated_local_repos": changed,
        },
    )
    return WebhookDeliveryStatus.PROCESSED, "installation_repositories_synced"


def _handle_pull_request_event(
    db: Session,
    delivery_id: str,
    payload: dict[str, Any],
    *,
    github_client: GitHubClient | None,
) -> tuple[WebhookDeliveryStatus, str]:
    action = str(payload.get("action") or "").lower()
    pr_obj = payload.get("pull_request") or {}
    repo_obj = payload.get("repository") or {}
    gh_pr_id = pr_obj.get("id")
    pr_number = pr_obj.get("number") or payload.get("number")
    gh_repo_id = repo_obj.get("id")

    pr_row = _find_pr_for_payload(
        db,
        github_pr_id=int(gh_pr_id) if gh_pr_id else None,
        github_repo_id=int(gh_repo_id) if gh_repo_id else None,
        pr_number=int(pr_number) if pr_number else None,
    )
    if pr_row is None:
        return WebhookDeliveryStatus.IGNORED, "untracked_pull_request"

    event_updated_at = _parse_iso_dt(pr_obj.get("updated_at"))
    existing_updated_at = _ensure_utc(pr_row.github_updated_at)
    if (
        event_updated_at is not None
        and existing_updated_at is not None
        and event_updated_at < existing_updated_at
    ):
        record_github_audit_event(
            db,
            correlation_id=delivery_id,
            actor_type="WEBHOOK",
            action="webhook_stale_pr_event_ignored",
            outcome="IGNORED",
            github_repository_id=pr_row.github_repository_id,
            publication_id=pr_row.publication_id,
            pull_request_id=pr_row.id,
            details={"action": action},
        )
        return WebhookDeliveryStatus.IGNORED, "stale_pull_request_event"

    # Re-verify sensitive CLOSED / MERGED transitions via GitHub API (never blindly trust webhook)
    raw_state = str(pr_obj.get("state") or "").lower()
    raw_merged = bool(pr_obj.get("merged", False))
    verified_obj = dict(pr_obj)
    api_verified = False

    if (action == "closed" or raw_state == "closed" or raw_merged) and github_client is not None:
        gh_repo = db.get(GitHubRepository, pr_row.github_repository_id)
        inst = db.get(GitHubInstallation, gh_repo.installation_id) if gh_repo else None
        if gh_repo is not None and inst is not None:
            api_pr = github_client.get_pull_request(
                inst.github_installation_id,
                gh_repo.owner,
                gh_repo.repo_name,
                pr_row.pr_number,
            )
            verified_obj = dict(api_pr)
            api_verified = True

    final_state_raw = str(verified_obj.get("state") or raw_state or "open").lower()
    final_merged = bool(verified_obj.get("merged", False))
    final_draft = bool(verified_obj.get("draft", pr_row.is_draft))
    final_updated_at = _parse_iso_dt(verified_obj.get("updated_at")) or event_updated_at

    if (
        final_updated_at is not None
        and existing_updated_at is not None
        and final_updated_at < existing_updated_at
    ):
        return WebhookDeliveryStatus.IGNORED, "stale_after_api_verify"

    if final_merged:
        pr_row.state = PullRequestState.MERGED
        pr_row.merged_externally = True
        pr_row.is_draft = False
        pr_row.merged_at = _parse_iso_dt(verified_obj.get("merged_at")) or final_updated_at
        pr_row.closed_at = _parse_iso_dt(verified_obj.get("closed_at")) or pr_row.merged_at
    elif final_state_raw == "closed":
        pr_row.state = PullRequestState.CLOSED
        pr_row.merged_externally = False
        pr_row.is_draft = False
        pr_row.closed_at = _parse_iso_dt(verified_obj.get("closed_at")) or final_updated_at
    else:
        pr_row.state = PullRequestState.DRAFT if final_draft else PullRequestState.OPEN
        pr_row.is_draft = final_draft
        pr_row.merged_externally = False
        pr_row.closed_at = None

    head_sha = str((verified_obj.get("head") or {}).get("sha") or "")
    if 7 <= len(head_sha) <= 40:
        pr_row.head_sha = head_sha
    title = verified_obj.get("title")
    if isinstance(title, str) and title.strip():
        pr_row.title = title[:512]
    if final_updated_at is not None:
        pr_row.github_updated_at = final_updated_at

    record_github_audit_event(
        db,
        correlation_id=delivery_id,
        actor_type="WEBHOOK",
        action=f"webhook_pr_{action or 'synced'}",
        outcome=pr_row.state.value,
        github_repository_id=pr_row.github_repository_id,
        publication_id=pr_row.publication_id,
        pull_request_id=pr_row.id,
        details={
            "pr_number": pr_row.pr_number,
            "state": pr_row.state.value,
            "merged_externally": pr_row.merged_externally,
            "api_verified": api_verified,
        },
    )
    return WebhookDeliveryStatus.PROCESSED, f"pr_{pr_row.state.value.lower()}"


def _handle_pull_request_review_event(
    db: Session,
    delivery_id: str,
    payload: dict[str, Any],
) -> tuple[WebhookDeliveryStatus, str]:
    review_obj = payload.get("review") or {}
    pr_obj = payload.get("pull_request") or {}
    repo_obj = payload.get("repository") or {}
    gh_review_id = review_obj.get("id")
    if not gh_review_id:
        return WebhookDeliveryStatus.IGNORED, "missing_review_id"

    pr_row = _find_pr_for_payload(
        db,
        github_pr_id=int(pr_obj["id"]) if pr_obj.get("id") else None,
        github_repo_id=int(repo_obj["id"]) if repo_obj.get("id") else None,
        pr_number=int(pr_obj["number"]) if pr_obj.get("number") else None,
    )
    if pr_row is None:
        return WebhookDeliveryStatus.IGNORED, "untracked_pull_request"

    submitted_at = _parse_iso_dt(review_obj.get("submitted_at"))
    reviewer_login = str(((review_obj.get("user") or {}).get("login")) or "unknown")[:255]
    state = str(review_obj.get("state") or "COMMENTED").upper()[:64]
    commit_sha = review_obj.get("commit_id")
    commit_sha_clean = str(commit_sha)[:40] if commit_sha else None

    existing = db.scalar(
        select(GitHubPullRequestReview).where(
            GitHubPullRequestReview.github_review_id == int(gh_review_id)
        )
    )
    if existing is None:
        db.add(
            GitHubPullRequestReview(
                pull_request_id=pr_row.id,
                github_review_id=int(gh_review_id),
                reviewer_login=reviewer_login,
                state=state,
                commit_sha=commit_sha_clean,
                submitted_at=submitted_at,
            )
        )
        db.flush()
    else:
        existing_sub = _ensure_utc(existing.submitted_at)
        if submitted_at is not None and existing_sub is not None and submitted_at < existing_sub:
            return WebhookDeliveryStatus.IGNORED, "stale_review_event"
        existing.state = state
        existing.commit_sha = commit_sha_clean or existing.commit_sha
        if submitted_at is not None:
            existing.submitted_at = submitted_at
        db.flush()

    pr_row.review_state = _recompute_review_state(db, pr_row.id)
    record_github_audit_event(
        db,
        correlation_id=delivery_id,
        actor_type="WEBHOOK",
        action="webhook_pr_review_synced",
        outcome=pr_row.review_state,
        github_repository_id=pr_row.github_repository_id,
        publication_id=pr_row.publication_id,
        pull_request_id=pr_row.id,
        details={"github_review_id": int(gh_review_id), "review_state": pr_row.review_state},
    )
    return WebhookDeliveryStatus.PROCESSED, "review_synced"


def _handle_check_run_event(
    db: Session,
    delivery_id: str,
    payload: dict[str, Any],
) -> tuple[WebhookDeliveryStatus, str]:
    cr_obj = payload.get("check_run") or {}
    repo_obj = payload.get("repository") or {}
    gh_check_id = cr_obj.get("id")
    head_sha = str(cr_obj.get("head_sha") or "")
    if not gh_check_id or not head_sha:
        return WebhookDeliveryStatus.IGNORED, "missing_check_run_fields"

    pr_number: int | None = None
    prs_list = cr_obj.get("pull_requests") or []
    if isinstance(prs_list, list) and prs_list and isinstance(prs_list[0], dict):
        raw_num = prs_list[0].get("number")
        if raw_num:
            pr_number = int(raw_num)

    pr_row = _find_pr_for_payload(
        db,
        github_repo_id=int(repo_obj["id"]) if repo_obj.get("id") else None,
        pr_number=pr_number,
        head_sha=head_sha,
    )
    if pr_row is None:
        return WebhookDeliveryStatus.IGNORED, "untracked_check_run"

    completed_at = _parse_iso_dt(cr_obj.get("completed_at"))
    name = str(cr_obj.get("name") or "check")[:255]
    status_str = str(cr_obj.get("status") or "queued").lower()[:64]
    conclusion_raw = cr_obj.get("conclusion")
    conclusion_str = str(conclusion_raw).lower()[:64] if conclusion_raw else None
    details_url = str(cr_obj.get("details_url") or "")[:512] or None

    existing = db.scalar(
        select(GitHubCheckRun).where(
            GitHubCheckRun.github_check_run_id == int(gh_check_id)
        )
    )
    if existing is None:
        db.add(
            GitHubCheckRun(
                pull_request_id=pr_row.id,
                github_check_run_id=int(gh_check_id),
                name=name,
                head_sha=head_sha[:40],
                status=status_str,
                conclusion=conclusion_str,
                details_url=details_url,
                completed_at=completed_at,
            )
        )
        db.flush()
    else:
        existing_comp = _ensure_utc(existing.completed_at)
        if completed_at is not None and existing_comp is not None and completed_at < existing_comp:
            return WebhookDeliveryStatus.IGNORED, "stale_check_run_event"
        # Do not let an earlier 'queued'/'in_progress' event overwrite an already 'completed' run
        if existing.status == "completed" and status_str != "completed":
            return WebhookDeliveryStatus.IGNORED, "stale_check_run_regression"
        existing.status = status_str
        existing.conclusion = conclusion_str
        existing.details_url = details_url or existing.details_url
        if completed_at is not None:
            existing.completed_at = completed_at
        db.flush()

    pr_row.checks_state = _recompute_checks_state(db, pr_row.id, pr_row.head_sha)
    record_github_audit_event(
        db,
        correlation_id=delivery_id,
        actor_type="WEBHOOK",
        action="webhook_check_run_synced",
        outcome=pr_row.checks_state,
        github_repository_id=pr_row.github_repository_id,
        publication_id=pr_row.publication_id,
        pull_request_id=pr_row.id,
        details={
            "github_check_run_id": int(gh_check_id),
            "check_status": status_str,
            "checks_state": pr_row.checks_state,
        },
    )
    return WebhookDeliveryStatus.PROCESSED, "check_run_synced"


def process_github_webhook_event(
    *,
    delivery_id: str,
    event_name: str,
    payload: dict[str, Any],
    session_factory: sessionmaker[Session],
    github_client: GitHubClient | None = None,
    clock: Clock | None = None,
) -> WebhookProcessResult:
    """Idempotently process one verified GitHub webhook delivery in a single DB transaction."""
    clk: Clock = clock or (lambda: datetime.now(timezone.utc))
    now = clk()

    with session_factory() as db:
        stmt = select(GitHubWebhookDelivery).where(
            GitHubWebhookDelivery.delivery_id == delivery_id
        )
        bind = db.get_bind()
        if bind is not None and not str(getattr(bind, "url", "")).startswith("sqlite"):
            stmt = stmt.with_for_update()
        delivery = db.scalar(stmt)
        if delivery is None:
            raise ValueError(f"GitHubWebhookDelivery {delivery_id!r} not found")

        if delivery.status in (WebhookDeliveryStatus.PROCESSED, WebhookDeliveryStatus.IGNORED):
            return WebhookProcessResult(
                delivery_id=delivery_id,
                event_name=event_name,
                status=delivery.status,
                detail="already_processed",
                skipped_duplicate=True,
            )

        ev = event_name.strip().lower()
        if ev == "installation":
            st, detail = _handle_installation_event(db, delivery_id, payload, now)
        elif ev == "installation_repositories":
            st, detail = _handle_installation_repositories_event(db, delivery_id, payload)
        elif ev == "pull_request":
            st, detail = _handle_pull_request_event(
                db, delivery_id, payload, github_client=github_client
            )
        elif ev == "pull_request_review":
            st, detail = _handle_pull_request_review_event(db, delivery_id, payload)
        elif ev == "check_run":
            st, detail = _handle_check_run_event(db, delivery_id, payload)
        else:
            st, detail = WebhookDeliveryStatus.IGNORED, f"unsupported_event:{ev}"

        delivery.status = st
        delivery.processed_at = now
        db.commit()
        return WebhookProcessResult(
            delivery_id=delivery_id,
            event_name=ev,
            status=st,
            detail=detail,
        )
