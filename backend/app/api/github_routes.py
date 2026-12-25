"""Phase 7 GitHub Integration & Guarded Publishing REST APIs (Milestone G6).

Security invariants:
- JWT authentication only (``require_role``); ingestion keys are rejected everywhere.
- Static routes are registered BEFORE parameterized routes.
- Strict Pydantic request schemas (``extra="forbid"``); no input echo in errors.
- Never returns installation tokens, private keys, webhook secrets, or raw GitHub errors.
- Enforces separation of duties, exact fact-bound approval, repository access,
  per-user rate limits, daily publication caps, and transaction-safe audit logging.
- Never merges, approves, or deploys PRs on GitHub.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import secrets
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.core.config import get_settings
from app.database.connection import get_db
from app.github.audit import record_github_audit_event
from app.github.authorization import (
    AuthorizationRecord,
    BoundPublicationFacts,
    validate_approval_request,
    verify_active_authorization,
)
from app.github.branch_policy import BranchNameError, generate_branch_name
from app.github.eligibility import (
    EligibilityInput,
    EligibilityPolicy,
    evaluate_publication_eligibility,
)
from app.github.lifecycle import (
    InvalidPublicationTransitionError,
    validate_publication_transition,
)
from app.github.publisher import _build_phase6_handoff_for_recheck
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.investigation.evidence import sanitize_plain_text
from app.messaging.github_topology import GitHubTransport
from app.models.github import (
    ACTIVE_PUBLICATION_STATUSES,
    AuthorizationDecision,
    GitHubCheckRun,
    GitHubInstallation,
    GitHubInstallationStatus,
    GitHubPublication,
    GitHubPublicationAuthorization,
    GitHubPullRequest,
    GitHubPullRequestReview,
    GitHubRepository,
    PublicationEligibilityOutcome,
    PublicationStatus,
    PullRequestState,
)
from app.models.investigation import Repository
from app.models.remediation import (
    PatchVersion,
    ProposalReview,
    RemediationPlan,
    RemediationProposal,
    ReviewDecision,
)
from app.models.user import User
from app.models.validation import ValidationReport, ValidationRun

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/integrations/github", tags=["github-integration"])


# --- Strict Pydantic Request Schemas (extra="forbid") ---


class RegisterInstallationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    github_installation_id: int = Field(gt=0)
    account_login: str = Field(min_length=1, max_length=255)
    account_type: str = Field(default="Organization", min_length=1, max_length=32)

    @field_validator("account_login", "account_type")
    @classmethod
    def clean_str(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=255)
        if not cleaned:
            raise ValueError("value must not be blank")
        return cleaned


class RegisterRepositoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    installation_id: int = Field(gt=0)
    github_repo_id: int = Field(gt=0)
    local_repository_id: int | None = Field(default=None, gt=0)
    owner: str = Field(min_length=1, max_length=255)
    repo_name: str = Field(min_length=1, max_length=255)
    default_branch: str = Field(default="main", min_length=1, max_length=255)
    is_private: bool = True

    @field_validator("owner", "repo_name", "default_branch")
    @classmethod
    def clean_ident(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=255)
        if not cleaned or ".." in cleaned or "\x00" in cleaned:
            raise ValueError("invalid repository identifier")
        return cleaned


class CreatePublicationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    github_repository_id: int = Field(gt=0)
    validation_run_id: int = Field(gt=0)
    base_branch: str | None = Field(default=None, min_length=1, max_length=255)
    is_test: bool = False


class ApprovePublicationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    github_repo_id: int = Field(gt=0)
    base_commit_sha: str = Field(min_length=7, max_length=40)
    patch_version_id: int = Field(gt=0)
    patch_sha256: str = Field(min_length=64, max_length=64)
    validation_run_id: int = Field(gt=0)
    report_sha256: str = Field(min_length=64, max_length=64)
    validation_outcome: str = Field(min_length=1, max_length=64)
    dev_isolation_acknowledged: bool = False
    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=1000)
        if not cleaned:
            raise ValueError("reason must not be blank")
        return cleaned


class DecisionReasonRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=1000)
        if not cleaned:
            raise ValueError("reason must not be blank")
        return cleaned


# --- Helpers ---


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _enforce_publish_rate_limit(request: Request, current_user: User) -> None:
    limiter: TokenBucketRateLimiter | None = getattr(
        request.app.state, "publish_rate_limiter", None
    )
    if limiter is None:
        return
    allowed, retry_after = limiter.allow(f"github-publish:user:{current_user.id}")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Publication request rate limit exceeded. Please retry later.",
            headers={"Retry-After": str(max(1, retry_after))},
        )


def _enforce_publish_daily_cap(db: Session, current_user: User) -> None:
    cfg = get_settings()
    since = _utc_now() - timedelta(hours=24)
    count = (
        db.scalar(
            select(func.count(GitHubPublication.id)).where(
                GitHubPublication.requested_by == current_user.id,
                GitHubPublication.created_at >= since,
            )
        )
        or 0
    )
    if int(count) >= int(cfg.publish_daily_cap_per_user):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Daily publication request cap exceeded.",
            headers={"Retry-After": "3600"},
        )


def _ensure_repo_access(
    db: Session,
    gh_repo: GitHubRepository | None,
    current_user: User,
) -> GitHubRepository:
    if gh_repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    inst = db.get(GitHubInstallation, gh_repo.installation_id)
    if current_user.role != "admin":
        if not gh_repo.is_active or inst is None or inst.status != GitHubInstallationStatus.ACTIVE:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Repository access denied.",
            )
    return gh_repo


def _serialize_installation(inst: GitHubInstallation) -> dict[str, Any]:
    return {
        "id": inst.id,
        "github_installation_id": inst.github_installation_id,
        "account_login": inst.account_login,
        "account_type": inst.account_type,
        "status": inst.status.value,
        "connected_by": inst.connected_by,
        "suspended_at": inst.suspended_at.isoformat() if inst.suspended_at else None,
        "revoked_at": inst.revoked_at.isoformat() if inst.revoked_at else None,
        "created_at": inst.created_at.isoformat() if inst.created_at else None,
        "updated_at": inst.updated_at.isoformat() if inst.updated_at else None,
    }


def _serialize_repository(repo: GitHubRepository) -> dict[str, Any]:
    return {
        "id": repo.id,
        "installation_id": repo.installation_id,
        "github_repo_id": repo.github_repo_id,
        "local_repository_id": repo.local_repository_id,
        "owner": repo.owner,
        "repo_name": repo.repo_name,
        "full_name": repo.full_name,
        "default_branch": repo.default_branch,
        "is_private": repo.is_private,
        "is_active": repo.is_active,
        "connected_by": repo.connected_by,
        "created_at": repo.created_at.isoformat() if repo.created_at else None,
        "updated_at": repo.updated_at.isoformat() if repo.updated_at else None,
    }


def _serialize_authorization(row: GitHubPublicationAuthorization) -> dict[str, Any]:
    return {
        "id": row.id,
        "publication_id": row.publication_id,
        "decision": row.decision.value,
        "actor_user_id": row.actor_user_id,
        "github_repo_id": row.github_repo_id,
        "base_commit_sha": row.base_commit_sha,
        "patch_version_id": row.patch_version_id,
        "patch_sha256": row.patch_sha256,
        "validation_run_id": row.validation_run_id,
        "report_sha256": row.report_sha256,
        "validation_outcome": row.validation_outcome,
        "dev_isolation_acknowledged": row.dev_isolation_acknowledged,
        "reason": row.reason,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _serialize_publication(
    db: Session,
    pub: GitHubPublication,
    *,
    include_authorizations: bool = False,
) -> dict[str, Any]:
    gh_repo = db.get(GitHubRepository, pub.github_repository_id)
    bound_facts = {
        "github_repo_id": gh_repo.github_repo_id if gh_repo else None,
        "base_commit_sha": pub.base_commit_sha,
        "patch_version_id": pub.patch_version_id,
        "patch_sha256": pub.patch_sha256,
        "validation_run_id": pub.validation_run_id,
        "report_sha256": pub.report_sha256,
        "validation_outcome": pub.validation_outcome,
        "development_only_isolation": pub.development_only_isolation,
        "requester_user_id": pub.requested_by,
    }
    data: dict[str, Any] = {
        "id": pub.id,
        "publication_key": pub.publication_key,
        "github_repository_id": pub.github_repository_id,
        "proposal_id": pub.proposal_id,
        "patch_version_id": pub.patch_version_id,
        "validation_run_id": pub.validation_run_id,
        "incident_id": pub.incident_id,
        "investigation_id": pub.investigation_id,
        "status": pub.status.value,
        "eligibility_outcome": pub.eligibility_outcome.value if pub.eligibility_outcome else None,
        "eligibility_reasons": list(pub.eligibility_reasons or []),
        "base_branch": pub.base_branch,
        "base_commit_sha": pub.base_commit_sha,
        "branch_name": pub.branch_name,
        "branch_created": pub.branch_created,
        "commit_created": pub.commit_created,
        "pr_created": pub.pr_created,
        "published_commit_sha": pub.published_commit_sha,
        "pr_number": pub.pr_number,
        "pr_url": pub.pr_url,
        "requested_by": pub.requested_by,
        "is_test": pub.is_test,
        "error_class": pub.error_class,
        "error_message": pub.error_message,
        "bound_facts": bound_facts,
        "published_at": pub.published_at.isoformat() if pub.published_at else None,
        "created_at": pub.created_at.isoformat() if pub.created_at else None,
        "updated_at": pub.updated_at.isoformat() if pub.updated_at else None,
    }
    if include_authorizations:
        auth_rows = list(
            db.scalars(
                select(GitHubPublicationAuthorization)
                .where(GitHubPublicationAuthorization.publication_id == pub.id)
                .order_by(GitHubPublicationAuthorization.created_at.asc(), GitHubPublicationAuthorization.id.asc())
            )
        )
        data["authorizations"] = [_serialize_authorization(r) for r in auth_rows]
        if gh_repo is not None:
            records = [
                AuthorizationRecord(
                    decision=r.decision,
                    bound_facts=BoundPublicationFacts(
                        github_repo_id=r.github_repo_id,
                        base_commit_sha=r.base_commit_sha,
                        patch_version_id=r.patch_version_id,
                        patch_sha256=r.patch_sha256,
                        validation_run_id=r.validation_run_id,
                        report_sha256=r.report_sha256,
                        validation_outcome=r.validation_outcome,
                        development_only_isolation=pub.development_only_isolation,
                    ),
                    dev_isolation_acknowledged=r.dev_isolation_acknowledged,
                    actor_user_id=r.actor_user_id,
                    actor_role="admin",
                    expires_at=r.expires_at,
                    created_at=r.created_at,
                )
                for r in auth_rows
            ]
            current_bf = BoundPublicationFacts(
                github_repo_id=gh_repo.github_repo_id,
                base_commit_sha=pub.base_commit_sha,
                patch_version_id=pub.patch_version_id,
                patch_sha256=pub.patch_sha256,
                validation_run_id=pub.validation_run_id,
                report_sha256=pub.report_sha256,
                validation_outcome=pub.validation_outcome,
                development_only_isolation=pub.development_only_isolation,
            )
            auth_status = verify_active_authorization(records, current_facts=current_bf, clock=_utc_now)
            data["authorization_active"] = auth_status.valid
            data["authorization_reasons"] = list(auth_status.reason_codes)
    return data


def _serialize_pull_request(
    db: Session,
    pr: GitHubPullRequest,
    *,
    include_details: bool = False,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": pr.id,
        "publication_id": pr.publication_id,
        "github_repository_id": pr.github_repository_id,
        "github_pr_id": pr.github_pr_id,
        "pr_number": pr.pr_number,
        "title": pr.title,
        "html_url": pr.html_url,
        "head_branch": pr.head_branch,
        "head_sha": pr.head_sha,
        "base_branch": pr.base_branch,
        "base_sha": pr.base_sha,
        "state": pr.state.value,
        "review_state": pr.review_state,
        "checks_state": pr.checks_state,
        "is_draft": pr.is_draft,
        "merged_externally": pr.merged_externally,
        "merged_at": pr.merged_at.isoformat() if pr.merged_at else None,
        "closed_at": pr.closed_at.isoformat() if pr.closed_at else None,
        "github_updated_at": pr.github_updated_at.isoformat() if pr.github_updated_at else None,
        "created_at": pr.created_at.isoformat() if pr.created_at else None,
        "updated_at": pr.updated_at.isoformat() if pr.updated_at else None,
    }
    if include_details:
        reviews = list(
            db.scalars(
                select(GitHubPullRequestReview)
                .where(GitHubPullRequestReview.pull_request_id == pr.id)
                .order_by(GitHubPullRequestReview.submitted_at.asc(), GitHubPullRequestReview.id.asc())
            )
        )
        checks = list(
            db.scalars(
                select(GitHubCheckRun)
                .where(GitHubCheckRun.pull_request_id == pr.id)
                .order_by(GitHubCheckRun.created_at.asc(), GitHubCheckRun.id.asc())
            )
        )
        data["reviews"] = [
            {
                "id": r.id,
                "github_review_id": r.github_review_id,
                "reviewer_login": r.reviewer_login,
                "state": r.state,
                "commit_sha": r.commit_sha,
                "submitted_at": r.submitted_at.isoformat() if r.submitted_at else None,
            }
            for r in reviews
        ]
        data["check_runs"] = [
            {
                "id": c.id,
                "github_check_run_id": c.github_check_run_id,
                "name": c.name,
                "head_sha": c.head_sha,
                "status": c.status,
                "conclusion": c.conclusion,
                "details_url": c.details_url,
                "completed_at": c.completed_at.isoformat() if c.completed_at else None,
            }
            for c in checks
        ]
    return data


# =====================================================================
# 1. INSTALLATIONS (static routes before parameterized)
# =====================================================================


@router.get("/installations")
def list_installations(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(GitHubInstallation)
    if current_user.role != "admin":
        stmt = stmt.where(GitHubInstallation.status == GitHubInstallationStatus.ACTIVE)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(GitHubInstallation.id.desc()).offset(offset).limit(limit)
        )
    )
    return {
        "items": [_serialize_installation(r) for r in rows],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


@router.post("/installations", status_code=status.HTTP_201_CREATED)
def register_installation(
    body: RegisterInstallationRequest,
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    existing = db.scalar(
        select(GitHubInstallation).where(
            GitHubInstallation.github_installation_id == body.github_installation_id
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="GitHub installation is already registered.",
        )
    inst = GitHubInstallation(
        github_installation_id=body.github_installation_id,
        account_login=body.account_login,
        account_type=body.account_type,
        status=GitHubInstallationStatus.ACTIVE,
        connected_by=current_user.id,
    )
    db.add(inst)
    db.flush()
    record_github_audit_event(
        db,
        correlation_id=f"inst-{inst.github_installation_id}",
        actor_type="USER",
        actor_user_id=current_user.id,
        action="installation_registered",
        outcome="ACTIVE",
        installation_id=inst.id,
        details={"github_installation_id": inst.github_installation_id},
    )
    db.commit()
    db.refresh(inst)
    return _serialize_installation(inst)


@router.get("/installations/{installation_id}")
def get_installation(
    installation_id: int,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inst = db.get(GitHubInstallation, installation_id)
    if inst is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Installation not found.")
    if current_user.role != "admin" and inst.status != GitHubInstallationStatus.ACTIVE:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Installation access denied.")
    return _serialize_installation(inst)


# =====================================================================
# 2. REPOSITORIES (static routes before parameterized)
# =====================================================================


@router.get("/repositories")
def list_repositories(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    active_only: bool = False,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(GitHubRepository)
    if current_user.role != "admin" or active_only:
        stmt = stmt.join(
            GitHubInstallation, GitHubRepository.installation_id == GitHubInstallation.id
        ).where(
            GitHubRepository.is_active.is_(True),
            GitHubInstallation.status == GitHubInstallationStatus.ACTIVE,
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(GitHubRepository.id.desc()).offset(offset).limit(limit)
        )
    )
    return {
        "items": [_serialize_repository(r) for r in rows],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


@router.post("/repositories", status_code=status.HTTP_201_CREATED)
def register_repository(
    body: RegisterRepositoryRequest,
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inst = db.get(GitHubInstallation, body.installation_id)
    if inst is None or inst.status != GitHubInstallationStatus.ACTIVE:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Active GitHub installation not found.",
        )
    if body.local_repository_id is not None:
        if db.get(Repository, body.local_repository_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Local repository not found.",
            )

    repo = GitHubRepository(
        installation_id=inst.id,
        github_repo_id=body.github_repo_id,
        local_repository_id=body.local_repository_id,
        owner=body.owner,
        repo_name=body.repo_name,
        full_name=f"{body.owner}/{body.repo_name}",
        default_branch=body.default_branch,
        is_private=body.is_private,
        is_active=True,
        connected_by=current_user.id,
    )
    try:
        db.add(repo)
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="GitHub repository or local mapping already registered.",
        ) from exc

    record_github_audit_event(
        db,
        correlation_id=f"repo-{repo.github_repo_id}",
        actor_type="USER",
        actor_user_id=current_user.id,
        action="repository_registered",
        outcome="ACTIVE",
        installation_id=inst.id,
        github_repository_id=repo.id,
        details={"github_repo_id": repo.github_repo_id, "full_name": repo.full_name},
    )
    db.commit()
    db.refresh(repo)
    return _serialize_repository(repo)


@router.get("/repositories/{repository_id}")
def get_repository(
    repository_id: int,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo = _ensure_repo_access(db, db.get(GitHubRepository, repository_id), current_user)
    return _serialize_repository(repo)


@router.delete("/repositories/{repository_id}")
def deactivate_repository(
    repository_id: int,
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo = db.get(GitHubRepository, repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    repo.is_active = False
    record_github_audit_event(
        db,
        correlation_id=f"repo-{repo.github_repo_id}",
        actor_type="USER",
        actor_user_id=current_user.id,
        action="repository_deactivated",
        outcome="INACTIVE",
        installation_id=repo.installation_id,
        github_repository_id=repo.id,
        details={"github_repo_id": repo.github_repo_id},
    )
    db.commit()
    db.refresh(repo)
    return _serialize_repository(repo)


# =====================================================================
# 3. PUBLICATIONS (static routes before parameterized)
# =====================================================================


@router.get("/publications")
def list_publications(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    status_filter: Annotated[PublicationStatus | None, Query(alias="status")] = None,
    github_repository_id: Annotated[int | None, Query(gt=0)] = None,
    proposal_id: Annotated[int | None, Query(gt=0)] = None,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(GitHubPublication)
    if current_user.role != "admin":
        stmt = (
            stmt.join(GitHubRepository, GitHubPublication.github_repository_id == GitHubRepository.id)
            .join(GitHubInstallation, GitHubRepository.installation_id == GitHubInstallation.id)
            .where(
                GitHubRepository.is_active.is_(True),
                GitHubInstallation.status == GitHubInstallationStatus.ACTIVE,
            )
        )
    if status_filter is not None:
        stmt = stmt.where(GitHubPublication.status == status_filter)
    if github_repository_id is not None:
        stmt = stmt.where(GitHubPublication.github_repository_id == github_repository_id)
    if proposal_id is not None:
        stmt = stmt.where(GitHubPublication.proposal_id == proposal_id)

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(GitHubPublication.created_at.desc(), GitHubPublication.id.desc())
            .offset(offset)
            .limit(limit)
        )
    )
    return {
        "items": [_serialize_publication(db, r) for r in rows],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


@router.post("/publications", status_code=status.HTTP_201_CREATED)
def create_publication(
    body: CreatePublicationRequest,
    request: Request,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _enforce_publish_rate_limit(request, current_user)
    _enforce_publish_daily_cap(db, current_user)

    cfg = get_settings()
    now = _utc_now()

    gh_repo = _ensure_repo_access(db, db.get(GitHubRepository, body.github_repository_id), current_user)
    inst = db.get(GitHubInstallation, gh_repo.installation_id)
    if inst is None or inst.status != GitHubInstallationStatus.ACTIVE or not gh_repo.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="REPOSITORY_UNAVAILABLE",
        )

    vrun = db.get(ValidationRun, body.validation_run_id)
    if vrun is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Validation run not found.")

    # Enforce strict repository binding (cross-repository access denied)
    if gh_repo.local_repository_id is None or vrun.repository_id != gh_repo.local_repository_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CROSS_REPOSITORY_ACCESS_DENIED",
        )

    vrep = db.scalar(select(ValidationReport).where(ValidationReport.validation_run_id == vrun.id))
    prop = db.get(RemediationProposal, vrun.proposal_id)
    ver = db.get(PatchVersion, vrun.patch_version_id)
    plan = db.get(RemediationPlan, ver.plan_id) if ver else None
    if not all((vrep, prop, ver, plan)):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Required Phase 5/6 records are incomplete.",
        )
    assert vrep and prop and ver and plan

    # Check duplicate active publication before creating
    existing_active = db.scalar(
        select(GitHubPublication.id).where(
            GitHubPublication.github_repository_id == gh_repo.id,
            GitHubPublication.patch_version_id == ver.id,
            GitHubPublication.status.in_(ACTIVE_PUBLICATION_STATUSES),
        )
    )
    if existing_active is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active publication already exists for this repository and patch version.",
        )

    signing_key = cfg.remediation_handoff_signing_key or ""
    handoff = _build_phase6_handoff_for_recheck(vrun, vrep, ver, signing_key=signing_key, now=now)
    elig = evaluate_publication_eligibility(
        EligibilityInput(
            installation_status=inst.status,
            repository_active=gh_repo.is_active,
            repository_archived=False,
            has_other_active_publication=False,
            validation_status=vrun.status,
            validation_outcome=vrun.outcome,
            validation_finished_at=vrun.finished_at,
            development_only_isolation=bool(vrun.development_only_isolation),
            isolation_mode=vrun.isolation_mode,
            report_payload=vrep.report_payload,
            report_sha256=vrep.report_sha256,
            phase6_handoff_manifest=handoff,
            handoff_signing_key=signing_key,
            proposal_base_commit_sha=prop.base_commit_hash or "",
            patch_version_base_commit_sha=ver.base_commit_hash,
            validation_base_commit_sha=vrun.base_commit_hash or "",
            patch_version_diff_sha256=ver.diff_sha256,
            validation_patched_diff_sha256=vrun.patched_diff_sha256 or "",
            changed_files=list(ver.changed_files or []),
            plan_allowed_files=list(plan.allowed_files or []),
        ),
        policy=EligibilityPolicy(
            allow_warnings=cfg.publish_allow_warnings,
            max_validation_age_hours=cfg.publish_max_validation_age_hours,
        ),
        clock=lambda: now,
    )
    if elig.outcome not in (
        PublicationEligibilityOutcome.ELIGIBLE,
        PublicationEligibilityOutcome.REQUIRES_ADDITIONAL_APPROVAL,
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error": "PUBLICATION_INELIGIBLE",
                "eligibility_outcome": elig.outcome.value,
                "reason_codes": list(elig.reason_codes),
            },
        )

    pub_key = f"pub_{secrets.token_hex(6)}"
    try:
        branch_name = generate_branch_name(
            prefix=cfg.publish_branch_prefix,
            publication_key=pub_key,
            incident_id=vrun.incident_id,
        )
    except BranchNameError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Unable to generate safe branch name.",
        ) from exc

    pub = GitHubPublication(
        publication_key=pub_key,
        github_repository_id=gh_repo.id,
        proposal_id=prop.id,
        patch_version_id=ver.id,
        validation_run_id=vrun.id,
        incident_id=vrun.incident_id,
        investigation_id=vrun.investigation_id,
        status=PublicationStatus.AWAITING_APPROVAL,
        eligibility_outcome=elig.outcome,
        eligibility_reasons=list(elig.reason_codes),
        base_branch=body.base_branch or gh_repo.default_branch,
        base_commit_sha=ver.base_commit_hash,
        branch_name=branch_name,
        patch_sha256=ver.diff_sha256,
        report_sha256=vrep.report_sha256,
        validation_outcome=vrun.outcome.value if vrun.outcome else "",
        development_only_isolation=bool(vrun.development_only_isolation),
        requested_by=current_user.id,
        is_test=bool(body.is_test or vrun.is_test),
    )
    try:
        db.add(pub)
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active publication already exists for this repository and patch version.",
        ) from exc

    record_github_audit_event(
        db,
        correlation_id=pub.publication_key,
        actor_type="USER",
        actor_user_id=current_user.id,
        action="publication_requested",
        outcome=pub.status.value,
        installation_id=inst.id,
        github_repository_id=gh_repo.id,
        publication_id=pub.id,
        details={"validation_run_id": vrun.id, "eligibility_outcome": elig.outcome.value},
    )
    db.commit()
    db.refresh(pub)
    return _serialize_publication(db, pub, include_authorizations=True)


@router.get("/publications/{publication_id}")
def get_publication(
    publication_id: int,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    pub = db.get(GitHubPublication, publication_id)
    if pub is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Publication not found.")
    _ensure_repo_access(db, db.get(GitHubRepository, pub.github_repository_id), current_user)
    return _serialize_publication(db, pub, include_authorizations=True)


@router.post("/publications/{publication_id}/approve", status_code=status.HTTP_202_ACCEPTED)
async def approve_publication(
    publication_id: int,
    body: ApprovePublicationRequest,
    request: Request,
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cfg = get_settings()
    now = _utc_now()

    pub = db.get(GitHubPublication, publication_id)
    if pub is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Publication not found.")
    gh_repo = db.get(GitHubRepository, pub.github_repository_id)
    inst = db.get(GitHubInstallation, gh_repo.installation_id) if gh_repo else None
    prop = db.get(RemediationProposal, pub.proposal_id)
    if not all((gh_repo, inst, prop)):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Incomplete publication records.")
    assert gh_repo and inst and prop

    if pub.status != PublicationStatus.AWAITING_APPROVAL:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Publication in status {pub.status.value} cannot be approved.",
        )

    # Verify EVERY exact bound fact submitted by the approver matches current DB state
    mismatches: list[str] = []
    fact_checks = (
        ("github_repo_id", body.github_repo_id, gh_repo.github_repo_id),
        ("base_commit_sha", body.base_commit_sha, pub.base_commit_sha),
        ("patch_version_id", body.patch_version_id, pub.patch_version_id),
        ("patch_sha256", body.patch_sha256, pub.patch_sha256),
        ("validation_run_id", body.validation_run_id, pub.validation_run_id),
        ("report_sha256", body.report_sha256, pub.report_sha256),
        ("validation_outcome", body.validation_outcome, pub.validation_outcome),
    )
    for field_name, submitted, actual in fact_checks:
        if submitted != actual:
            mismatches.append(f"BOUND_FACT_MISMATCH:{field_name}")
    if mismatches:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": "BOUND_FACT_MISMATCH", "reason_codes": mismatches},
        )

    # Phase 5 reviewer separation-of-duties lookup
    p5_review = db.scalar(
        select(ProposalReview)
        .where(
            ProposalReview.patch_version_id == pub.patch_version_id,
            ProposalReview.decision == ReviewDecision.ACCEPT_FOR_SANDBOX,
        )
        .order_by(ProposalReview.created_at.desc(), ProposalReview.id.desc())
        .limit(1)
    )
    auth_check = validate_approval_request(
        approver_user_id=current_user.id,
        approver_role=current_user.role,
        proposal_requester_id=prop.requested_by,
        publication_requester_id=pub.requested_by,
        phase5_reviewer_id=p5_review.reviewer_id if p5_review else None,
        require_separate_phase5_reviewer=cfg.publish_require_separate_phase5_reviewer,
        validation_outcome=pub.validation_outcome,
        development_only_isolation=bool(pub.development_only_isolation),
        allow_warnings=cfg.publish_allow_warnings,
        dev_isolation_acknowledged=body.dev_isolation_acknowledged,
    )
    if not auth_check.valid:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "APPROVAL_DENIED", "reason_codes": list(auth_check.reason_codes)},
        )

    try:
        validate_publication_transition(pub.status, PublicationStatus.APPROVED)
    except InvalidPublicationTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Invalid state transition.") from exc

    expires_at = now + timedelta(hours=int(cfg.publish_authorization_ttl_hours))
    auth_row = GitHubPublicationAuthorization(
        publication_id=pub.id,
        decision=AuthorizationDecision.APPROVED,
        actor_user_id=current_user.id,
        github_repo_id=gh_repo.github_repo_id,
        base_commit_sha=pub.base_commit_sha,
        patch_version_id=pub.patch_version_id,
        patch_sha256=pub.patch_sha256,
        validation_run_id=pub.validation_run_id,
        report_sha256=pub.report_sha256,
        validation_outcome=pub.validation_outcome,
        dev_isolation_acknowledged=body.dev_isolation_acknowledged,
        reason=body.reason,
        expires_at=expires_at,
        created_at=now,
    )
    try:
        db.add(auth_row)
        pub.status = PublicationStatus.APPROVED
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An authorization decision already exists for this publication.",
        ) from exc

    record_github_audit_event(
        db,
        correlation_id=pub.publication_key,
        actor_type="USER",
        actor_user_id=current_user.id,
        action="publication_approved",
        outcome=PublicationStatus.APPROVED.value,
        installation_id=inst.id,
        github_repository_id=gh_repo.id,
        publication_id=pub.id,
        details={
            "dev_isolation_acknowledged": body.dev_isolation_acknowledged,
            "expires_at": expires_at.isoformat(),
        },
    )
    db.commit()
    db.refresh(pub)

    # Dispatch async publish job if RabbitMQ transport is configured
    transport: GitHubTransport | None = getattr(request.app.state, "github_transport", None)
    if transport is not None:
        try:
            await transport.publish_publication_job(
                publication_id=pub.id,
                correlation_id=pub.publication_key,
            )
        except Exception as exc:
            logger.error(
                "github_publish_dispatch_failed",
                extra={"publication_id": pub.id, "error_class": type(exc).__name__},
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Publication approved but message broker dispatch failed.",
            ) from exc

    return _serialize_publication(db, pub, include_authorizations=True)


@router.post("/publications/{publication_id}/reject")
def reject_publication(
    publication_id: int,
    body: DecisionReasonRequest,
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = _utc_now()
    pub = db.get(GitHubPublication, publication_id)
    if pub is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Publication not found.")
    gh_repo = db.get(GitHubRepository, pub.github_repository_id)
    if gh_repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    try:
        validate_publication_transition(pub.status, PublicationStatus.REJECTED)
    except InvalidPublicationTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Publication cannot be rejected in current status.") from exc

    auth_row = GitHubPublicationAuthorization(
        publication_id=pub.id,
        decision=AuthorizationDecision.REJECTED,
        actor_user_id=current_user.id,
        github_repo_id=gh_repo.github_repo_id,
        base_commit_sha=pub.base_commit_sha,
        patch_version_id=pub.patch_version_id,
        patch_sha256=pub.patch_sha256,
        validation_run_id=pub.validation_run_id,
        report_sha256=pub.report_sha256,
        validation_outcome=pub.validation_outcome,
        dev_isolation_acknowledged=False,
        reason=body.reason,
        expires_at=None,
        created_at=now,
    )
    try:
        db.add(auth_row)
        pub.status = PublicationStatus.REJECTED
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An authorization decision already exists for this publication.",
        ) from exc

    record_github_audit_event(
        db,
        correlation_id=pub.publication_key,
        actor_type="USER",
        actor_user_id=current_user.id,
        action="publication_rejected",
        outcome=PublicationStatus.REJECTED.value,
        installation_id=gh_repo.installation_id,
        github_repository_id=gh_repo.id,
        publication_id=pub.id,
        details={"decision": "REJECTED"},
    )
    db.commit()
    db.refresh(pub)
    return _serialize_publication(db, pub, include_authorizations=True)


@router.post("/publications/{publication_id}/revoke")
def revoke_publication_authorization(
    publication_id: int,
    body: DecisionReasonRequest,
    current_user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = _utc_now()
    pub = db.get(GitHubPublication, publication_id)
    if pub is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Publication not found.")
    gh_repo = db.get(GitHubRepository, pub.github_repository_id)
    if gh_repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    try:
        validate_publication_transition(pub.status, PublicationStatus.REVOKED)
    except InvalidPublicationTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Publication cannot be revoked in current status.") from exc

    auth_row = GitHubPublicationAuthorization(
        publication_id=pub.id,
        decision=AuthorizationDecision.REVOKED,
        actor_user_id=current_user.id,
        github_repo_id=gh_repo.github_repo_id,
        base_commit_sha=pub.base_commit_sha,
        patch_version_id=pub.patch_version_id,
        patch_sha256=pub.patch_sha256,
        validation_run_id=pub.validation_run_id,
        report_sha256=pub.report_sha256,
        validation_outcome=pub.validation_outcome,
        dev_isolation_acknowledged=False,
        reason=body.reason,
        expires_at=None,
        created_at=now,
    )
    db.add(auth_row)
    pub.status = PublicationStatus.REVOKED
    record_github_audit_event(
        db,
        correlation_id=pub.publication_key,
        actor_type="USER",
        actor_user_id=current_user.id,
        action="publication_authorization_revoked",
        outcome=PublicationStatus.REVOKED.value,
        installation_id=gh_repo.installation_id,
        github_repository_id=gh_repo.id,
        publication_id=pub.id,
        details={"decision": "REVOKED"},
    )
    db.commit()
    db.refresh(pub)
    return _serialize_publication(db, pub, include_authorizations=True)


@router.post("/publications/{publication_id}/cancel")
def cancel_publication(
    publication_id: int,
    body: DecisionReasonRequest,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    pub = db.get(GitHubPublication, publication_id)
    if pub is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Publication not found.")
    gh_repo = _ensure_repo_access(db, db.get(GitHubRepository, pub.github_repository_id), current_user)

    if current_user.role != "admin" and pub.requested_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only cancel their own publications.",
        )

    try:
        validate_publication_transition(pub.status, PublicationStatus.CANCELLED)
    except InvalidPublicationTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Publication cannot be cancelled in current status.") from exc

    pub.status = PublicationStatus.CANCELLED
    record_github_audit_event(
        db,
        correlation_id=pub.publication_key,
        actor_type="USER",
        actor_user_id=current_user.id,
        action="publication_cancelled",
        outcome=PublicationStatus.CANCELLED.value,
        installation_id=gh_repo.installation_id,
        github_repository_id=gh_repo.id,
        publication_id=pub.id,
        details={"cancelled_by_role": current_user.role},
    )
    db.commit()
    db.refresh(pub)
    return _serialize_publication(db, pub, include_authorizations=True)


# =====================================================================
# 4. PULL REQUESTS (static routes before parameterized)
# =====================================================================


@router.get("/pull-requests")
def list_pull_requests(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    state_filter: Annotated[PullRequestState | None, Query(alias="state")] = None,
    github_repository_id: Annotated[int | None, Query(gt=0)] = None,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(GitHubPullRequest)
    if current_user.role != "admin":
        stmt = (
            stmt.join(GitHubRepository, GitHubPullRequest.github_repository_id == GitHubRepository.id)
            .join(GitHubInstallation, GitHubRepository.installation_id == GitHubInstallation.id)
            .where(
                GitHubRepository.is_active.is_(True),
                GitHubInstallation.status == GitHubInstallationStatus.ACTIVE,
            )
        )
    if state_filter is not None:
        stmt = stmt.where(GitHubPullRequest.state == state_filter)
    if github_repository_id is not None:
        stmt = stmt.where(GitHubPullRequest.github_repository_id == github_repository_id)

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(GitHubPullRequest.updated_at.desc(), GitHubPullRequest.id.desc())
            .offset(offset)
            .limit(limit)
        )
    )
    return {
        "items": [_serialize_pull_request(db, r) for r in rows],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


@router.get("/pull-requests/{pull_request_id}")
def get_pull_request(
    pull_request_id: int,
    current_user: User = Depends(require_role("analyst", "admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    pr = db.get(GitHubPullRequest, pull_request_id)
    if pr is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pull request not found.")
    _ensure_repo_access(db, db.get(GitHubRepository, pr.github_repository_id), current_user)
    return _serialize_pull_request(db, pr, include_details=True)
