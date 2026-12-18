"""Phase 4 Investigation and Repository REST APIs (Milestone 8, D13)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import re
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import rate_limit_user_mutation, require_role
from app.code_intelligence.indexer import RepositoryIndexer
from app.code_intelligence.provider import LocalGitProvider, RepositorySecurityError
from app.core.config import settings
from app.database.connection import SessionLocal, get_db
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.investigation.evidence import sanitize_plain_text
from app.messaging.investigation_topology import InvestigationTransport
from app.models.detection import Incident
from app.models.investigation import (
    IndexRunStatus,
    Investigation,
    InvestigationConfidence,
    InvestigationEvidence,
    InvestigationFeedback,
    InvestigationFeedbackType,
    InvestigationHypothesis,
    InvestigationStatus,
    Repository,
    RepositoryIndexRun,
    RepositoryIndexStatus,
)
from app.models.user import User

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["investigations"])

_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_EXCERPT_MAX_CHARS = 600


# --- Pydantic Request / Response Schemas (strict extra="forbid") ---


class InvestigateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repository_id: int | None = Field(default=None, ge=1)
    trigger_reason: str = Field(default="manual", min_length=1, max_length=64)
    force: bool = Field(default=False)

    @field_validator("trigger_reason")
    @classmethod
    def clean_trigger_reason(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=64)
        if not cleaned:
            raise ValueError("trigger_reason must not be blank")
        return cleaned


class FeedbackCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feedback_type: InvestigationFeedbackType
    hypothesis_id: int | None = Field(default=None, ge=1)
    comment: str | None = Field(default=None, max_length=2000)

    @field_validator("comment")
    @classmethod
    def clean_comment(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = sanitize_plain_text(value, max_length=2000)
        return cleaned or None


class RepositoryCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=100)
    default_branch: str = Field(default="main", min_length=1, max_length=100)
    path_mappings: dict[str, str] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def validate_repo_name(cls, value: str) -> str:
        cleaned = value.strip()
        if ".." in cleaned or "/" in cleaned or "\\" in cleaned or not _REPO_NAME_RE.fullmatch(cleaned):
            raise ValueError("Repository name must be a single allowlisted directory name")
        return cleaned

    @field_validator("default_branch")
    @classmethod
    def validate_branch(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=100)
        if not cleaned or ".." in cleaned or cleaned.startswith("-"):
            raise ValueError("Invalid default_branch")
        return cleaned

    @field_validator("path_mappings")
    @classmethod
    def validate_path_mappings(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 25:
            raise ValueError("path_mappings may contain at most 25 entries")
        cleaned_map: dict[str, str] = {}
        for k, v in value.items():
            ck = sanitize_plain_text(k, max_length=256)
            cv = sanitize_plain_text(v, max_length=256)
            if not ck or ".." in ck or ".." in cv:
                raise ValueError("path_mappings entries must not contain traversal sequences")
            cleaned_map[ck] = cv
        return cleaned_map


# --- Helpers & Rate-Limit Dependencies ---


def _enforce_investigation_rate_limit(
    request: Request,
    current_user: Annotated[User, Depends(require_role("analyst"))],
) -> User:
    limiter = getattr(request.app.state, "investigation_rate_limiter", None)
    if not isinstance(limiter, TokenBucketRateLimiter):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Investigation rate limiter unavailable",
        )
    allowed, retry_after = limiter.allow(f"inv-user:{current_user.id}")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Investigation rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return current_user


def _serialize_investigation(inv: Investigation) -> dict[str, Any]:
    return {
        "id": inv.id,
        "incident_id": inv.incident_id,
        "repository_id": inv.repository_id,
        "status": inv.status.value,
        "completed_without_llm": inv.completed_without_llm,
        "cancel_requested": inv.cancel_requested,
        "trigger_reason": inv.trigger_reason,
        "triggered_by": inv.triggered_by,
        "provider_name": inv.provider_name,
        "model_name": inv.model_name,
        "prompt_version": inv.prompt_version,
        "graph_version": inv.graph_version,
        "prompt_tokens": inv.prompt_tokens,
        "completion_tokens": inv.completion_tokens,
        "total_tokens": inv.total_tokens,
        "llm_calls": inv.llm_calls,
        "graph_steps": inv.graph_steps,
        "estimated_cost_usd": inv.estimated_cost_usd,
        "confidence": inv.confidence.value if inv.confidence is not None else None,
        "summary": sanitize_plain_text(inv.summary, max_length=2000) if inv.summary else None,
        "error_class": inv.error_class,
        "started_at": inv.started_at.isoformat() if inv.started_at else None,
        "finished_at": inv.finished_at.isoformat() if inv.finished_at else None,
        "created_at": inv.created_at.isoformat() if inv.created_at else None,
    }


def _serialize_hypothesis(hyp: InvestigationHypothesis) -> dict[str, Any]:
    return {
        "id": hyp.id,
        "investigation_id": hyp.investigation_id,
        "rank": hyp.rank,
        "title": sanitize_plain_text(hyp.title, max_length=240),
        "summary": sanitize_plain_text(hyp.summary, max_length=2000),
        "confidence": hyp.confidence.value,
        "confidence_score": hyp.confidence_score,
        "confidence_breakdown": hyp.confidence_breakdown,
        "model_self_certainty": hyp.model_self_certainty,
        "supporting_evidence_ids": hyp.supporting_evidence_ids,
        "contradicting_evidence_ids": hyp.contradicting_evidence_ids,
        "code_references": hyp.code_references,
        "commit_hashes": hyp.commit_hashes,
        "recommended_actions": hyp.recommended_actions,
        "recommended_tests": hyp.recommended_tests,
        "created_at": hyp.created_at.isoformat() if hyp.created_at else None,
    }


def _serialize_evidence(ev: InvestigationEvidence) -> dict[str, Any]:
    meta = dict(ev.evidence_metadata or {})
    raw_excerpt = str(meta.get("excerpt", "") or "")
    sanitized_excerpt = sanitize_plain_text(raw_excerpt, max_length=_EXCERPT_MAX_CHARS, allow_newlines=True)
    return {
        "id": ev.id,
        "investigation_id": ev.investigation_id,
        "evidence_id": ev.evidence_id,
        "evidence_type": ev.evidence_type.value,
        "source_reference": sanitize_plain_text(ev.source_reference, max_length=512),
        "observed_at": ev.observed_at.isoformat() if ev.observed_at else None,
        "repository_id": ev.repository_id,
        "file_path": ev.file_path,
        "start_line": ev.start_line,
        "end_line": ev.end_line,
        "relevance_score": ev.relevance_score,
        "provenance_hash": ev.provenance_hash,
        "explanation": sanitize_plain_text(ev.explanation, max_length=1000),
        "symbol_name": sanitize_plain_text(str(meta.get("symbol_name") or ""), max_length=255) or None,
        "commit_hash": sanitize_plain_text(str(meta.get("commit_hash") or ""), max_length=40) or None,
        "excerpt": sanitized_excerpt,
    }


def _serialize_repository(repo: Repository) -> dict[str, Any]:
    return {
        "id": repo.id,
        "name": repo.name,
        "provider": repo.provider.value,
        "default_branch": repo.default_branch,
        "indexed_commit": repo.indexed_commit,
        "languages": repo.languages,
        "index_status": repo.index_status.value,
        "path_mappings": repo.path_mappings,
        "last_indexed_at": repo.last_indexed_at.isoformat() if repo.last_indexed_at else None,
        "last_error_class": repo.last_error_class,
        "created_by": repo.created_by,
        "created_at": repo.created_at.isoformat() if repo.created_at else None,
    }


def _run_repository_index_task(repository_id: int, run_id: int) -> None:
    """Background indexing task for POST /api/v1/repositories/{id}/index."""
    with SessionLocal() as db:
        repo = db.get(Repository, repository_id)
        run = db.get(RepositoryIndexRun, run_id)
        if repo is None or run is None:
            return
        try:
            run.status = IndexRunStatus.RUNNING
            run.started_at = datetime.now(timezone.utc)
            repo.index_status = RepositoryIndexStatus.INDEXING
            db.commit()

            provider = LocalGitProvider()
            indexer = RepositoryIndexer(provider)
            result = indexer.index_repository(db, repo)

            run.commit_hash = result.commit_hash
            run.status = IndexRunStatus.COMPLETED
            run.files_scanned = result.files_scanned
            run.files_indexed = result.files_indexed
            run.files_skipped = result.files_skipped
            run.files_deleted = result.files_deleted
            run.chunks_upserted = result.chunks_upserted
            run.chunks_deleted = result.chunks_deleted
            run.finished_at = datetime.now(timezone.utc)
            db.commit()
        except Exception as exc:
            err_cls = type(exc).__name__
            logger.error("repository_index_task_failed", extra={"repository_id": repository_id, "error_class": err_cls})
            run.status = IndexRunStatus.FAILED
            run.error_class = err_cls[:255]
            run.finished_at = datetime.now(timezone.utc)
            repo.index_status = RepositoryIndexStatus.FAILED
            repo.last_error_class = err_cls[:255]
            db.commit()


# --- Investigation Endpoints ---


@router.post(
    "/incidents/{incident_id}/investigate",
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_investigation(
    incident_id: int,
    request: Request,
    body: InvestigateRequest | None = None,
    current_user: User = Depends(_enforce_investigation_rate_limit),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    payload = body or InvestigateRequest()
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    if payload.repository_id is not None:
        repo = db.get(Repository, payload.repository_id)
        if repo is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")

    # D13: Enforce per-user daily investigation cap.
    day_ago = datetime.now(timezone.utc) - timedelta(hours=24)
    daily_count = int(
        db.scalar(
            select(func.count())
            .select_from(Investigation)
            .where(
                Investigation.triggered_by == current_user.id,
                Investigation.created_at >= day_ago,
            )
        )
        or 0
    )
    if daily_count >= settings.investigation_daily_cap_per_user:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Daily investigation cap exceeded",
        )

    # D10: Enforce at most one active investigation per incident.
    existing_active = db.scalar(
        select(Investigation.id).where(
            Investigation.incident_id == incident.id,
            Investigation.status.in_([InvestigationStatus.QUEUED, InvestigationStatus.RUNNING]),
        )
    )
    if existing_active is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active investigation already exists for this incident",
        )

    inv = Investigation(
        incident_id=incident.id,
        repository_id=payload.repository_id,
        status=InvestigationStatus.QUEUED,
        trigger_reason=payload.trigger_reason,
        triggered_by=current_user.id,
        is_test=incident.is_test,
    )
    db.add(inv)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active investigation already exists for this incident",
        )
    db.refresh(inv)

    # D11: Confirmed publish to aegis.investigation after DB commit.
    transport = getattr(request.app.state, "investigation_transport", None)
    if transport is not None and hasattr(transport, "publish_investigation"):
        try:
            await transport.publish_investigation(inv.id, incident_id=incident.id)
        except Exception as exc:
            err_cls = type(exc).__name__
            logger.error(
                "investigation_publish_failed",
                extra={"investigation_id": inv.id, "error_class": err_cls},
            )
            inv.status = InvestigationStatus.FAILED
            inv.error_class = err_cls[:255]
            inv.finished_at = datetime.now(timezone.utc)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Investigation queue unavailable",
            )

    return _serialize_investigation(inv)


@router.get("/investigations")
def list_investigations(
    incident_id: int | None = Query(default=None, ge=1),
    status_filter: InvestigationStatus | None = Query(default=None, alias="status"),
    confidence: InvestigationConfidence | None = Query(default=None),
    completed_without_llm: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Investigation)
    count_stmt = select(func.count()).select_from(Investigation)
    if incident_id is not None:
        stmt = stmt.where(Investigation.incident_id == incident_id)
        count_stmt = count_stmt.where(Investigation.incident_id == incident_id)
    if status_filter is not None:
        stmt = stmt.where(Investigation.status == status_filter)
        count_stmt = count_stmt.where(Investigation.status == status_filter)
    if confidence is not None:
        stmt = stmt.where(Investigation.confidence == confidence)
        count_stmt = count_stmt.where(Investigation.confidence == confidence)
    if completed_without_llm is not None:
        stmt = stmt.where(Investigation.completed_without_llm == completed_without_llm)
        count_stmt = count_stmt.where(Investigation.completed_without_llm == completed_without_llm)

    total = int(db.scalar(count_stmt) or 0)
    rows = list(
        db.scalars(
            stmt.order_by(Investigation.created_at.desc(), Investigation.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return {
        "items": [_serialize_investigation(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/investigations/{investigation_id}")
def get_investigation(
    investigation_id: int,
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    return _serialize_investigation(inv)


@router.get("/investigations/{investigation_id}/hypotheses")
def list_investigation_hypotheses(
    investigation_id: int,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if db.get(Investigation, investigation_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    total = int(
        db.scalar(
            select(func.count())
            .select_from(InvestigationHypothesis)
            .where(InvestigationHypothesis.investigation_id == investigation_id)
        )
        or 0
    )
    rows = list(
        db.scalars(
            select(InvestigationHypothesis)
            .where(InvestigationHypothesis.investigation_id == investigation_id)
            .order_by(InvestigationHypothesis.rank.asc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return {
        "items": [_serialize_hypothesis(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/investigations/{investigation_id}/evidence")
def list_investigation_evidence(
    investigation_id: int,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if db.get(Investigation, investigation_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    total = int(
        db.scalar(
            select(func.count())
            .select_from(InvestigationEvidence)
            .where(InvestigationEvidence.investigation_id == investigation_id)
        )
        or 0
    )
    rows = list(
        db.scalars(
            select(InvestigationEvidence)
            .where(InvestigationEvidence.investigation_id == investigation_id)
            .order_by(InvestigationEvidence.id.asc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return {
        "items": [_serialize_evidence(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/investigations/{investigation_id}/report")
def get_investigation_report(
    investigation_id: int,
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    return {
        "investigation_id": inv.id,
        "incident_id": inv.incident_id,
        "status": inv.status.value,
        "confidence": inv.confidence.value if inv.confidence else None,
        "completed_without_llm": inv.completed_without_llm,
        "summary": sanitize_plain_text(inv.summary, max_length=2000) if inv.summary else None,
        "report": inv.report or {},
    }


@router.get("/investigations/{investigation_id}/handoff")
def get_investigation_handoff(
    investigation_id: int,
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Read-only structured Phase 5 handoff payload (never executes or mutates anything)."""
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

    repo = db.get(Repository, inv.repository_id) if inv.repository_id is not None else None
    top_hyp = db.scalar(
        select(InvestigationHypothesis)
        .where(InvestigationHypothesis.investigation_id == inv.id)
        .order_by(InvestigationHypothesis.rank.asc())
        .limit(1)
    )
    ev_rows = list(
        db.scalars(
            select(InvestigationEvidence)
            .where(InvestigationEvidence.investigation_id == inv.id)
            .order_by(InvestigationEvidence.id.asc())
            .limit(50)
        ).all()
    )

    validated_files = {ev.file_path for ev in ev_rows if ev.file_path}
    validated_commits = {
        str((ev.evidence_metadata or {}).get("commit_hash") or "").strip().lower()
        for ev in ev_rows
        if (ev.evidence_metadata or {}).get("commit_hash")
    }

    files: list[str] = []
    symbols: list[str] = []
    commits: list[str] = []
    if top_hyp is not None:
        for ref in top_hyp.code_references or []:
            p = ref.get("path")
            if p and str(p) in validated_files and str(p) not in files:
                files.append(str(p))
            s = ref.get("symbol_name")
            if s and (not p or str(p) in validated_files) and str(s) not in symbols:
                symbols.append(str(s))
        for sha in top_hyp.commit_hashes or []:
            cleaned_sha = str(sha).strip().lower()
            if any(
                cleaned_sha == vc or (len(cleaned_sha) >= 7 and vc.startswith(cleaned_sha))
                for vc in validated_commits
            ):
                if cleaned_sha not in commits:
                    commits.append(cleaned_sha)

    excerpts = [
        {
            "evidence_id": ev.evidence_id,
            "evidence_type": ev.evidence_type.value,
            "file_path": ev.file_path,
            "start_line": ev.start_line,
            "end_line": ev.end_line,
            "excerpt": sanitize_plain_text(
                str((ev.evidence_metadata or {}).get("excerpt", "") or ""),
                max_length=_EXCERPT_MAX_CHARS,
                allow_newlines=True,
            ),
        }
        for ev in ev_rows
        if (ev.evidence_metadata or {}).get("excerpt")
    ][:10]

    report_dict = inv.report or {}
    return {
        "schema_version": 1,
        "read_only": True,
        "phase5_execution_enabled": False,
        "investigation_id": inv.id,
        "incident_id": inv.incident_id,
        "status": inv.status.value,
        "confidence": inv.confidence.value if inv.confidence else InvestigationConfidence.INSUFFICIENT.value,
        "selected_hypothesis": _serialize_hypothesis(top_hyp) if top_hyp is not None else None,
        "evidence_refs": [
            {
                "evidence_id": ev.evidence_id,
                "evidence_type": ev.evidence_type.value,
                "source_reference": ev.source_reference,
                "provenance_hash": ev.provenance_hash,
            }
            for ev in ev_rows
        ],
        "repository": (
            {
                "id": repo.id,
                "name": repo.name,
                "default_branch": repo.default_branch,
                "indexed_commit": repo.indexed_commit,
            }
            if repo is not None
            else None
        ),
        "files": files,
        "symbols": symbols,
        "excerpts": excerpts,
        "commits": commits,
        "recommended_actions": list(top_hyp.recommended_actions) if top_hyp is not None else [],
        "recommended_tests": list(top_hyp.recommended_tests) if top_hyp is not None else [],
        "uncertainties": list(report_dict.get("unknowns", []))[:20],
        "security_notes": list(report_dict.get("security_notes", []))[:10],
    }


@router.post(
    "/investigations/{investigation_id}/feedback",
    status_code=status.HTTP_201_CREATED,
)
def create_investigation_feedback(
    investigation_id: int,
    body: FeedbackCreateRequest,
    current_user: User = Depends(require_role("analyst")),
    _rl: User = Depends(rate_limit_user_mutation),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Record human annotation only; never mutates incident state, rules, or permissions (D13)."""
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

    if body.hypothesis_id is not None:
        hyp = db.get(InvestigationHypothesis, body.hypothesis_id)
        if hyp is None or hyp.investigation_id != inv.id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Hypothesis not found")

    fb = InvestigationFeedback(
        investigation_id=inv.id,
        hypothesis_id=body.hypothesis_id,
        user_id=current_user.id,
        feedback_type=body.feedback_type,
        comment=body.comment,
    )
    db.add(fb)
    db.commit()
    db.refresh(fb)
    return {
        "id": fb.id,
        "investigation_id": fb.investigation_id,
        "hypothesis_id": fb.hypothesis_id,
        "user_id": fb.user_id,
        "feedback_type": fb.feedback_type.value,
        "comment": fb.comment,
        "created_at": fb.created_at.isoformat() if fb.created_at else None,
    }


@router.post("/investigations/{investigation_id}/cancel")
def cancel_investigation(
    investigation_id: int,
    current_user: User = Depends(require_role("analyst")),
    _rl: User = Depends(rate_limit_user_mutation),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")

    # D13: Admins can cancel any investigation; analysts may cancel only their own.
    if current_user.role != "admin" and inv.triggered_by != current_user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")

    if inv.status in {
        InvestigationStatus.COMPLETED,
        InvestigationStatus.FAILED,
        InvestigationStatus.CANCELLED,
    }:
        return _serialize_investigation(inv)

    inv.cancel_requested = True
    if inv.status == InvestigationStatus.QUEUED:
        inv.status = InvestigationStatus.CANCELLED
        inv.error_class = "InvestigationCancelled"
        inv.finished_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(inv)
    return _serialize_investigation(inv)


# --- Repository Endpoints ---


@router.get("/repositories")
def list_repositories(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    total = int(db.scalar(select(func.count()).select_from(Repository)) or 0)
    rows = list(
        db.scalars(
            select(Repository).order_by(Repository.name.asc()).limit(limit).offset(offset)
        ).all()
    )
    return {
        "items": [_serialize_repository(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.post("/repositories", status_code=status.HTTP_201_CREATED)
def register_repository(
    body: RepositoryCreateRequest,
    current_user: User = Depends(require_role("admin")),
    _rl: User = Depends(rate_limit_user_mutation),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Register an allowlisted local Git repository (admin only, D6)."""
    provider = LocalGitProvider()
    try:
        provider.resolve_repo_path(body.name)
    except RepositorySecurityError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sanitize_plain_text(str(exc), max_length=200),
        ) from exc

    repo = Repository(
        name=body.name,
        default_branch=body.default_branch,
        path_mappings=body.path_mappings,
        index_status=RepositoryIndexStatus.PENDING,
        created_by=current_user.id,
    )
    db.add(repo)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Repository already registered",
        )
    db.refresh(repo)
    return _serialize_repository(repo)


@router.get("/repositories/{repository_id}")
def get_repository(
    repository_id: int,
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo = db.get(Repository, repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")
    return _serialize_repository(repo)


@router.post(
    "/repositories/{repository_id}/index",
    status_code=status.HTTP_202_ACCEPTED,
)
def trigger_repository_index(
    repository_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_role("admin")),
    _rl: User = Depends(rate_limit_user_mutation),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo = db.get(Repository, repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")

    provider = LocalGitProvider()
    try:
        commit_hash = provider.get_head_commit(repo.name)
    except RepositorySecurityError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=sanitize_plain_text(str(exc), max_length=200),
        ) from exc

    run = RepositoryIndexRun(
        repository_id=repo.id,
        commit_hash=commit_hash,
        status=IndexRunStatus.QUEUED,
        triggered_by=current_user.id,
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    background_tasks.add_task(_run_repository_index_task, repo.id, run.id)

    return {
        "index_run_id": run.id,
        "repository_id": repo.id,
        "commit_hash": run.commit_hash,
        "status": run.status.value,
    }


@router.get("/repositories/{repository_id}/index-status")
def get_repository_index_status(
    repository_id: int,
    _current_user: User = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo = db.get(Repository, repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")

    latest_run = db.scalar(
        select(RepositoryIndexRun)
        .where(RepositoryIndexRun.repository_id == repo.id)
        .order_by(RepositoryIndexRun.created_at.desc(), RepositoryIndexRun.id.desc())
        .limit(1)
    )
    return {
        "repository_id": repo.id,
        "name": repo.name,
        "index_status": repo.index_status.value,
        "indexed_commit": repo.indexed_commit,
        "last_indexed_at": repo.last_indexed_at.isoformat() if repo.last_indexed_at else None,
        "last_error_class": repo.last_error_class,
        "latest_run": (
            {
                "id": latest_run.id,
                "commit_hash": latest_run.commit_hash,
                "status": latest_run.status.value,
                "files_scanned": latest_run.files_scanned,
                "files_indexed": latest_run.files_indexed,
                "files_skipped": latest_run.files_skipped,
                "files_deleted": latest_run.files_deleted,
                "chunks_upserted": latest_run.chunks_upserted,
                "chunks_deleted": latest_run.chunks_deleted,
                "error_class": latest_run.error_class,
                "started_at": latest_run.started_at.isoformat() if latest_run.started_at else None,
                "finished_at": latest_run.finished_at.isoformat() if latest_run.finished_at else None,
            }
            if latest_run is not None
            else None
        ),
    }
