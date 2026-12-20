"""Phase 5 Remediation Proposal REST APIs and Signed Phase 6 Handoff (Milestone 7, D10/D11)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.core.config import settings
from app.database.connection import get_db
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.investigation.evidence import sanitize_plain_text
from app.messaging.remediation_topology import RemediationTransport
from app.models.detection import Incident
from app.models.investigation import (
    Investigation,
    InvestigationEvidence,
    InvestigationEvidenceType,
    InvestigationHypothesis,
    Repository,
)
from app.models.remediation import (
    ACTIVE_PROPOSAL_STATUSES,
    LifecycleActorType,
    PatchArtifact,
    PatchArtifactType,
    PatchValidationResult,
    PatchVersion,
    ProposalLifecycleHistory,
    ProposalReview,
    ProposalStatus,
    RegressionTestArtifact,
    RemediationPlan,
    RemediationProposal,
    RemediationRiskLevel,
    ReviewDecision,
    ValidationStage,
)
from app.models.user import User
from app.remediation.eligibility import derive_base_commit
from app.remediation.handoff import HandoffSigningError, build_signed_handoff
from app.remediation.lifecycle import (
    DuplicateActiveProposalError,
    InvalidProposalTransitionError,
    TERMINAL_PROPOSAL_STATUSES,
    create_proposal_record,
    prepare_regeneration,
    transition_proposal_status,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["remediation"])

_DIFF_RESPONSE_MAX_CHARS = 65_536
_TEST_CODE_RESPONSE_MAX_CHARS = 32_768


# --- Strict Pydantic Request Schemas (extra="forbid") ---


class CreateProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    investigation_id: int = Field(..., ge=1)
    hypothesis_id: int | None = Field(default=None, ge=1)
    security_override_reason: str | None = Field(default=None, max_length=1000)

    @field_validator("security_override_reason")
    @classmethod
    def clean_override_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = sanitize_plain_text(value, max_length=1000)
        return cleaned or None


class ReviewActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=2000)
        if not cleaned:
            raise ValueError("reason must not be blank")
        return cleaned


class RegenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="Regeneration requested", min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=1000)
        if not cleaned:
            raise ValueError("reason must not be blank")
        return cleaned


# --- Rate Limiting & Daily Cap Helpers ---


def _enforce_remediation_rate_limit(request: Request, current_user: User) -> None:
    limiter: TokenBucketRateLimiter | None = getattr(
        request.app.state, "remediation_rate_limiter", None
    )
    if limiter is None:
        return
    allowed, retry_after = limiter.allow(f"remediation:user:{current_user.id}")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Remediation request rate limit exceeded. Please retry later.",
            headers={"Retry-After": str(max(1, retry_after))},
        )


def _enforce_remediation_daily_cap(db: Session, current_user: User) -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    count_24h = (
        db.scalar(
            select(func.count())
            .select_from(RemediationProposal)
            .where(
                RemediationProposal.requested_by == current_user.id,
                RemediationProposal.created_at >= cutoff,
            )
        )
        or 0
    )
    if count_24h >= settings.remediation_daily_cap_per_user:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Daily remediation proposal cap ({settings.remediation_daily_cap_per_user}) "
                "reached for this user."
            ),
            headers={"Retry-After": "3600"},
        )


# --- Serializers (sanitized, truncated, never expose raw prompts) ---


def _serialize_proposal(p: RemediationProposal) -> dict[str, Any]:
    return {
        "id": p.id,
        "incident_id": p.incident_id,
        "investigation_id": p.investigation_id,
        "hypothesis_id": p.hypothesis_id,
        "repository_id": p.repository_id,
        "base_commit_hash": p.base_commit_hash,
        "status": p.status.value,
        "eligibility_status": p.eligibility_status.value if p.eligibility_status else None,
        "eligibility_reason": sanitize_plain_text(p.eligibility_reason or "", max_length=1000) or None,
        "security_override_by": p.security_override_by,
        "security_override_reason": sanitize_plain_text(p.security_override_reason or "", max_length=1000) or None,
        "current_version_number": p.current_version_number,
        "risk_level": p.risk_level.value if p.risk_level else None,
        "cancel_requested": p.cancel_requested,
        "requested_by": p.requested_by,
        "is_test": p.is_test,
        "error_class": p.error_class,
        "error_message": sanitize_plain_text(p.error_message or "", max_length=1000) or None,
        "graph_version": p.graph_version,
        "prompt_tokens": p.prompt_tokens,
        "completion_tokens": p.completion_tokens,
        "total_tokens": p.total_tokens,
        "llm_calls": p.llm_calls,
        "graph_steps": p.graph_steps,
        "estimated_cost_usd": p.estimated_cost_usd,
        "code_executed_in_phase5": False,
        "started_at": p.started_at.isoformat() if p.started_at else None,
        "finished_at": p.finished_at.isoformat() if p.finished_at else None,
        "created_at": p.created_at.isoformat() if p.created_at else None,
        "updated_at": p.updated_at.isoformat() if p.updated_at else None,
    }


def _serialize_version(v: PatchVersion) -> dict[str, Any]:
    return {
        "id": v.id,
        "proposal_id": v.proposal_id,
        "plan_id": v.plan_id,
        "version_number": v.version_number,
        "base_commit_hash": v.base_commit_hash,
        "provider_name": v.provider_name,
        "model_name": v.model_name,
        "prompt_version": v.prompt_version,
        "diff_sha256": v.diff_sha256,
        "changed_files": list(v.changed_files or []),
        "changed_lines_count": v.changed_lines_count,
        "patch_bytes": v.patch_bytes,
        "risk_level": v.risk_level.value,
        "risk_score": v.risk_score,
        "uncertainties": list(v.uncertainties or []),
        "expected_behavior": sanitize_plain_text(v.expected_behavior, max_length=4000),
        "validation_passed": v.validation_passed,
        "prompt_tokens": v.prompt_tokens,
        "completion_tokens": v.completion_tokens,
        "total_tokens": v.total_tokens,
        "estimated_cost_usd": v.estimated_cost_usd,
        "version_sha256": v.version_sha256,
        "created_by": v.created_by,
        "created_at": v.created_at.isoformat() if v.created_at else None,
    }


def _get_proposal_or_404(db: Session, proposal_id: int) -> RemediationProposal:
    prop = db.get(RemediationProposal, proposal_id)
    if prop is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation proposal not found")
    return prop


def _get_version_or_404(
    db: Session,
    proposal: RemediationProposal,
    version_number: int | None = None,
) -> PatchVersion:
    target_ver = version_number if version_number is not None else proposal.current_version_number
    ver = db.scalar(
        select(PatchVersion).where(
            PatchVersion.proposal_id == proposal.id,
            PatchVersion.version_number == target_ver,
        )
    )
    if ver is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Patch version not found for this remediation proposal",
        )
    return ver


async def _publish_remediation_job_or_503(
    request: Request,
    proposal: RemediationProposal,
) -> None:
    transport: RemediationTransport | None = getattr(
        request.app.state, "remediation_transport", None
    )
    if transport is None:
        return
    try:
        await transport.publish_remediation_job(
            proposal_id=proposal.id,
            incident_id=proposal.incident_id,
            investigation_id=proposal.investigation_id,
        )
    except Exception as exc:
        logger.error(
            "remediation_publish_failed",
            extra={"proposal_id": proposal.id, "error_class": type(exc).__name__},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Remediation queue unavailable; proposal was created but dispatch failed.",
        ) from exc


# --- Endpoints (static routes registered before parameterized ones) ---


@router.post(
    "/incidents/{incident_id}/remediation-proposals",
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_remediation_proposal(
    incident_id: int,
    payload: CreateProposalRequest,
    request: Request,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Request an asynchronous Phase 5 remediation proposal for a completed investigation (202)."""
    _enforce_remediation_rate_limit(request, current_user)
    _enforce_remediation_daily_cap(db, current_user)

    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    inv = db.get(Investigation, payload.investigation_id)
    if inv is None or inv.incident_id != incident_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation not found for this incident",
        )

    security_override_by: int | None = None
    security_override_reason: str | None = None
    if payload.security_override_reason is not None:
        if current_user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin role is required to record a security-restricted eligibility override.",
            )
        security_override_by = current_user.id
        security_override_reason = payload.security_override_reason

    hyp: InvestigationHypothesis | None = None
    if payload.hypothesis_id is not None:
        hyp = db.get(InvestigationHypothesis, payload.hypothesis_id)
        if hyp is None or hyp.investigation_id != inv.id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Hypothesis not found for this investigation",
            )
    else:
        hyp = db.scalar(
            select(InvestigationHypothesis)
            .where(InvestigationHypothesis.investigation_id == inv.id)
            .order_by(InvestigationHypothesis.rank.asc())
            .limit(1)
        )

    src_commits: list[str | None] = []
    for ev in db.scalars(
        select(InvestigationEvidence).where(
            InvestigationEvidence.investigation_id == inv.id,
            InvestigationEvidence.evidence_type == InvestigationEvidenceType.SOURCE_CODE,
        )
    ):
        meta = ev.evidence_metadata if isinstance(ev.evidence_metadata, dict) else {}
        if isinstance(meta.get("commit_hash"), str):
            src_commits.append(meta["commit_hash"])

    derivation = derive_base_commit(
        hypothesis_code_references=list(hyp.code_references or []) if hyp else [],
        source_code_evidence_commits=src_commits,
    )
    repo = db.get(Repository, inv.repository_id) if inv.repository_id else None
    base_commit = derivation.commit_hash or (repo.indexed_commit if repo is not None else None)

    try:
        proposal = create_proposal_record(
            db,
            incident_id=incident_id,
            investigation_id=inv.id,
            hypothesis_id=hyp.id if hyp is not None else None,
            repository_id=inv.repository_id,
            base_commit_hash=base_commit,
            requested_by=current_user.id,
            is_test=bool(inc.is_test or inv.is_test),
            security_override_by=security_override_by,
            security_override_reason=security_override_reason,
        )
        if security_override_by is not None and security_override_reason is not None:
            db.add(
                ProposalReview(
                    proposal_id=proposal.id,
                    reviewer_id=security_override_by,
                    decision=ReviewDecision.SECURITY_OVERRIDE,
                    reason=security_override_reason,
                )
            )
        db.commit()
    except DuplicateActiveProposalError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await _publish_remediation_job_or_503(request, proposal)
    return _serialize_proposal(proposal)


@router.get("/remediation-proposals")
def list_remediation_proposals(
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    proposal_status: Annotated[ProposalStatus | None, Query(alias="status")] = None,
    incident_id: Annotated[int | None, Query(ge=1)] = None,
    investigation_id: Annotated[int | None, Query(ge=1)] = None,
    risk_level: Annotated[RemediationRiskLevel | None, Query()] = None,
    is_test: Annotated[bool | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    """List remediation proposals with server-side filters and pagination (default 50, max 200)."""
    _ = current_user
    stmt = select(RemediationProposal)
    count_stmt = select(func.count()).select_from(RemediationProposal)

    if proposal_status is not None:
        stmt = stmt.where(RemediationProposal.status == proposal_status)
        count_stmt = count_stmt.where(RemediationProposal.status == proposal_status)
    if incident_id is not None:
        stmt = stmt.where(RemediationProposal.incident_id == incident_id)
        count_stmt = count_stmt.where(RemediationProposal.incident_id == incident_id)
    if investigation_id is not None:
        stmt = stmt.where(RemediationProposal.investigation_id == investigation_id)
        count_stmt = count_stmt.where(RemediationProposal.investigation_id == investigation_id)
    if risk_level is not None:
        stmt = stmt.where(RemediationProposal.risk_level == risk_level)
        count_stmt = count_stmt.where(RemediationProposal.risk_level == risk_level)
    if is_test is not None:
        stmt = stmt.where(RemediationProposal.is_test == is_test)
        count_stmt = count_stmt.where(RemediationProposal.is_test == is_test)

    total = db.scalar(count_stmt) or 0
    rows = list(
        db.scalars(
            stmt.order_by(RemediationProposal.created_at.desc(), RemediationProposal.id.desc())
            .offset(offset)
            .limit(limit)
        )
    )
    return {
        "items": [_serialize_proposal(r) for r in rows],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


@router.get("/remediation-proposals/{proposal_id}")
def get_remediation_proposal(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    _ = current_user
    prop = _get_proposal_or_404(db, proposal_id)
    reviews = list(
        db.scalars(
            select(ProposalReview)
            .where(ProposalReview.proposal_id == prop.id)
            .order_by(ProposalReview.created_at.asc(), ProposalReview.id.asc())
        )
    )
    history = list(
        db.scalars(
            select(ProposalLifecycleHistory)
            .where(ProposalLifecycleHistory.proposal_id == prop.id)
            .order_by(ProposalLifecycleHistory.created_at.asc(), ProposalLifecycleHistory.id.asc())
        )
    )
    data = _serialize_proposal(prop)
    data["reviews"] = [
        {
            "id": r.id,
            "patch_version_id": r.patch_version_id,
            "reviewer_id": r.reviewer_id,
            "decision": r.decision.value,
            "reason": sanitize_plain_text(r.reason, max_length=2000),
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in reviews
    ]
    data["lifecycle_history"] = [
        {
            "id": h.id,
            "from_status": h.from_status.value if h.from_status else None,
            "to_status": h.to_status.value,
            "actor_type": h.actor_type.value,
            "actor_user_id": h.actor_user_id,
            "trigger": h.trigger,
            "reason": sanitize_plain_text(h.reason or "", max_length=1000) or None,
            "version_number": h.version_number,
            "created_at": h.created_at.isoformat() if h.created_at else None,
        }
        for h in history
    ]
    return data


@router.get("/remediation-proposals/{proposal_id}/plan")
def get_remediation_plan(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    version: Annotated[int | None, Query(ge=1)] = None,
) -> dict[str, Any]:
    _ = current_user
    prop = _get_proposal_or_404(db, proposal_id)
    stmt = select(RemediationPlan).where(RemediationPlan.proposal_id == prop.id)
    if version is not None:
        stmt = stmt.where(RemediationPlan.version_number == version)
    else:
        stmt = stmt.order_by(RemediationPlan.version_number.desc()).limit(1)
    plan = db.scalar(stmt)
    if plan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation plan not found")
    return {
        "id": plan.id,
        "proposal_id": plan.proposal_id,
        "version_number": plan.version_number,
        "base_commit_hash": plan.base_commit_hash,
        "summary": sanitize_plain_text(plan.summary, max_length=2000),
        "allowed_files": list(plan.allowed_files or []),
        "target_symbols": list(plan.target_symbols or []),
        "file_justifications": dict(plan.file_justifications or {}),
        "out_of_scope": list(plan.out_of_scope or []),
        "expected_behavior": sanitize_plain_text(plan.expected_behavior, max_length=4000),
        "side_effects": list(plan.side_effects or []),
        "security_considerations": list(plan.security_considerations or []),
        "test_requirements": list(plan.test_requirements or []),
        "plan_sha256": plan.plan_sha256,
        "created_at": plan.created_at.isoformat() if plan.created_at else None,
    }


@router.get("/remediation-proposals/{proposal_id}/versions")
def list_patch_versions(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    _ = current_user
    prop = _get_proposal_or_404(db, proposal_id)
    rows = list(
        db.scalars(
            select(PatchVersion)
            .where(PatchVersion.proposal_id == prop.id)
            .order_by(PatchVersion.version_number.asc())
        )
    )
    return {"proposal_id": prop.id, "items": [_serialize_version(v) for v in rows]}


@router.get("/remediation-proposals/{proposal_id}/diff")
def get_patch_diff(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    version: Annotated[int | None, Query(ge=1)] = None,
) -> dict[str, Any]:
    _ = current_user
    prop = _get_proposal_or_404(db, proposal_id)
    ver = _get_version_or_404(db, prop, version)
    diff_text = ver.unified_diff or ""
    truncated = len(diff_text) > _DIFF_RESPONSE_MAX_CHARS
    return {
        "proposal_id": prop.id,
        "patch_version_id": ver.id,
        "version_number": ver.version_number,
        "base_commit_hash": ver.base_commit_hash,
        "diff_sha256": ver.diff_sha256,
        "changed_files": list(ver.changed_files or []),
        "changed_lines_count": ver.changed_lines_count,
        "patch_bytes": ver.patch_bytes,
        "truncated": truncated,
        "unified_diff": diff_text[:_DIFF_RESPONSE_MAX_CHARS],
    }


@router.get("/remediation-proposals/{proposal_id}/tests")
def get_regression_tests(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    version: Annotated[int | None, Query(ge=1)] = None,
) -> dict[str, Any]:
    _ = current_user
    prop = _get_proposal_or_404(db, proposal_id)
    ver = _get_version_or_404(db, prop, version)
    rows = list(
        db.scalars(
            select(RegressionTestArtifact)
            .where(RegressionTestArtifact.patch_version_id == ver.id)
            .order_by(RegressionTestArtifact.id.asc())
        )
    )
    return {
        "proposal_id": prop.id,
        "patch_version_id": ver.id,
        "version_number": ver.version_number,
        "code_executed_in_phase5": False,
        "items": [
            {
                "id": t.id,
                "test_id": t.test_id,
                "hypothesis_id": t.hypothesis_id,
                "file_path": t.file_path,
                "framework": t.framework,
                "defect_description": sanitize_plain_text(t.defect_description, max_length=2000),
                "expected_result": sanitize_plain_text(t.expected_result, max_length=2000),
                "why_reproduces": sanitize_plain_text(t.why_reproduces, max_length=2000),
                "code": t.code[:_TEST_CODE_RESPONSE_MAX_CHARS],
                "truncated": len(t.code) > _TEST_CODE_RESPONSE_MAX_CHARS,
                "fixtures": list(t.fixtures or []),
                "dependencies": list(t.dependencies or []),
                "requires_phase6_verification": t.requires_phase6_verification,
                "structural_valid": t.structural_valid,
                "validation_issues": list(t.validation_issues or []),
                "sha256": t.sha256,
            }
            for t in rows
        ],
    }


@router.get("/remediation-proposals/{proposal_id}/validation")
def get_validation_results(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    version: Annotated[int | None, Query(ge=1)] = None,
) -> dict[str, Any]:
    _ = current_user
    prop = _get_proposal_or_404(db, proposal_id)
    ver = _get_version_or_404(db, prop, version)
    rows = list(
        db.scalars(
            select(PatchValidationResult)
            .where(PatchValidationResult.patch_version_id == ver.id)
            .order_by(PatchValidationResult.stage_order.asc())
        )
    )
    return {
        "proposal_id": prop.id,
        "patch_version_id": ver.id,
        "version_number": ver.version_number,
        "all_passed": ver.validation_passed,
        "stages": [
            {
                "stage": r.stage.value,
                "stage_order": r.stage_order,
                "passed": r.passed,
                "blocking": r.blocking,
                "summary": sanitize_plain_text(r.summary, max_length=1000),
                "findings": list(r.findings or []),
                "duration_ms": r.duration_ms,
            }
            for r in rows
        ],
    }


@router.get("/remediation-proposals/{proposal_id}/risk")
def get_risk_assessment(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    version: Annotated[int | None, Query(ge=1)] = None,
) -> dict[str, Any]:
    _ = current_user
    prop = _get_proposal_or_404(db, proposal_id)
    ver = _get_version_or_404(db, prop, version)
    return {
        "proposal_id": prop.id,
        "patch_version_id": ver.id,
        "version_number": ver.version_number,
        "risk_level": ver.risk_level.value,
        "risk_score": ver.risk_score,
        "risk_assessment": dict(ver.risk_assessment or {}),
    }


@router.get("/remediation-proposals/{proposal_id}/handoff")
def get_signed_handoff(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    version: Annotated[int | None, Query(ge=1)] = None,
) -> dict[str, Any]:
    """Build and return the HMAC-SHA256 signed, read-only Phase 6 handoff manifest (D11)."""
    _ = current_user
    prop = _get_proposal_or_404(db, proposal_id)
    ver = _get_version_or_404(db, prop, version)

    plan = db.scalar(
        select(RemediationPlan).where(
            RemediationPlan.proposal_id == prop.id,
            RemediationPlan.version_number == ver.version_number,
        )
    )
    plan_dict = (
        {
            "summary": plan.summary,
            "allowed_files": list(plan.allowed_files or []),
            "target_symbols": list(plan.target_symbols or []),
            "file_justifications": dict(plan.file_justifications or {}),
            "out_of_scope": list(plan.out_of_scope or []),
            "expected_behavior": plan.expected_behavior,
            "plan_sha256": plan.plan_sha256,
        }
        if plan is not None
        else {}
    )

    artifacts = list(
        db.scalars(
            select(PatchArtifact).where(
                PatchArtifact.patch_version_id == ver.id,
                PatchArtifact.artifact_type == PatchArtifactType.PATCHED_FILE,
            )
        )
    )
    patched_hashes = {a.file_path: a.sha256 for a in artifacts}

    tests = list(
        db.scalars(
            select(RegressionTestArtifact)
            .where(RegressionTestArtifact.patch_version_id == ver.id)
            .order_by(RegressionTestArtifact.id.asc())
        )
    )
    val_rows = list(
        db.scalars(
            select(PatchValidationResult)
            .where(PatchValidationResult.patch_version_id == ver.id)
            .order_by(PatchValidationResult.stage_order.asc())
        )
    )
    scan_findings: list[dict[str, Any]] = []
    for vr in val_rows:
        if vr.stage == ValidationStage.SECURITY_SCAN:
            scan_findings.extend(list(vr.findings or []))

    try:
        return build_signed_handoff(
            proposal_id=prop.id,
            patch_version_id=ver.id,
            version_number=ver.version_number,
            incident_id=prop.incident_id,
            investigation_id=prop.investigation_id,
            hypothesis_id=prop.hypothesis_id,
            repository_id=prop.repository_id,
            base_commit_hash=ver.base_commit_hash,
            unified_diff=ver.unified_diff,
            diff_sha256=ver.diff_sha256,
            patched_file_hashes=patched_hashes,
            regression_tests=[
                {
                    "test_id": t.test_id,
                    "file_path": t.file_path,
                    "framework": t.framework,
                    "defect_description": t.defect_description,
                    "expected_result": t.expected_result,
                    "why_reproduces": t.why_reproduces,
                    "code": t.code,
                    "fixtures": list(t.fixtures or []),
                    "dependencies": list(t.dependencies or []),
                    "structural_valid": t.structural_valid,
                    "sha256": t.sha256,
                }
                for t in tests
            ],
            plan=plan_dict,
            risk_assessment=dict(ver.risk_assessment or {}),
            validation_results=[
                {
                    "stage": r.stage.value,
                    "stage_order": r.stage_order,
                    "passed": r.passed,
                    "blocking": r.blocking,
                    "summary": r.summary,
                    "findings": list(r.findings or []),
                }
                for r in val_rows
            ],
            scan_findings=scan_findings,
            uncertainties=list(ver.uncertainties or []),
            expected_behavior=ver.expected_behavior,
            proposal_status=prop.status.value,
        )
    except HandoffSigningError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Handoff signing key is not configured.",
        ) from exc


@router.post(
    "/remediation-proposals/{proposal_id}/regenerate",
    status_code=status.HTTP_202_ACCEPTED,
)
async def regenerate_remediation_proposal(
    proposal_id: int,
    payload: RegenerateRequest,
    request: Request,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    _enforce_remediation_rate_limit(request, current_user)
    _enforce_remediation_daily_cap(db, current_user)
    prop = _get_proposal_or_404(db, proposal_id)
    try:
        prepare_regeneration(db, prop, actor_user_id=current_user.id, reason=payload.reason)
        db.commit()
    except InvalidProposalTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await _publish_remediation_job_or_503(request, prop)
    return _serialize_proposal(prop)


@router.post("/remediation-proposals/{proposal_id}/accept-for-sandbox")
def accept_for_sandbox(
    proposal_id: int,
    payload: ReviewActionRequest,
    current_user: Annotated[User, Depends(require_role("admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Admin-only human acceptance for Phase 6 sandbox with separation of duties (D9/D10)."""
    prop = _get_proposal_or_404(db, proposal_id)

    if settings.remediation_require_separate_reviewer and current_user.id == prop.requested_by:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Separation of duties: the requester cannot accept their own proposal for sandbox.",
        )

    if prop.status != ProposalStatus.REVIEW_REQUIRED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Proposal must be in REVIEW_REQUIRED status to accept (current: {prop.status.value}).",
        )

    ver = _get_version_or_404(db, prop)
    val_rows = list(
        db.scalars(
            select(PatchValidationResult).where(PatchValidationResult.patch_version_id == ver.id)
        )
    )
    if not ver.validation_passed or not val_rows or any(r.blocking and not r.passed for r in val_rows):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Proposal cannot be accepted for sandbox: one or more blocking validation stages failed.",
        )

    # D7: CRITICAL risk requires admin override and a second distinct reviewer
    if ver.risk_level == RemediationRiskLevel.CRITICAL:
        prior_accepts = list(
            db.scalars(
                select(ProposalReview).where(
                    ProposalReview.proposal_id == prop.id,
                    ProposalReview.patch_version_id == ver.id,
                    ProposalReview.decision == ReviewDecision.ACCEPT_FOR_SANDBOX,
                )
            )
        )
        distinct_reviewers = {r.reviewer_id for r in prior_accepts}
        if prop.security_override_by is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="CRITICAL risk proposals require a recorded admin security override before acceptance.",
            )
        if current_user.id not in distinct_reviewers:
            db.add(
                ProposalReview(
                    proposal_id=prop.id,
                    patch_version_id=ver.id,
                    reviewer_id=current_user.id,
                    decision=ReviewDecision.ACCEPT_FOR_SANDBOX,
                    reason=payload.reason,
                )
            )
            distinct_reviewers.add(current_user.id)
        if len(distinct_reviewers) < 2:
            db.commit()
            data = _serialize_proposal(prop)
            data["note"] = "CRITICAL risk: first reviewer recorded; a second independent admin reviewer is required."
            return data
    else:
        db.add(
            ProposalReview(
                proposal_id=prop.id,
                patch_version_id=ver.id,
                reviewer_id=current_user.id,
                decision=ReviewDecision.ACCEPT_FOR_SANDBOX,
                reason=payload.reason,
            )
        )

    transition_proposal_status(
        db,
        prop,
        ProposalStatus.VALIDATED_FOR_SANDBOX,
        actor_type=LifecycleActorType.USER,
        actor_user_id=current_user.id,
        trigger="admin_accept_for_sandbox",
        reason=payload.reason,
        patch_version_id=ver.id,
        version_number=ver.version_number,
    )
    db.commit()
    return _serialize_proposal(prop)


@router.post("/remediation-proposals/{proposal_id}/reject")
def reject_proposal(
    proposal_id: int,
    payload: ReviewActionRequest,
    current_user: Annotated[User, Depends(require_role("admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    prop = _get_proposal_or_404(db, proposal_id)
    if prop.status in TERMINAL_PROPOSAL_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot reject proposal in terminal status '{prop.status.value}'.",
        )
    ver = db.scalar(
        select(PatchVersion).where(
            PatchVersion.proposal_id == prop.id,
            PatchVersion.version_number == prop.current_version_number,
        )
    )
    db.add(
        ProposalReview(
            proposal_id=prop.id,
            patch_version_id=ver.id if ver else None,
            reviewer_id=current_user.id,
            decision=ReviewDecision.REJECT,
            reason=payload.reason,
        )
    )
    transition_proposal_status(
        db,
        prop,
        ProposalStatus.REJECTED,
        actor_type=LifecycleActorType.USER,
        actor_user_id=current_user.id,
        trigger="admin_reject",
        reason=payload.reason,
        patch_version_id=ver.id if ver else None,
    )
    db.commit()
    return _serialize_proposal(prop)


@router.post("/remediation-proposals/{proposal_id}/comments", status_code=status.HTTP_201_CREATED)
def add_proposal_comment(
    proposal_id: int,
    payload: ReviewActionRequest,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    prop = _get_proposal_or_404(db, proposal_id)
    ver = db.scalar(
        select(PatchVersion).where(
            PatchVersion.proposal_id == prop.id,
            PatchVersion.version_number == prop.current_version_number,
        )
    )
    review = ProposalReview(
        proposal_id=prop.id,
        patch_version_id=ver.id if ver else None,
        reviewer_id=current_user.id,
        decision=ReviewDecision.COMMENT,
        reason=payload.reason,
    )
    db.add(review)
    db.commit()
    return {
        "id": review.id,
        "proposal_id": review.proposal_id,
        "patch_version_id": review.patch_version_id,
        "reviewer_id": review.reviewer_id,
        "decision": review.decision.value,
        "reason": review.reason,
        "created_at": review.created_at.isoformat() if review.created_at else None,
    }


@router.post("/remediation-proposals/{proposal_id}/cancel")
def cancel_proposal(
    proposal_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    prop = _get_proposal_or_404(db, proposal_id)
    if current_user.role != "admin" and prop.requested_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only cancel their own remediation proposals.",
        )
    if prop.status not in ACTIVE_PROPOSAL_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot cancel proposal in status '{prop.status.value}'.",
        )
    prop.cancel_requested = True
    if prop.status in (ProposalStatus.REQUESTED, ProposalStatus.REVIEW_REQUIRED):
        transition_proposal_status(
            db,
            prop,
            ProposalStatus.CANCELLED,
            actor_type=LifecycleActorType.USER,
            actor_user_id=current_user.id,
            trigger="api_cancel",
            reason="Cancelled by user request.",
        )
    db.commit()
    return _serialize_proposal(prop)
