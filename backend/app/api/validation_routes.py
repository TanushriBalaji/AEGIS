"""Phase 6 Sandbox Validation REST APIs and Signed Phase 7 Handoff (Milestone S8).

Security invariants:
- JWT authentication only (``require_role``); ingestion keys are rejected everywhere.
- Static routes are registered BEFORE parameterized ``/{validation_id}`` routes.
- No Docker SDK imports or socket access from the backend API process.
- All log excerpts returned by ``/resources`` and ``/sandbox/executions`` are
  length-bounded and redacted defensively.
- Validation errors never echo untrusted request values.
- The Phase 7 handoff is HMAC-SHA256 signed, read-only, and explicitly states
  that validation never authorizes merge, PR creation, or deployment.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.core.config import settings
from app.database.connection import get_db
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.processing.redaction import build_default_redactor
from app.investigation.evidence import sanitize_plain_text
from app.messaging.validation_topology import ValidationTransport
from app.models.remediation import PatchVersion, ProposalStatus, RemediationProposal
from app.models.user import User
from app.models.validation import (
    ACTIVE_VALIDATION_STATUSES,
    ExecutionLifecycleHistory,
    FindingComparisonStatus,
    FindingSeverity,
    SandboxAuditEvent,
    SandboxExecution,
    SandboxExecutionStatus,
    SecurityFinding,
    TestCaseResult,
    TestExecution,
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationReport,
    ValidationRun,
)
from app.sandbox.handoff_phase7 import (
    Phase7HandoffSigningError,
    build_phase7_signed_handoff,
)
from app.sandbox.lifecycle import TERMINAL_VALIDATION_STATUSES
from app.sandbox.persistence import (
    DuplicateActiveValidationError,
    ValidationQuotaExceededError,
    create_retry_validation_run,
    create_validation_run,
    transition_validation_status,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["validation"])

_API_LOG_EXCERPT_MAX_CHARS = 4_096
_REDACTOR = build_default_redactor()


# --- Strict Pydantic Request Schemas (extra="forbid") ---


class ValidateProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_name: str | None = Field(default=None, min_length=1, max_length=64)
    reason: str | None = Field(default=None, max_length=1000)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = sanitize_plain_text(value, max_length=1000)
        return cleaned or None


class CancelValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="Cancelled by user", min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=1000)
        if not cleaned:
            raise ValueError("reason must not be blank")
        return cleaned


class RetryValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="Retry requested by admin", min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str) -> str:
        cleaned = sanitize_plain_text(value, max_length=1000)
        if not cleaned:
            raise ValueError("reason must not be blank")
        return cleaned


# --- Rate Limiting, Publishing, and Safe Serialization Helpers ---


def _enforce_validation_rate_limit(request: Request, current_user: User) -> None:
    limiter: TokenBucketRateLimiter | None = getattr(
        request.app.state, "validation_rate_limiter", None
    )
    if limiter is None:
        return
    allowed, retry_after = limiter.allow(f"validation:user:{current_user.id}")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Validation request rate limit exceeded. Please retry later.",
            headers={"Retry-After": str(max(1, retry_after))},
        )


async def _publish_validation(
    request: Request,
    run: ValidationRun,
) -> None:
    transport: ValidationTransport | None = getattr(
        request.app.state, "validation_transport", None
    )
    if transport is None:
        return
    try:
        await transport.publish_validation_job(
            validation_run_id=run.id,
            proposal_id=run.proposal_id,
            patch_version_id=run.patch_version_id,
        )
    except Exception as exc:
        logger.error(
            "validation_publish_failed",
            extra={"validation_run_id": run.id, "error_class": type(exc).__name__},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Validation queue unavailable; validation run was created but dispatch failed.",
        ) from exc


def _safe_excerpt(text: str | None) -> str | None:
    if text is None:
        return None
    redacted = _REDACTOR.redact_text(text).value
    cleaned = sanitize_plain_text(redacted, max_length=_API_LOG_EXCERPT_MAX_CHARS)
    return cleaned


def _serialize_run(run: ValidationRun) -> dict[str, Any]:
    return {
        "id": run.id,
        "retry_of_run_id": run.retry_of_run_id,
        "proposal_id": run.proposal_id,
        "patch_version_id": run.patch_version_id,
        "incident_id": run.incident_id,
        "investigation_id": run.investigation_id,
        "repository_id": run.repository_id,
        "base_commit_hash": run.base_commit_hash,
        "profile_name": run.profile_name,
        "isolation_mode": run.isolation_mode,
        "development_only_isolation": run.development_only_isolation,
        "status": run.status.value,
        "outcome": run.outcome.value if run.outcome else None,
        "handoff_payload_sha256": run.handoff_payload_sha256,
        "checkout_manifest_sha256": run.checkout_manifest_sha256,
        "patched_diff_sha256": run.patched_diff_sha256,
        "cancel_requested": run.cancel_requested,
        "requested_by": run.requested_by,
        "is_test": run.is_test,
        "error_class": run.error_class,
        "error_message": sanitize_plain_text(run.error_message, max_length=1000)
        if run.error_message
        else None,
        "warnings": list(run.warnings or []),
        "decision_reasons": list(run.decision_reasons or []),
        "expires_at": run.expires_at.isoformat() if run.expires_at else None,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "updated_at": run.updated_at.isoformat() if run.updated_at else None,
    }


def _serialize_sandbox_execution(ex: SandboxExecution) -> dict[str, Any]:
    return {
        "id": ex.id,
        "validation_run_id": ex.validation_run_id,
        "stage_name": ex.stage_name,
        "profile_name": ex.profile_name,
        "image_ref": ex.image_ref,
        "isolation_mode": ex.isolation_mode,
        "development_only_isolation": ex.development_only_isolation,
        "container_id": ex.container_id[:12] if ex.container_id else None,
        "workspace_volume_name": ex.workspace_volume_name,
        "status": ex.status.value,
        "inspect_verified": ex.inspect_verified,
        "inspect_snapshot": dict(ex.inspect_snapshot or {}),
        "exit_code": ex.exit_code,
        "oom_killed": ex.oom_killed,
        "timed_out": ex.timed_out,
        "duration_ms": ex.duration_ms,
        "stdout_excerpt": _safe_excerpt(ex.stdout_excerpt),
        "stderr_excerpt": _safe_excerpt(ex.stderr_excerpt),
        "log_sha256": ex.log_sha256,
        "log_truncated": ex.log_truncated,
        "cleanup_attempts": ex.cleanup_attempts,
        "cleanup_error": ex.cleanup_error,
        "expires_at": ex.expires_at.isoformat() if ex.expires_at else None,
        "cleaned_up_at": ex.cleaned_up_at.isoformat() if ex.cleaned_up_at else None,
        "started_at": ex.started_at.isoformat() if ex.started_at else None,
        "finished_at": ex.finished_at.isoformat() if ex.finished_at else None,
        "created_at": ex.created_at.isoformat() if ex.created_at else None,
    }


def _serialize_audit_event(ev: SandboxAuditEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "validation_run_id": ev.validation_run_id,
        "sandbox_execution_id": ev.sandbox_execution_id,
        "step_index": ev.step_index,
        "stage_name": ev.stage_name,
        "action": ev.action,
        "input_bytes": ev.input_bytes,
        "output_bytes": ev.output_bytes,
        "input_sha256": ev.input_sha256,
        "output_sha256": ev.output_sha256,
        "duration_ms": ev.duration_ms,
        "status": ev.status,
        "error_class": ev.error_class,
        "created_at": ev.created_at.isoformat() if ev.created_at else None,
    }


def _serialize_lifecycle_row(row: ExecutionLifecycleHistory) -> dict[str, Any]:
    return {
        "id": row.id,
        "from_status": row.from_status.value if row.from_status else None,
        "to_status": row.to_status.value,
        "actor_type": row.actor_type,
        "actor_user_id": row.actor_user_id,
        "trigger": row.trigger,
        "reason": row.reason,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _serialize_test_execution(
    te: TestExecution,
    cases: list[TestCaseResult],
) -> dict[str, Any]:
    return {
        "id": te.id,
        "validation_run_id": te.validation_run_id,
        "sandbox_execution_id": te.sandbox_execution_id,
        "run_kind": te.run_kind.value,
        "classification": te.classification.value,
        "tests_collected": te.tests_collected,
        "tests_passed": te.tests_passed,
        "tests_failed": te.tests_failed,
        "tests_errored": te.tests_errored,
        "tests_skipped": te.tests_skipped,
        "exit_code": te.exit_code,
        "duration_ms": te.duration_ms,
        "junit_sha256": te.junit_sha256,
        "summary": sanitize_plain_text(te.summary, max_length=2000),
        "created_at": te.created_at.isoformat() if te.created_at else None,
        "cases": [
            {
                "id": c.id,
                "node_id": c.node_id,
                "classname": c.classname,
                "test_name": c.test_name,
                "outcome": c.outcome.value,
                "duration_ms": c.duration_ms,
                "failure_type": c.failure_type,
                "message": sanitize_plain_text(c.message, max_length=1000) if c.message else None,
            }
            for c in cases
        ],
    }


def _serialize_finding(f: SecurityFinding) -> dict[str, Any]:
    return {
        "id": f.id,
        "validation_run_id": f.validation_run_id,
        "sandbox_execution_id": f.sandbox_execution_id,
        "scanner": f.scanner,
        "rule_id": f.rule_id,
        "file_path": f.file_path,
        "start_line": f.start_line,
        "end_line": f.end_line,
        "severity": f.severity.value,
        "comparison_status": f.comparison_status.value,
        "description": sanitize_plain_text(f.description, max_length=2000),
        "fingerprint": f.fingerprint,
        "scanner_version": f.scanner_version,
        "created_at": f.created_at.isoformat() if f.created_at else None,
    }


def _get_run_or_404(db: Session, validation_id: int) -> ValidationRun:
    run = db.get(ValidationRun, validation_id)
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Validation run not found",
        )
    return run


# --- Static & Proposal-Scoped Routes (registered BEFORE /{validation_id}) ---


@router.post(
    "/remediation-proposals/{proposal_id}/validate",
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_proposal_validation(
    proposal_id: int,
    request: Request,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    payload: ValidateProposalRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Queue an asynchronous Phase 6 sandbox validation for a validated proposal (202)."""
    _enforce_validation_rate_limit(request, current_user)
    req = payload or ValidateProposalRequest()

    allowed_profiles = settings.sandbox_allowed_profiles_tuple
    profile_name = req.profile_name or (allowed_profiles[0] if allowed_profiles else "python-demo-shop")
    if profile_name not in allowed_profiles:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Requested sandbox profile is not in the configured allowlist.",
        )

    prop = db.get(RemediationProposal, proposal_id)
    if prop is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remediation proposal not found",
        )
    if prop.status != ProposalStatus.VALIDATED_FOR_SANDBOX:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Remediation proposal must be in VALIDATED_FOR_SANDBOX status "
                "before sandbox validation can start."
            ),
        )

    ver = db.scalar(
        select(PatchVersion).where(
            PatchVersion.proposal_id == prop.id,
            PatchVersion.version_number == prop.current_version_number,
        )
    )
    if ver is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Proposal has no current patch version available for validation.",
        )

    try:
        run = create_validation_run(
            db,
            proposal_id=prop.id,
            patch_version_id=ver.id,
            incident_id=prop.incident_id,
            investigation_id=prop.investigation_id,
            repository_id=prop.repository_id,
            base_commit_hash=ver.base_commit_hash,
            profile_name=profile_name,
            requested_by=current_user.id,
            is_test=bool(prop.is_test),
            trigger="api_request",
            reason=req.reason,
        )
    except DuplicateActiveValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ValidationQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": "60"},
        ) from exc

    db.commit()
    db.refresh(run)
    await _publish_validation(request, run)
    return _serialize_run(run)


@router.get("/validations")
def list_validations(
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    proposal_id: int | None = Query(default=None, ge=1),
    incident_id: int | None = Query(default=None, ge=1),
    run_status: ValidationLifecycleStatus | None = Query(default=None, alias="status"),
    outcome: ValidationOutcome | None = Query(default=None),
    include_test: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List Phase 6 sandbox validation runs with filtering and bounded pagination."""
    del current_user
    stmt = select(ValidationRun)
    count_stmt = select(func.count()).select_from(ValidationRun)

    if not include_test:
        stmt = stmt.where(ValidationRun.is_test.is_(False))
        count_stmt = count_stmt.where(ValidationRun.is_test.is_(False))
    if proposal_id is not None:
        stmt = stmt.where(ValidationRun.proposal_id == proposal_id)
        count_stmt = count_stmt.where(ValidationRun.proposal_id == proposal_id)
    if incident_id is not None:
        stmt = stmt.where(ValidationRun.incident_id == incident_id)
        count_stmt = count_stmt.where(ValidationRun.incident_id == incident_id)
    if run_status is not None:
        stmt = stmt.where(ValidationRun.status == run_status)
        count_stmt = count_stmt.where(ValidationRun.status == run_status)
    if outcome is not None:
        stmt = stmt.where(ValidationRun.outcome == outcome)
        count_stmt = count_stmt.where(ValidationRun.outcome == outcome)

    total = db.scalar(count_stmt) or 0
    rows = list(
        db.scalars(
            stmt.order_by(ValidationRun.created_at.desc(), ValidationRun.id.desc())
            .offset(offset)
            .limit(limit)
        )
    )
    return {
        "items": [_serialize_run(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/sandbox/profiles")
def list_sandbox_profiles(
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
) -> dict[str, Any]:
    """Return configured allowlisted sandbox profiles and resource/security limits."""
    del current_user
    profiles = [
        {
            "name": name,
            "image_ref": settings.sandbox_python_profile_image,
            "network_mode": "none",
            "read_only_rootfs": True,
            "user_uid": settings.sandbox_user_uid,
            "user_gid": settings.sandbox_user_gid,
            "cpu_quota_cores": settings.sandbox_cpu_quota_cores,
            "memory_mb": settings.sandbox_memory_mb,
            "tmpfs_tmp_mb": settings.sandbox_tmpfs_tmp_mb,
            "workspace_mb": settings.sandbox_workspace_mb,
            "pids_limit": settings.sandbox_pids_limit,
            "ulimit_nofile": settings.sandbox_ulimit_nofile,
            "ulimit_fsize_bytes": settings.sandbox_ulimit_fsize_bytes,
            "regression_test_timeout_seconds": settings.sandbox_regression_test_timeout_seconds,
            "full_suite_timeout_seconds": settings.sandbox_full_suite_timeout_seconds,
            "scanner_timeout_seconds": settings.sandbox_scanner_timeout_seconds,
            "require_gvisor": settings.aegis_sandbox_require_gvisor,
        }
        for name in settings.sandbox_allowed_profiles_tuple
    ]
    return {
        "profiles": profiles,
        "scanner_image_ref": settings.sandbox_scanner_image,
        "profile_d_supported": False,
        "profile_d_note": "Profile D (service integration with network) is designed but not implemented in Phase 6.",
    }


@router.get("/sandbox/health")
def get_sandbox_health(
    current_user: Annotated[User, Depends(require_role("admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Admin-only DB-backed sandbox health summary (backend never accesses Docker)."""
    del current_user
    now = datetime.now(timezone.utc)
    cutoff_24h = now - timedelta(hours=24)

    active_runs = (
        db.scalar(
            select(func.count())
            .select_from(ValidationRun)
            .where(ValidationRun.status.in_(ACTIVE_VALIDATION_STATUSES))
        )
        or 0
    )
    active_executions = (
        db.scalar(
            select(func.count())
            .select_from(SandboxExecution)
            .where(
                SandboxExecution.status.in_(
                    (SandboxExecutionStatus.PROVISIONING, SandboxExecutionStatus.RUNNING)
                )
            )
        )
        or 0
    )
    cleanup_failed_executions = (
        db.scalar(
            select(func.count())
            .select_from(SandboxExecution)
            .where(SandboxExecution.status == SandboxExecutionStatus.CLEANUP_FAILED)
        )
        or 0
    )
    env_failures_24h = (
        db.scalar(
            select(func.count())
            .select_from(ValidationRun)
            .where(
                ValidationRun.outcome == ValidationOutcome.ENVIRONMENT_FAILURE,
                ValidationRun.created_at >= cutoff_24h,
            )
        )
        or 0
    )
    latest_run = db.scalar(
        select(ValidationRun)
        .where(ValidationRun.isolation_mode != "unverified")
        .order_by(ValidationRun.updated_at.desc(), ValidationRun.id.desc())
        .limit(1)
    )
    return {
        "status": "degraded" if cleanup_failed_executions > 0 else "healthy",
        "backend_docker_access": False,
        "require_gvisor": settings.aegis_sandbox_require_gvisor,
        "last_observed_isolation_mode": latest_run.isolation_mode if latest_run else None,
        "last_observed_development_only": latest_run.development_only_isolation if latest_run else None,
        "active_validation_runs": active_runs,
        "active_sandbox_executions": active_executions,
        "cleanup_failed_executions": cleanup_failed_executions,
        "environment_failures_last_24h": env_failures_24h,
        "max_concurrent_executions": settings.sandbox_max_concurrent_executions,
        "checked_at": now.isoformat(),
    }


@router.get("/sandbox/executions")
def list_sandbox_executions(
    current_user: Annotated[User, Depends(require_role("admin"))],
    db: Annotated[Session, Depends(get_db)],
    validation_run_id: int | None = Query(default=None, ge=1),
    exec_status: SandboxExecutionStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Admin-only paginated listing of sandbox container executions (redacted bounded logs)."""
    del current_user
    stmt = select(SandboxExecution)
    count_stmt = select(func.count()).select_from(SandboxExecution)
    if validation_run_id is not None:
        stmt = stmt.where(SandboxExecution.validation_run_id == validation_run_id)
        count_stmt = count_stmt.where(SandboxExecution.validation_run_id == validation_run_id)
    if exec_status is not None:
        stmt = stmt.where(SandboxExecution.status == exec_status)
        count_stmt = count_stmt.where(SandboxExecution.status == exec_status)

    total = db.scalar(count_stmt) or 0
    rows = list(
        db.scalars(
            stmt.order_by(SandboxExecution.created_at.desc(), SandboxExecution.id.desc())
            .offset(offset)
            .limit(limit)
        )
    )
    return {
        "items": [_serialize_sandbox_execution(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


# --- Parameterized Validation Run Routes ---


@router.get("/validations/{validation_id}")
def get_validation(
    validation_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Retrieve a single Phase 6 validation run with summary counts."""
    del current_user
    run = _get_run_or_404(db, validation_id)
    test_count = (
        db.scalar(
            select(func.count())
            .select_from(TestExecution)
            .where(TestExecution.validation_run_id == run.id)
        )
        or 0
    )
    finding_count = (
        db.scalar(
            select(func.count())
            .select_from(SecurityFinding)
            .where(SecurityFinding.validation_run_id == run.id)
        )
        or 0
    )
    exec_count = (
        db.scalar(
            select(func.count())
            .select_from(SandboxExecution)
            .where(SandboxExecution.validation_run_id == run.id)
        )
        or 0
    )
    has_report = (
        db.scalar(
            select(ValidationReport.id).where(ValidationReport.validation_run_id == run.id)
        )
        is not None
    )
    data = _serialize_run(run)
    data["counts"] = {
        "test_executions": test_count,
        "security_findings": finding_count,
        "sandbox_executions": exec_count,
    }
    data["report_available"] = has_report
    return data


@router.get("/validations/{validation_id}/status")
def get_validation_status(
    validation_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return lightweight validation status, outcome, isolation mode, and lifecycle history."""
    del current_user
    run = _get_run_or_404(db, validation_id)
    history = list(
        db.scalars(
            select(ExecutionLifecycleHistory)
            .where(ExecutionLifecycleHistory.validation_run_id == run.id)
            .order_by(ExecutionLifecycleHistory.id.asc())
        )
    )
    return {
        "id": run.id,
        "status": run.status.value,
        "outcome": run.outcome.value if run.outcome else None,
        "is_terminal": run.status in TERMINAL_VALIDATION_STATUSES,
        "cancel_requested": run.cancel_requested,
        "isolation_mode": run.isolation_mode,
        "development_only_isolation": run.development_only_isolation,
        "warnings": list(run.warnings or []),
        "decision_reasons": list(run.decision_reasons or []),
        "error_class": run.error_class,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "lifecycle_history": [_serialize_lifecycle_row(h) for h in history],
    }


@router.get("/validations/{validation_id}/report")
def get_validation_report(
    validation_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return the persisted immutable validation report and its SHA-256 hash."""
    del current_user
    run = _get_run_or_404(db, validation_id)
    rep = db.scalar(
        select(ValidationReport).where(ValidationReport.validation_run_id == run.id)
    )
    if rep is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Validation report is not yet available for this run",
        )
    return {
        "id": rep.id,
        "validation_run_id": rep.validation_run_id,
        "proposal_id": rep.proposal_id,
        "patch_version_id": rep.patch_version_id,
        "outcome": rep.outcome.value,
        "isolation_mode": rep.isolation_mode,
        "development_only_isolation": rep.development_only_isolation,
        "report_version": rep.report_version,
        "report_sha256": rep.report_sha256,
        "scanner_manifest": dict(rep.scanner_manifest or {}),
        "report_payload": dict(rep.report_payload or {}),
        "created_at": rep.created_at.isoformat() if rep.created_at else None,
    }


@router.get("/validations/{validation_id}/tests")
def get_validation_tests(
    validation_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return all baseline/patched regression and full-suite test executions and cases."""
    del current_user
    run = _get_run_or_404(db, validation_id)
    execs = list(
        db.scalars(
            select(TestExecution)
            .where(TestExecution.validation_run_id == run.id)
            .order_by(TestExecution.id.asc())
        )
    )
    cases_by_exec: dict[int, list[TestCaseResult]] = {}
    if execs:
        all_cases = list(
            db.scalars(
                select(TestCaseResult)
                .where(TestCaseResult.validation_run_id == run.id)
                .order_by(TestCaseResult.id.asc())
            )
        )
        for c in all_cases:
            cases_by_exec.setdefault(c.test_execution_id, []).append(c)

    return {
        "validation_run_id": run.id,
        "items": [_serialize_test_execution(te, cases_by_exec.get(te.id, [])) for te in execs],
        "total": len(execs),
    }


@router.get("/validations/{validation_id}/security-findings")
def get_validation_security_findings(
    validation_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    comparison_status: FindingComparisonStatus | None = Query(default=None),
    severity: FindingSeverity | None = Query(default=None),
    scanner: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Return normalized, secret-masked security findings for a validation run."""
    del current_user
    run = _get_run_or_404(db, validation_id)
    stmt = select(SecurityFinding).where(SecurityFinding.validation_run_id == run.id)
    count_stmt = (
        select(func.count())
        .select_from(SecurityFinding)
        .where(SecurityFinding.validation_run_id == run.id)
    )
    if comparison_status is not None:
        stmt = stmt.where(SecurityFinding.comparison_status == comparison_status)
        count_stmt = count_stmt.where(SecurityFinding.comparison_status == comparison_status)
    if severity is not None:
        stmt = stmt.where(SecurityFinding.severity == severity)
        count_stmt = count_stmt.where(SecurityFinding.severity == severity)
    if scanner is not None:
        stmt = stmt.where(SecurityFinding.scanner == scanner)
        count_stmt = count_stmt.where(SecurityFinding.scanner == scanner)

    total = db.scalar(count_stmt) or 0
    rows = list(
        db.scalars(
            stmt.order_by(SecurityFinding.id.asc()).offset(offset).limit(limit)
        )
    )
    return {
        "validation_run_id": run.id,
        "items": [_serialize_finding(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/validations/{validation_id}/resources")
def get_validation_resources(
    validation_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return sandbox container execution records (redacted bounded logs) and audit events."""
    del current_user
    run = _get_run_or_404(db, validation_id)
    execs = list(
        db.scalars(
            select(SandboxExecution)
            .where(SandboxExecution.validation_run_id == run.id)
            .order_by(SandboxExecution.id.asc())
        )
    )
    audits = list(
        db.scalars(
            select(SandboxAuditEvent)
            .where(SandboxAuditEvent.validation_run_id == run.id)
            .order_by(SandboxAuditEvent.step_index.asc(), SandboxAuditEvent.id.asc())
        )
    )
    return {
        "validation_run_id": run.id,
        "sandbox_executions": [_serialize_sandbox_execution(e) for e in execs],
        "audit_events": [_serialize_audit_event(a) for a in audits],
    }


@router.get("/validations/{validation_id}/handoff")
def get_phase7_handoff(
    validation_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return a signed, read-only Phase 7 handoff manifest for a verified validation run."""
    del current_user
    run = _get_run_or_404(db, validation_id)
    if run.outcome not in (ValidationOutcome.VERIFIED, ValidationOutcome.VERIFIED_WITH_WARNINGS):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Phase 7 handoff is only available for runs with outcome "
                "VERIFIED or VERIFIED_WITH_WARNINGS."
            ),
        )
    rep = db.scalar(
        select(ValidationReport).where(ValidationReport.validation_run_id == run.id)
    )
    ver = db.get(PatchVersion, run.patch_version_id)
    if rep is None or ver is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Validation report or patch version missing; cannot build Phase 7 handoff.",
        )

    payload_dict = dict(rep.report_payload or {})
    findings_summary = dict(payload_dict.get("security_findings_summary") or {})
    executed_scanners = list(payload_dict.get("executed_scanners") or [])
    skipped_scanners = dict(payload_dict.get("skipped_scanners") or {})

    try:
        return build_phase7_signed_handoff(
            validation_run_id=run.id,
            proposal_id=run.proposal_id,
            patch_version_id=run.patch_version_id,
            incident_id=run.incident_id,
            investigation_id=run.investigation_id,
            repository_id=run.repository_id,
            base_commit_hash=run.base_commit_hash or ver.base_commit_hash,
            outcome=run.outcome,
            isolation_mode=run.isolation_mode,
            development_only_isolation=run.development_only_isolation,
            validated_patch_sha256=run.patched_diff_sha256 or ver.diff_sha256,
            checkout_manifest_sha256=run.checkout_manifest_sha256,
            report_sha256=rep.report_sha256,
            findings_summary=findings_summary,
            warnings=list(run.warnings or []),
            executed_scanners=executed_scanners,
            skipped_scanners=skipped_scanners,
        )
    except Phase7HandoffSigningError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Phase 7 handoff signing key is not configured.",
        ) from exc


@router.post("/validations/{validation_id}/cancel")
def cancel_validation(
    validation_id: int,
    current_user: Annotated[User, Depends(require_role("analyst", "admin"))],
    db: Annotated[Session, Depends(get_db)],
    payload: CancelValidationRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Cancel an active validation run (analyst: own only; admin: any)."""
    req = payload or CancelValidationRequest()
    run = _get_run_or_404(db, validation_id)

    if current_user.role != "admin" and run.requested_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analysts may only cancel their own validation runs.",
        )
    if run.status in TERMINAL_VALIDATION_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Validation run is already in terminal status {run.status.value}.",
        )

    run.cancel_requested = True
    if run.status == ValidationLifecycleStatus.REQUESTED:
        if run.outcome is None:
            run.outcome = ValidationOutcome.CANCELLED
        run.finished_at = datetime.now(timezone.utc)
        transition_validation_status(
            db,
            run,
            ValidationLifecycleStatus.CANCELLED,
            actor_type="USER",
            actor_user_id=current_user.id,
            trigger="api_cancel",
            reason=req.reason,
        )
    db.commit()
    db.refresh(run)
    return _serialize_run(run)


@router.post(
    "/validations/{validation_id}/retry",
    status_code=status.HTTP_202_ACCEPTED,
)
async def retry_validation(
    validation_id: int,
    request: Request,
    current_user: Annotated[User, Depends(require_role("admin"))],
    db: Annotated[Session, Depends(get_db)],
    payload: RetryValidationRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Admin-only retry: creates a brand-new ValidationRun linked via retry_of_run_id (202)."""
    _enforce_validation_rate_limit(request, current_user)
    req = payload or RetryValidationRequest()
    prior_run = _get_run_or_404(db, validation_id)

    try:
        new_run = create_retry_validation_run(
            db,
            prior_run=prior_run,
            requested_by=current_user.id,
            reason=req.reason,
        )
    except DuplicateActiveValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ValidationQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": "60"},
        ) from exc

    db.commit()
    db.refresh(new_run)
    await _publish_validation(request, new_run)
    return _serialize_run(new_run)
