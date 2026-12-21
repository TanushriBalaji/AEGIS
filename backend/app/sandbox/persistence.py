"""Phase 6 validation persistence, quotas, lifecycle transitions, and audit helpers (D10, D11)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.models.validation import (
    ACTIVE_VALIDATION_STATUSES,
    ExecutionLifecycleHistory,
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
from app.sandbox.container_runtime import SandboxRunResult
from app.sandbox.findings import NormalizedSecurityFinding
from app.sandbox.lifecycle import TERMINAL_VALIDATION_STATUSES, validate_validation_transition
from app.sandbox.pytest_runner import SandboxTestRunResult
from app.sandbox.report_builder import BuiltValidationReport


class DuplicateActiveValidationError(RuntimeError):
    """Raised when an active validation run already exists for (proposal_id, patch_version_id)."""


class ValidationQuotaExceededError(RuntimeError):
    """Raised when global, per-user, or per-repository sandbox concurrency/daily quotas are exceeded."""


def check_validation_quotas(
    db: Session,
    *,
    requested_by: int,
    repository_id: int | None,
    cfg: Settings | None = None,
    now: datetime | None = None,
) -> None:
    """Enforce global, per-user concurrent, per-repo concurrent, and per-user daily quotas."""
    resolved = cfg or get_settings()
    ts_now = now or datetime.now(timezone.utc)

    active_total = (
        db.scalar(
            select(func.count())
            .select_from(ValidationRun)
            .where(ValidationRun.status.in_(ACTIVE_VALIDATION_STATUSES))
        )
        or 0
    )
    if active_total >= resolved.sandbox_max_concurrent_executions:
        raise ValidationQuotaExceededError(
            f"Global concurrent sandbox limit ({resolved.sandbox_max_concurrent_executions}) reached."
        )

    active_user = (
        db.scalar(
            select(func.count())
            .select_from(ValidationRun)
            .where(
                ValidationRun.requested_by == requested_by,
                ValidationRun.status.in_(ACTIVE_VALIDATION_STATUSES),
            )
        )
        or 0
    )
    if active_user >= resolved.validation_max_concurrent_per_user:
        raise ValidationQuotaExceededError(
            f"Per-user concurrent validation limit ({resolved.validation_max_concurrent_per_user}) reached."
        )

    if repository_id is not None:
        active_repo = (
            db.scalar(
                select(func.count())
                .select_from(ValidationRun)
                .where(
                    ValidationRun.repository_id == repository_id,
                    ValidationRun.status.in_(ACTIVE_VALIDATION_STATUSES),
                )
            )
            or 0
        )
        if active_repo >= resolved.validation_max_concurrent_per_repo:
            raise ValidationQuotaExceededError(
                f"Per-repository concurrent validation limit ({resolved.validation_max_concurrent_per_repo}) reached."
            )

    cutoff = ts_now - timedelta(hours=24)
    daily_user = (
        db.scalar(
            select(func.count())
            .select_from(ValidationRun)
            .where(
                ValidationRun.requested_by == requested_by,
                ValidationRun.created_at >= cutoff,
            )
        )
        or 0
    )
    if daily_user >= resolved.validation_daily_cap_per_user:
        raise ValidationQuotaExceededError(
            f"Daily validation cap ({resolved.validation_daily_cap_per_user}) reached for this user."
        )


def create_validation_run(
    db: Session,
    *,
    proposal_id: int,
    patch_version_id: int,
    incident_id: int,
    investigation_id: int,
    repository_id: int | None,
    base_commit_hash: str | None,
    profile_name: str,
    requested_by: int,
    is_test: bool = False,
    retry_of_run_id: int | None = None,
    trigger: str = "api_request",
    reason: str | None = None,
    enforce_quotas: bool = True,
    cfg: Settings | None = None,
    now: datetime | None = None,
) -> ValidationRun:
    """Create a new ValidationRun + initial REQUESTED history row; enforces DB active uniqueness."""
    resolved = cfg or get_settings()
    ts_now = now or datetime.now(timezone.utc)
    existing_active = db.scalar(
        select(ValidationRun.id).where(
            ValidationRun.proposal_id == proposal_id,
            ValidationRun.patch_version_id == patch_version_id,
            ValidationRun.status.in_(ACTIVE_VALIDATION_STATUSES),
        )
    )
    if existing_active is not None:
        raise DuplicateActiveValidationError(
            f"An active validation run already exists for proposal {proposal_id} version {patch_version_id}."
        )
    if enforce_quotas:
        check_validation_quotas(
            db,
            requested_by=requested_by,
            repository_id=repository_id,
            cfg=resolved,
            now=ts_now,
        )

    run = ValidationRun(
        retry_of_run_id=retry_of_run_id,
        proposal_id=proposal_id,
        patch_version_id=patch_version_id,
        incident_id=incident_id,
        investigation_id=investigation_id,
        repository_id=repository_id,
        base_commit_hash=base_commit_hash,
        profile_name=profile_name,
        status=ValidationLifecycleStatus.REQUESTED,
        requested_by=requested_by,
        is_test=is_test,
        expires_at=ts_now + timedelta(seconds=resolved.sandbox_max_execution_lifetime_seconds),
    )
    try:
        with db.begin_nested():
            db.add(run)
            db.flush()
    except IntegrityError as exc:
        raise DuplicateActiveValidationError(
            f"An active validation run already exists for proposal {proposal_id} version {patch_version_id}."
        ) from exc

    db.add(
        ExecutionLifecycleHistory(
            validation_run_id=run.id,
            from_status=None,
            to_status=ValidationLifecycleStatus.REQUESTED,
            actor_type="USER",
            actor_user_id=requested_by,
            trigger=trigger,
            reason=reason,
        )
    )
    db.flush()
    return run


def create_retry_validation_run(
    db: Session,
    *,
    prior_run: ValidationRun,
    requested_by: int,
    reason: str = "Retry requested",
    cfg: Settings | None = None,
    now: datetime | None = None,
) -> ValidationRun:
    """Retry creates a brand-new ValidationRun linked via ``retry_of_run_id`` (never mutates prior run)."""
    if prior_run.status not in TERMINAL_VALIDATION_STATUSES:
        raise DuplicateActiveValidationError(
            f"Cannot retry validation run {prior_run.id} while status is {prior_run.status.value}"
        )
    return create_validation_run(
        db,
        proposal_id=prior_run.proposal_id,
        patch_version_id=prior_run.patch_version_id,
        incident_id=prior_run.incident_id,
        investigation_id=prior_run.investigation_id,
        repository_id=prior_run.repository_id,
        base_commit_hash=prior_run.base_commit_hash,
        profile_name=prior_run.profile_name,
        requested_by=requested_by,
        is_test=prior_run.is_test,
        retry_of_run_id=prior_run.id,
        trigger="api_retry",
        reason=reason,
        cfg=cfg,
        now=now,
    )


def transition_validation_status(
    db: Session,
    run: ValidationRun,
    to_status: ValidationLifecycleStatus,
    *,
    actor_type: str = "SYSTEM",
    actor_user_id: int | None = None,
    trigger: str = "orchestrator",
    reason: str | None = None,
) -> None:
    """Validate and apply a lifecycle transition, appending an immutable history row."""
    from_status = run.status
    validate_validation_transition(from_status, to_status)
    run.status = to_status
    db.add(
        ExecutionLifecycleHistory(
            validation_run_id=run.id,
            from_status=from_status,
            to_status=to_status,
            actor_type=actor_type,
            actor_user_id=actor_user_id,
            trigger=trigger,
            reason=(reason[:1000] if reason else None),
        )
    )
    db.flush()


def record_audit_event(
    db: Session,
    *,
    validation_run_id: int,
    step_index: int,
    stage_name: str,
    action: str,
    input_bytes: int,
    output_bytes: int,
    input_payload: bytes | str = b"",
    output_payload: bytes | str = b"",
    duration_ms: float,
    status: str,
    error_class: str | None = None,
    sandbox_execution_id: int | None = None,
) -> SandboxAuditEvent:
    """Record an append-only audit event storing ONLY sizes and SHA-256 hashes (never raw content)."""
    in_b = input_payload.encode("utf-8") if isinstance(input_payload, str) else input_payload
    out_b = output_payload.encode("utf-8") if isinstance(output_payload, str) else output_payload
    ev = SandboxAuditEvent(
        validation_run_id=validation_run_id,
        sandbox_execution_id=sandbox_execution_id,
        step_index=step_index,
        stage_name=stage_name[:100],
        action=action[:100],
        input_bytes=max(0, int(input_bytes)),
        output_bytes=max(0, int(output_bytes)),
        input_sha256=hashlib.sha256(in_b).hexdigest(),
        output_sha256=hashlib.sha256(out_b).hexdigest(),
        duration_ms=max(0.0, round(float(duration_ms), 3)),
        status=status[:32],
        error_class=error_class[:255] if error_class else None,
    )
    db.add(ev)
    db.flush()
    return ev


def check_cancel_requested(session_factory: sessionmaker[Session], validation_run_id: int) -> bool:
    """Fresh short-lived DB check used between stages and inside mid-test cancel polling."""
    try:
        with session_factory() as db:
            flag = db.scalar(
                select(ValidationRun.cancel_requested).where(ValidationRun.id == validation_run_id)
            )
            return bool(flag)
    except Exception:
        return False


def persist_sandbox_execution(
    db: Session,
    *,
    validation_run_id: int,
    stage_name: str,
    profile_name: str,
    image_ref: str,
    result: SandboxRunResult,
    expires_at: datetime,
    now: datetime,
) -> SandboxExecution:
    if result.timed_out:
        st = SandboxExecutionStatus.TIMED_OUT
    elif result.oom_killed:
        st = SandboxExecutionStatus.OOM_KILLED
    elif not result.cleanup_succeeded:
        st = SandboxExecutionStatus.CLEANUP_FAILED
    else:
        st = SandboxExecutionStatus.CLEANED_UP

    row = SandboxExecution(
        validation_run_id=validation_run_id,
        stage_name=stage_name[:64],
        profile_name=profile_name[:64],
        image_ref=image_ref[:255],
        isolation_mode=result.isolation_mode[:64],
        development_only_isolation=result.development_only_isolation,
        container_id=result.container_id[:128] if result.container_id else None,
        status=st,
        inspect_verified=result.inspect_verified,
        inspect_snapshot=dict(result.inspect_snapshot or {}),
        exit_code=result.exit_code,
        oom_killed=result.oom_killed,
        timed_out=result.timed_out,
        duration_ms=result.duration_ms,
        stdout_excerpt=result.stdout_excerpt,
        stderr_excerpt=result.stderr_excerpt,
        log_sha256=result.log_sha256,
        log_truncated=result.log_truncated,
        cleanup_attempts=result.cleanup_attempts,
        cleanup_error=result.cleanup_error[:1000] if result.cleanup_error else None,
        expires_at=expires_at,
        cleaned_up_at=now if result.cleanup_succeeded else None,
        finished_at=now,
    )
    db.add(row)
    db.flush()
    return row


def persist_test_execution_and_cases(
    db: Session,
    *,
    validation_run_id: int,
    sandbox_execution_id: int | None,
    test_res: SandboxTestRunResult,
) -> TestExecution:
    pj = test_res.parsed_junit
    te = TestExecution(
        validation_run_id=validation_run_id,
        sandbox_execution_id=sandbox_execution_id,
        run_kind=test_res.run_kind,
        classification=test_res.classification,
        tests_collected=pj.tests_collected if pj else 0,
        tests_passed=pj.tests_passed if pj else 0,
        tests_failed=pj.tests_failed if pj else 0,
        tests_errored=pj.tests_errored if pj else 0,
        tests_skipped=pj.tests_skipped if pj else 0,
        exit_code=test_res.sandbox_result.exit_code,
        duration_ms=test_res.sandbox_result.duration_ms,
        junit_sha256=pj.junit_sha256 if pj else None,
        summary=test_res.summary[:2000],
    )
    db.add(te)
    db.flush()

    if pj is not None:
        for case in pj.cases:
            db.add(
                TestCaseResult(
                    validation_run_id=validation_run_id,
                    test_execution_id=te.id,
                    node_id=case.node_id[:512],
                    classname=case.classname[:255] if case.classname else None,
                    test_name=case.test_name[:255],
                    outcome=case.outcome,
                    duration_ms=case.duration_ms,
                    failure_type=case.failure_type[:255] if case.failure_type else None,
                    message=case.message[:2000] if case.message else None,
                )
            )
        db.flush()
    return te


def persist_security_findings(
    db: Session,
    *,
    validation_run_id: int,
    sandbox_execution_id: int | None,
    findings: Sequence[NormalizedSecurityFinding],
) -> None:
    for f in findings:
        db.add(
            SecurityFinding(
                validation_run_id=validation_run_id,
                sandbox_execution_id=sandbox_execution_id,
                scanner=f.scanner[:64],
                rule_id=f.rule_id[:255],
                file_path=f.file_path[:512],
                start_line=f.start_line,
                end_line=f.end_line,
                severity=f.severity,
                comparison_status=f.comparison_status,
                description=f.description[:2000],
                fingerprint=f.fingerprint,
                scanner_version=f.scanner_version[:64],
            )
        )
    db.flush()


def persist_validation_report(
    db: Session,
    *,
    run: ValidationRun,
    outcome: ValidationOutcome,
    built_report: BuiltValidationReport,
    scanner_manifest: dict[str, Any],
) -> ValidationReport:
    rep = ValidationReport(
        validation_run_id=run.id,
        proposal_id=run.proposal_id,
        patch_version_id=run.patch_version_id,
        outcome=outcome,
        isolation_mode=run.isolation_mode,
        development_only_isolation=run.development_only_isolation,
        report_payload=built_report.payload,
        report_sha256=built_report.report_sha256,
        scanner_manifest=scanner_manifest,
    )
    db.add(rep)
    db.flush()
    return rep
