"""Plain typed state machine driving the Phase 6 sandbox validation lifecycle (D6-D11).

DESIGN CHOICE (Plain Typed State Machine vs LangGraph):
Phase 6 has zero LLM calls and a strictly linear, security-critical execution
pipeline (verify handoff -> checkout -> baseline test -> patch apply ->
patched test -> full suite -> offline scan -> deterministic decision ->
report -> cleanup). A plain typed state machine gives explicit ``try/finally``
resource guarantees, direct DB-backed mid-test cancellation polling, zero
checkpoint serialization of large binary source trees, and deterministic
append-only audit rows per stage.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.investigation.git_runner import GitRunnerError, GitSecurityError, RestrictedGitRunner
from app.models.remediation import (
    PatchArtifact,
    PatchArtifactType,
    PatchValidationResult,
    PatchVersion,
    RegressionTestArtifact,
    RemediationPlan,
    RemediationProposal,
    ValidationStage,
)
from app.models.validation import (
    RegressionClassification,
    TestRunKind,
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationRun,
)
from app.remediation.handoff import HandoffSigningError, build_signed_handoff
from app.sandbox.capabilities import DockerCapabilities, SandboxIsolationError
from app.sandbox.checkout_and_patch import (
    PatchVerificationError,
    apply_patch_to_checkout,
    checkout_base_commit,
)
from app.sandbox.container_runtime import (
    SandboxContainerRuntime,
    SandboxInspectError,
    SandboxRuntimeError,
    probe_docker_proxy,
)
from app.sandbox.decision_engine import Clock, DecisionInput, evaluate_validation_decision
from app.sandbox.handoff_verifier import verify_handoff_with_db
from app.sandbox.lifecycle import TERMINAL_VALIDATION_STATUSES
from app.sandbox.persistence import (
    check_cancel_requested,
    persist_sandbox_execution,
    persist_security_findings,
    persist_test_execution_and_cases,
    persist_validation_report,
    record_audit_event,
    transition_validation_status,
)
from app.sandbox.profiles import SandboxPolicyError, build_scanner_profile, resolve_sandbox_profile
from app.sandbox.pytest_runner import run_pytest_in_sandbox
from app.sandbox.report_builder import build_validation_report
from app.sandbox.result_classifier import compare_full_suites
from app.sandbox.scanner_runner import run_baseline_and_patched_scans

logger = logging.getLogger(__name__)


class TransientValidationInfraError(RuntimeError):
    """Raised when a transient Docker/broker/runtime failure should trigger RabbitMQ retry tiers."""


@dataclass(frozen=True)
class OrchestratorOutcome:
    validation_run_id: int
    final_status: ValidationLifecycleStatus
    outcome: ValidationOutcome | None
    skipped_already_terminal: bool = False


def _build_handoff_from_db(
    db: Session,
    *,
    proposal_id: int,
    patch_version_id: int,
    signing_key: str,
) -> dict[str, Any] | None:
    """Reconstruct the signed Phase 5 handoff manifest from DB artifacts for D6 verification."""
    prop = db.get(RemediationProposal, proposal_id)
    ver = db.get(PatchVersion, patch_version_id)
    if prop is None or ver is None or ver.proposal_id != prop.id:
        return None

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
        signing_key=signing_key,
    )


def _finalize_run_with_report(
    db: Session,
    *,
    run: ValidationRun,
    final_status: ValidationLifecycleStatus,
    decision_input: DecisionInput,
    clock: Clock,
    repository_name: str | None = None,
    test_summaries: list[dict[str, Any]] | None = None,
    scanner_manifest: dict[str, Any] | None = None,
    trigger: str = "orchestrator_finalize",
    error_class: str | None = None,
    error_message: str | None = None,
) -> ValidationOutcome:
    now = clock()
    decision = evaluate_validation_decision(decision_input, clock=clock)
    built = build_validation_report(
        validation_run_id=run.id,
        proposal_id=run.proposal_id,
        patch_version_id=run.patch_version_id,
        incident_id=run.incident_id,
        investigation_id=run.investigation_id,
        repository_name=repository_name,
        base_commit_hash=run.base_commit_hash,
        profile_name=run.profile_name,
        isolation_mode=run.isolation_mode,
        development_only_isolation=run.development_only_isolation,
        decision=decision,
        test_summaries=test_summaries or [],
        findings=decision_input.security_findings,
        scanner_manifest=scanner_manifest or {},
        checkout_manifest_sha256=run.checkout_manifest_sha256,
        patched_diff_sha256=run.patched_diff_sha256,
        generated_at=now,
    )
    if run.outcome is None:
        run.outcome = decision.outcome
    run.warnings = list(decision.warnings)
    run.decision_reasons = list(decision.reasons)
    if error_class:
        run.error_class = error_class[:255]
    if error_message:
        run.error_message = error_message[:1000]
    run.finished_at = now
    persist_validation_report(
        db,
        run=run,
        outcome=decision.outcome,
        built_report=built,
        scanner_manifest=scanner_manifest or {},
    )
    if run.status not in TERMINAL_VALIDATION_STATUSES:
        transition_validation_status(
            db,
            run,
            final_status,
            actor_type="SYSTEM",
            trigger=trigger,
            reason="; ".join(decision.reasons)[:1000],
        )
    db.commit()
    return decision.outcome


def run_validation_pipeline(
    *,
    validation_run_id: int,
    session_factory: sessionmaker[Session],
    runtime: SandboxContainerRuntime | None = None,
    capabilities_probe: Callable[[], DockerCapabilities] | None = None,
    git_runner: RestrictedGitRunner | None = None,
    handoff_manifest_override: dict[str, Any] | None = None,
    skip_security_scan: bool = False,
    clock: Clock | None = None,
    cfg: Settings | None = None,
) -> OrchestratorOutcome:
    """Execute one Phase 6 validation run through the deterministic typed state machine."""
    resolved_cfg = cfg or get_settings()
    clk = clock or (lambda: datetime.now(timezone.utc))
    sbx_runtime = runtime or SandboxContainerRuntime(cfg=resolved_cfg)
    probe_fn = capabilities_probe or probe_docker_proxy
    cancel_fn = lambda: check_cancel_requested(session_factory, validation_run_id)

    step_idx = 0

    def _next_step() -> int:
        nonlocal step_idx
        val = step_idx
        step_idx += 1
        return val

    # Stage 0: Load run & redelivery idempotency check
    with session_factory() as db:
        run = db.get(ValidationRun, validation_run_id)
        if run is None:
            raise ValueError(f"ValidationRun {validation_run_id} not found")
        if run.status in TERMINAL_VALIDATION_STATUSES:
            return OrchestratorOutcome(
                validation_run_id=run.id,
                final_status=run.status,
                outcome=run.outcome,
                skipped_already_terminal=True,
            )
        if run.cancel_requested:
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.CANCELLED,
                decision_input=DecisionInput(cancelled=True, scanner_db_updated_at=clk()),
                clock=clk,
                trigger="cancel_before_start",
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.CANCELLED, outcome)

        if run.status != ValidationLifecycleStatus.REQUESTED:
            # Redelivery after a previous worker died mid-run (or DB dropped mid-run):
            # never re-insert append-only rows into an interrupted run; clean up any
            # orphaned sandbox resources for this run and finalize as ENVIRONMENT_FAILURE.
            try:
                ctrs, vols = sbx_runtime.list_aegis_sandbox_resources()
                prefix = f"run-{run.id}-"
                for c in ctrs:
                    eid = str((c.get("labels") or {}).get("aegis.execution_id", ""))
                    if eid == str(run.id) or eid.startswith(prefix):
                        sbx_runtime.cleanup_resources(container_id=c.get("id"))
                for v in vols:
                    eid = str((v.get("labels") or {}).get("aegis.execution_id", ""))
                    if eid == str(run.id) or eid.startswith(prefix):
                        sbx_runtime.cleanup_resources(volume_name=v.get("name"))
            except Exception:
                pass
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.FAILED,
                decision_input=DecisionInput(
                    infra_error=f"WorkerInterruptedDuring:{run.status.value}",
                    isolation_mode=run.isolation_mode,
                    development_only_isolation=run.development_only_isolation,
                    scanner_db_updated_at=clk(),
                ),
                clock=clk,
                trigger="redelivery_after_worker_crash",
                error_class="WorkerInterrupted",
                error_message=f"Previous worker interrupted during {run.status.value}; retry creates a new run.",
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.FAILED, outcome)

        run.started_at = run.started_at or clk()
        transition_validation_status(
            db,
            run,
            ValidationLifecycleStatus.PACKAGE_VERIFICATION,
            trigger="pipeline_start",
        )
        db.commit()

        # Stage 1: Independent D6 Handoff Verification (BEFORE any container is created!)
        t0 = time.monotonic()
        signing_key = resolved_cfg.remediation_handoff_signing_key or ""
        try:
            manifest = (
                handoff_manifest_override
                if handoff_manifest_override is not None
                else _build_handoff_from_db(
                    db,
                    proposal_id=run.proposal_id,
                    patch_version_id=run.patch_version_id,
                    signing_key=signing_key,
                )
            )
        except HandoffSigningError as exc:
            record_audit_event(
                db,
                validation_run_id=run.id,
                step_index=_next_step(),
                stage_name="package_verification",
                action="build_handoff",
                input_bytes=0,
                output_bytes=0,
                duration_ms=(time.monotonic() - t0) * 1000.0,
                status="FAILED",
                error_class=type(exc).__name__,
            )
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.FAILED,
                decision_input=DecisionInput(
                    infra_error="Handoff signing key not configured",
                    scanner_db_updated_at=clk(),
                ),
                clock=clk,
                trigger="signing_key_missing",
                error_class=type(exc).__name__,
                error_message="Handoff signing key not configured.",
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.FAILED, outcome)

        if manifest is None:
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.BLOCKED,
                decision_input=DecisionInput(handoff_verified=False, scanner_db_updated_at=clk()),
                clock=clk,
                trigger="proposal_missing",
                error_class="HandoffMissingError",
                error_message="Proposal or patch version missing.",
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.BLOCKED, outcome)

        gate = verify_handoff_with_db(
            db,
            manifest,
            proposal_id=run.proposal_id,
            patch_version_id=run.patch_version_id,
            cfg=resolved_cfg,
        )
        record_audit_event(
            db,
            validation_run_id=run.id,
            step_index=_next_step(),
            stage_name="package_verification",
            action="verify_handoff",
            input_bytes=len(str(manifest.get("payload_sha256") or "")),
            output_bytes=len("; ".join(gate.errors)),
            input_payload=str(manifest.get("payload_sha256") or ""),
            output_payload="; ".join(gate.errors) or "OK",
            duration_ms=(time.monotonic() - t0) * 1000.0,
            status="OK" if gate.passed else "BLOCKED",
            error_class=None if gate.passed else "HandoffVerificationFailed",
        )
        run.handoff_payload_sha256 = gate.payload_sha256 if len(gate.payload_sha256) == 64 else None
        if not gate.passed:
            # ZERO containers created when handoff verification fails!
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.BLOCKED,
                decision_input=DecisionInput(handoff_verified=False, scanner_db_updated_at=clk()),
                clock=clk,
                repository_name=gate.repository_name,
                trigger="handoff_blocked",
                error_class="HandoffVerificationFailed",
                error_message="; ".join(gate.errors)[:1000],
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.BLOCKED, outcome)

        payload = manifest["payload"]
        repo_name = gate.repository_name or ""
        base_commit = gate.base_commit_hash
        unified_diff = str(payload["unified_diff"])
        allowed_files = list((payload.get("plan") or {}).get("allowed_files") or [])
        patched_hashes = dict(gate.patched_file_hashes or {})
        reg_tests = list(payload.get("regression_tests") or [])
        reg_test_files: dict[str, bytes] = {
            str(t["file_path"]): str(t["code"]).encode("utf-8")
            for t in reg_tests
            if t.get("file_path") and t.get("code")
        }
        expected_failure_text = " ".join(
            f"{t.get('defect_description', '')} {t.get('expected_result', '')}" for t in reg_tests
        ).strip()

        run.base_commit_hash = base_commit
        transition_validation_status(
            db,
            run,
            ValidationLifecycleStatus.SANDBOX_PROVISIONING,
            trigger="handoff_verified",
        )
        db.commit()

    # Check cancel before Docker capability probe & checkout
    if cancel_fn():
        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.CANCELLED,
                decision_input=DecisionInput(cancelled=True, scanner_db_updated_at=clk()),
                clock=clk,
                repository_name=repo_name,
                trigger="cancelled_before_provisioning",
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.CANCELLED, outcome)

    # Stage 2: Docker capability probe, profile resolution, and clean git archive checkout
    t0 = time.monotonic()
    try:
        caps = probe_fn()
        exec_profile = resolve_sandbox_profile(
            run.profile_name,
            capabilities=caps,
            cfg=resolved_cfg,
        )
        scanner_profile = build_scanner_profile(capabilities=caps, cfg=resolved_cfg)
        checkout = checkout_base_commit(
            repo_name,
            base_commit,
            git_runner=git_runner,
        )
    except (SandboxIsolationError, SandboxPolicyError) as exc:
        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.BLOCKED,
                decision_input=DecisionInput(
                    isolation_inspect_verified=False,
                    scanner_db_updated_at=clk(),
                ),
                clock=clk,
                repository_name=repo_name,
                trigger="profile_refused",
                error_class=type(exc).__name__,
                error_message=str(exc),
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.BLOCKED, outcome)
    except (SandboxRuntimeError, GitRunnerError, GitSecurityError, Exception) as exc:
        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.FAILED,
                decision_input=DecisionInput(
                    infra_error=f"{type(exc).__name__}",
                    scanner_db_updated_at=clk(),
                ),
                clock=clk,
                repository_name=repo_name,
                trigger="provisioning_infra_error",
                error_class=type(exc).__name__,
                error_message=str(exc)[:1000],
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.FAILED, outcome)

    with session_factory() as db:
        run = db.get(ValidationRun, validation_run_id)
        assert run is not None
        run.isolation_mode = caps.isolation_mode
        run.development_only_isolation = caps.development_only
        run.checkout_manifest_sha256 = checkout.manifest_sha256
        record_audit_event(
            db,
            validation_run_id=run.id,
            step_index=_next_step(),
            stage_name="sandbox_provisioning",
            action="checkout_base_commit",
            input_bytes=len(base_commit),
            output_bytes=checkout.total_bytes,
            input_payload=base_commit,
            output_payload=checkout.manifest_sha256,
            duration_ms=(time.monotonic() - t0) * 1000.0,
            status="OK",
        )
        transition_validation_status(
            db,
            run,
            ValidationLifecycleStatus.BASELINE_TESTING,
            trigger="checkout_complete",
        )
        db.commit()

    test_summaries: list[dict[str, Any]] = []
    cleanup_failed = False
    resource_breached = False
    inspect_ok = True

    try:
        # Stage 3: Baseline Regression Test on ORIGINAL code
        if cancel_fn():
            raise _CancelledSignal()
        t0 = time.monotonic()
        base_reg = run_pytest_in_sandbox(
            sbx_runtime,
            exec_profile,
            tree_files=checkout.files,
            run_kind=TestRunKind.BASELINE_REGRESSION,
            target_paths=sorted(reg_test_files.keys()),
            injected_test_files=reg_test_files,
            expected_failure_text=expected_failure_text,
            timeout_seconds=resolved_cfg.sandbox_regression_test_timeout_seconds,
            execution_id=f"run-{validation_run_id}-breg",
            cancel_check=cancel_fn,
        )
        if cancel_fn():
            raise _CancelledSignal()
        cleanup_failed = cleanup_failed or (not base_reg.sandbox_result.cleanup_succeeded)
        resource_breached = resource_breached or base_reg.sandbox_result.oom_killed or base_reg.sandbox_result.timed_out
        test_summaries.append({"run_kind": TestRunKind.BASELINE_REGRESSION.value, "classification": base_reg.classification.value, "summary": base_reg.summary})

        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            se = persist_sandbox_execution(
                db,
                validation_run_id=run.id,
                stage_name="baseline_regression",
                profile_name=exec_profile.name,
                image_ref=exec_profile.image_ref,
                result=base_reg.sandbox_result,
                expires_at=run.expires_at or clk(),
                now=clk(),
            )
            persist_test_execution_and_cases(db, validation_run_id=run.id, sandbox_execution_id=se.id, test_res=base_reg)
            record_audit_event(
                db,
                validation_run_id=run.id,
                sandbox_execution_id=se.id,
                step_index=_next_step(),
                stage_name="baseline_testing",
                action="baseline_regression_pytest",
                input_bytes=checkout.total_bytes,
                output_bytes=len(base_reg.summary),
                output_payload=base_reg.summary,
                duration_ms=(time.monotonic() - t0) * 1000.0,
                status=base_reg.classification.value,
            )
            transition_validation_status(db, run, ValidationLifecycleStatus.PATCH_APPLICATION, trigger="baseline_tested")
            db.commit()

        # Stage 4: Pure-Python Patch Application & Independent SHA-256 Verification
        if cancel_fn():
            raise _CancelledSignal()
        t0 = time.monotonic()
        try:
            patched = apply_patch_to_checkout(
                checkout,
                unified_diff=unified_diff,
                expected_patched_hashes=patched_hashes,
                allowed_files=allowed_files,
            )
        except PatchVerificationError as exc:
            with session_factory() as db:
                run = db.get(ValidationRun, validation_run_id)
                assert run is not None
                record_audit_event(
                    db,
                    validation_run_id=run.id,
                    step_index=_next_step(),
                    stage_name="patch_application",
                    action="apply_and_verify_hashes",
                    input_bytes=len(unified_diff.encode("utf-8")),
                    output_bytes=len(str(exc)),
                    output_payload=str(exc),
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                    status="BLOCKED",
                    error_class=type(exc).__name__,
                )
                outcome = _finalize_run_with_report(
                    db,
                    run=run,
                    final_status=ValidationLifecycleStatus.BLOCKED,
                    decision_input=DecisionInput(
                        isolation_mode=caps.isolation_mode,
                        development_only_isolation=caps.development_only,
                        patch_hashes_verified=False,
                        baseline_regression=base_reg.classification,
                        scanner_db_updated_at=clk(),
                    ),
                    clock=clk,
                    repository_name=repo_name,
                    test_summaries=test_summaries,
                    trigger="patch_hash_mismatch",
                    error_class=type(exc).__name__,
                    error_message=str(exc)[:1000],
                )
                return OrchestratorOutcome(run.id, ValidationLifecycleStatus.BLOCKED, outcome)

        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            run.patched_diff_sha256 = patched.diff_sha256
            record_audit_event(
                db,
                validation_run_id=run.id,
                step_index=_next_step(),
                stage_name="patch_application",
                action="apply_and_verify_hashes",
                input_bytes=len(unified_diff.encode("utf-8")),
                output_bytes=len(patched.changed_files),
                input_payload=patched.diff_sha256,
                output_payload=",".join(patched.changed_files),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                status="OK",
            )
            transition_validation_status(db, run, ValidationLifecycleStatus.REGRESSION_TESTING, trigger="patch_applied")
            db.commit()

        # Stage 5: Patched Regression Test
        if cancel_fn():
            raise _CancelledSignal()
        t0 = time.monotonic()
        patched_reg = run_pytest_in_sandbox(
            sbx_runtime,
            exec_profile,
            tree_files=patched.files,
            run_kind=TestRunKind.PATCHED_REGRESSION,
            target_paths=sorted(reg_test_files.keys()),
            injected_test_files=reg_test_files,
            timeout_seconds=resolved_cfg.sandbox_regression_test_timeout_seconds,
            execution_id=f"run-{validation_run_id}-preg",
            cancel_check=cancel_fn,
        )
        if cancel_fn():
            raise _CancelledSignal()
        cleanup_failed = cleanup_failed or (not patched_reg.sandbox_result.cleanup_succeeded)
        resource_breached = resource_breached or patched_reg.sandbox_result.oom_killed or patched_reg.sandbox_result.timed_out
        test_summaries.append({"run_kind": TestRunKind.PATCHED_REGRESSION.value, "classification": patched_reg.classification.value, "summary": patched_reg.summary})

        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            se = persist_sandbox_execution(
                db,
                validation_run_id=run.id,
                stage_name="patched_regression",
                profile_name=exec_profile.name,
                image_ref=exec_profile.image_ref,
                result=patched_reg.sandbox_result,
                expires_at=run.expires_at or clk(),
                now=clk(),
            )
            persist_test_execution_and_cases(db, validation_run_id=run.id, sandbox_execution_id=se.id, test_res=patched_reg)
            record_audit_event(
                db,
                validation_run_id=run.id,
                sandbox_execution_id=se.id,
                step_index=_next_step(),
                stage_name="regression_testing",
                action="patched_regression_pytest",
                input_bytes=checkout.total_bytes,
                output_bytes=len(patched_reg.summary),
                output_payload=patched_reg.summary,
                duration_ms=(time.monotonic() - t0) * 1000.0,
                status=patched_reg.classification.value,
            )
            transition_validation_status(db, run, ValidationLifecycleStatus.FULL_TESTING, trigger="regression_tested")
            db.commit()

        # Stage 6: Baseline & Patched Full Test Suite + Per-Test Comparison
        if cancel_fn():
            raise _CancelledSignal()
        t0 = time.monotonic()
        base_full = run_pytest_in_sandbox(
            sbx_runtime,
            exec_profile,
            tree_files=checkout.files,
            run_kind=TestRunKind.BASELINE_FULL_SUITE,
            target_paths=(),
            timeout_seconds=resolved_cfg.sandbox_full_suite_timeout_seconds,
            execution_id=f"run-{validation_run_id}-bfull",
            cancel_check=cancel_fn,
        )
        if cancel_fn():
            raise _CancelledSignal()
        patched_full = run_pytest_in_sandbox(
            sbx_runtime,
            exec_profile,
            tree_files=patched.files,
            run_kind=TestRunKind.PATCHED_FULL_SUITE,
            target_paths=(),
            timeout_seconds=resolved_cfg.sandbox_full_suite_timeout_seconds,
            execution_id=f"run-{validation_run_id}-pfull",
            cancel_check=cancel_fn,
        )
        if cancel_fn():
            raise _CancelledSignal()
        cleanup_failed = cleanup_failed or (not base_full.sandbox_result.cleanup_succeeded) or (not patched_full.sandbox_result.cleanup_succeeded)
        resource_breached = resource_breached or base_full.sandbox_result.oom_killed or base_full.sandbox_result.timed_out or patched_full.sandbox_result.oom_killed or patched_full.sandbox_result.timed_out
        test_summaries.append({"run_kind": TestRunKind.BASELINE_FULL_SUITE.value, "classification": base_full.classification.value, "summary": base_full.summary})
        test_summaries.append({"run_kind": TestRunKind.PATCHED_FULL_SUITE.value, "classification": patched_full.classification.value, "summary": patched_full.summary})

        newly_failing: tuple[str, ...] = ()
        if base_full.parsed_junit is not None and patched_full.parsed_junit is not None:
            cmp = compare_full_suites(base_full.parsed_junit.cases, patched_full.parsed_junit.cases)
            newly_failing = cmp.newly_failing

        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            se_bf = persist_sandbox_execution(
                db,
                validation_run_id=run.id,
                stage_name="baseline_full_suite",
                profile_name=exec_profile.name,
                image_ref=exec_profile.image_ref,
                result=base_full.sandbox_result,
                expires_at=run.expires_at or clk(),
                now=clk(),
            )
            persist_test_execution_and_cases(db, validation_run_id=run.id, sandbox_execution_id=se_bf.id, test_res=base_full)
            se_pf = persist_sandbox_execution(
                db,
                validation_run_id=run.id,
                stage_name="patched_full_suite",
                profile_name=exec_profile.name,
                image_ref=exec_profile.image_ref,
                result=patched_full.sandbox_result,
                expires_at=run.expires_at or clk(),
                now=clk(),
            )
            persist_test_execution_and_cases(db, validation_run_id=run.id, sandbox_execution_id=se_pf.id, test_res=patched_full)
            record_audit_event(
                db,
                validation_run_id=run.id,
                sandbox_execution_id=se_pf.id,
                step_index=_next_step(),
                stage_name="full_testing",
                action="full_suite_comparison",
                input_bytes=checkout.total_bytes,
                output_bytes=len(newly_failing),
                output_payload=",".join(newly_failing) or "OK",
                duration_ms=(time.monotonic() - t0) * 1000.0,
                status="OK" if not newly_failing else "REGRESSION",
            )
            transition_validation_status(db, run, ValidationLifecycleStatus.SECURITY_SCANNING, trigger="full_suite_tested")
            db.commit()

        # Stage 7: Offline Security Scanning (Baseline vs Patched)
        if cancel_fn():
            raise _CancelledSignal()
        compared_findings = ()
        scanner_manifest: dict[str, Any] = {}
        scanner_crashed = False
        scanner_db_ts: datetime | None = clk()

        if not skip_security_scan:
            t0 = time.monotonic()
            scan_cmp = run_baseline_and_patched_scans(
                sbx_runtime,
                scanner_profile,
                base_files=checkout.files,
                patched_files=patched.files,
                clock=clk,
                execution_id_prefix=f"run-{validation_run_id}-scan",
                cancel_check=cancel_fn,
            )
            if cancel_fn():
                raise _CancelledSignal()
            compared_findings = scan_cmp.compared_findings
            scanner_manifest = scan_cmp.scanner_manifest
            scanner_crashed = scan_cmp.scanner_crashed
            scanner_db_ts = scan_cmp.patched.db_updated_at or scan_cmp.baseline.db_updated_at
            cleanup_failed = cleanup_failed or (not scan_cmp.baseline.sandbox_result.cleanup_succeeded) or (not scan_cmp.patched.sandbox_result.cleanup_succeeded)

            with session_factory() as db:
                run = db.get(ValidationRun, validation_run_id)
                assert run is not None
                se_sc = persist_sandbox_execution(
                    db,
                    validation_run_id=run.id,
                    stage_name="security_scan_patched",
                    profile_name=scanner_profile.name,
                    image_ref=scanner_profile.image_ref,
                    result=scan_cmp.patched.sandbox_result,
                    expires_at=run.expires_at or clk(),
                    now=clk(),
                )
                persist_security_findings(
                    db,
                    validation_run_id=run.id,
                    sandbox_execution_id=se_sc.id,
                    findings=compared_findings,
                )
                record_audit_event(
                    db,
                    validation_run_id=run.id,
                    sandbox_execution_id=se_sc.id,
                    step_index=_next_step(),
                    stage_name="security_scanning",
                    action="offline_scanners",
                    input_bytes=checkout.total_bytes,
                    output_bytes=len(compared_findings),
                    output_payload=f"findings={len(compared_findings)},crashed={scanner_crashed}",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                    status="FAILED" if scanner_crashed else "OK",
                    error_class="ScannerCrashError" if scanner_crashed else None,
                )
                transition_validation_status(db, run, ValidationLifecycleStatus.RESULT_ANALYSIS, trigger="scanners_finished")
                db.commit()
        else:
            with session_factory() as db:
                run = db.get(ValidationRun, validation_run_id)
                assert run is not None
                transition_validation_status(db, run, ValidationLifecycleStatus.RESULT_ANALYSIS, trigger="scanners_skipped")
                db.commit()

        # Stage 8: Deterministic Decision & Report Persistence
        dec_input = DecisionInput(
            handoff_verified=True,
            isolation_inspect_verified=inspect_ok,
            patch_hashes_verified=True,
            scope_respected=True,
            isolation_mode=caps.isolation_mode,
            development_only_isolation=caps.development_only,
            baseline_regression=base_reg.classification,
            patched_regression=patched_reg.classification,
            baseline_full_suite=base_full.classification,
            patched_full_suite=patched_full.classification,
            newly_failing_tests=newly_failing,
            security_findings=compared_findings,
            scanner_crashed=scanner_crashed,
            scanner_db_updated_at=scanner_db_ts,
            resource_limit_breached=resource_breached,
            required_checks_skipped=skip_security_scan,
            cleanup_failed=cleanup_failed,
        )
        decision_preview = evaluate_validation_decision(dec_input, clock=clk)
        if decision_preview.outcome == ValidationOutcome.BLOCKED:
            final_st = ValidationLifecycleStatus.BLOCKED
        elif decision_preview.outcome in (ValidationOutcome.FAILED, ValidationOutcome.ENVIRONMENT_FAILURE, ValidationOutcome.INCONCLUSIVE):
            final_st = ValidationLifecycleStatus.FAILED
        else:
            final_st = ValidationLifecycleStatus.COMPLETED

        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=final_st,
                decision_input=dec_input,
                clock=clk,
                repository_name=repo_name,
                test_summaries=test_summaries,
                scanner_manifest=scanner_manifest,
                trigger="result_analysis_complete",
            )
            return OrchestratorOutcome(run.id, final_st, outcome)

    except _CancelledSignal:
        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.CANCELLED,
                decision_input=DecisionInput(
                    cancelled=True,
                    isolation_mode=caps.isolation_mode,
                    development_only_isolation=caps.development_only,
                    scanner_db_updated_at=clk(),
                ),
                clock=clk,
                repository_name=repo_name,
                test_summaries=test_summaries,
                trigger="cancelled_mid_run",
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.CANCELLED, outcome)

    except SandboxInspectError as exc:
        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.BLOCKED,
                decision_input=DecisionInput(
                    isolation_inspect_verified=False,
                    isolation_mode=caps.isolation_mode,
                    development_only_isolation=caps.development_only,
                    scanner_db_updated_at=clk(),
                ),
                clock=clk,
                repository_name=repo_name,
                test_summaries=test_summaries,
                trigger="inspect_verification_failed",
                error_class=type(exc).__name__,
                error_message=str(exc)[:1000],
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.BLOCKED, outcome)

    except (SandboxRuntimeError, ConnectionError, OSError) as exc:
        # Infrastructure failure NEVER becomes a patch failure; always ENVIRONMENT_FAILURE!
        with session_factory() as db:
            run = db.get(ValidationRun, validation_run_id)
            assert run is not None
            outcome = _finalize_run_with_report(
                db,
                run=run,
                final_status=ValidationLifecycleStatus.FAILED,
                decision_input=DecisionInput(
                    infra_error=type(exc).__name__,
                    isolation_mode=caps.isolation_mode,
                    development_only_isolation=caps.development_only,
                    scanner_db_updated_at=clk(),
                ),
                clock=clk,
                repository_name=repo_name,
                test_summaries=test_summaries,
                trigger="sandbox_runtime_infra_error",
                error_class=type(exc).__name__,
                error_message=str(exc)[:1000],
            )
            return OrchestratorOutcome(run.id, ValidationLifecycleStatus.FAILED, outcome)


class _CancelledSignal(Exception):
    """Internal control-flow signal when cancel_requested is observed mid-run."""
