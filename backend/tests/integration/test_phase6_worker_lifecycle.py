"""Milestone S7 real-container mid-test cancellation & reconciler crash-recovery tests.

Executed inside ``sandbox-worker``:
    docker compose exec -T sandbox-worker pytest -m sandbox -v
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import threading
import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.base import Base
from app.models.validation import (
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationRun,
)
from app.sandbox.container_runtime import (
    SANDBOX_EXECUTION_ID_LABEL,
    SANDBOX_EXPIRES_AT_LABEL,
    SANDBOX_LABEL_KEY,
    SANDBOX_LABEL_VALUE,
    SandboxContainerRuntime,
    _create_locked_container,
    probe_docker_proxy,
)
from app.sandbox.profiles import resolve_sandbox_profile
from app.sandbox.pytest_runner import run_pytest_in_sandbox
from app.sandbox.reconciler import reconcile_sandboxes
from app.models.validation import TestRunKind

pytestmark = pytest.mark.sandbox


def _make_sqlite_sf() -> sessionmaker[Session]:
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    return sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)


def test_s7_mid_test_cancellation_kills_and_removes_real_container() -> None:
    """Cancellation flag toggled mid-test kills the live sandbox container promptly and leaves zero leftovers."""
    caps = probe_docker_proxy()
    profile = resolve_sandbox_profile("python-demo-shop", capabilities=caps, timeout_seconds=30)
    runtime = SandboxContainerRuntime()

    cancelled = threading.Event()

    def _trigger_cancel() -> None:
        time.sleep(1.5)
        cancelled.set()

    t = threading.Thread(target=_trigger_cancel, daemon=True)
    t.start()

    started = time.monotonic()
    res = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files={"tests/test_slow.py": b"import time\ndef test_slow():\n    time.sleep(25)\n"},
        run_kind=TestRunKind.BASELINE_REGRESSION,
        target_paths=("tests/test_slow.py",),
        timeout_seconds=30,
        execution_id="s7-cancel-mid",
        cancel_check=cancelled.is_set,
    )
    elapsed = time.monotonic() - started
    t.join(timeout=5)

    assert cancelled.is_set() is True
    assert elapsed < 12.0, f"Mid-test cancellation should kill container promptly (took {elapsed:.1f}s)"
    assert res.sandbox_result.exit_code == 137
    assert res.sandbox_result.cleanup_succeeded is True

    ctrs, vols = runtime.list_aegis_sandbox_resources()
    assert ctrs == [] and vols == []


def test_s7_reconciler_cleans_dead_worker_expired_container_and_marks_env_failure() -> None:
    """Simulates worker crash: reconciler removes expired labelled container and marks run ENVIRONMENT_FAILURE."""
    sf = _make_sqlite_sf()
    caps = probe_docker_proxy()
    profile = resolve_sandbox_profile("python-demo-shop", capabilities=caps, timeout_seconds=30)
    runtime = SandboxContainerRuntime()

    now = datetime.now(timezone.utc)
    past = now - timedelta(minutes=5)

    with sf() as db:
        run = ValidationRun(
            proposal_id=1,
            patch_version_id=1,
            incident_id=1,
            investigation_id=1,
            profile_name="python-demo-shop",
            status=ValidationLifecycleStatus.BASELINE_TESTING,
            requested_by=1,
            is_test=True,
            expires_at=past,
        )
        db.add(run)
        db.commit()
        run_id = run.id

    # Spawn a real labelled expired container (simulating orphan left by crashed worker)
    client = runtime._client()
    ctr = None
    try:
        ctr, _ = _create_locked_container(
            client,
            profile=profile,
            execution_id=f"run-{run_id}-orphan",
            stage_name="orphan",
            command=["python", "-c", "import time; time.sleep(60)"],
            expires_at=past,
        )
        ctr.start()

        summary = reconcile_sandboxes(sf, runtime, clock=lambda: now)
        assert summary.containers_removed >= 1
        assert summary.expired_runs_marked == 1
        assert summary.errors == ()

        with sf() as db:
            refreshed = db.get(ValidationRun, run_id)
            assert refreshed is not None
            assert refreshed.status == ValidationLifecycleStatus.FAILED
            assert refreshed.outcome == ValidationOutcome.ENVIRONMENT_FAILURE
            assert refreshed.error_class == "WorkerCrashOrExpiredError"

        ctrs, vols = runtime.list_aegis_sandbox_resources()
        assert ctrs == [] and vols == []
    finally:
        if ctr is not None:
            try:
                ctr.remove(force=True)
            except Exception:
                pass
        client.close()


def test_s7_real_docker_orchestrator_end_to_end_demo_shop() -> None:
    """Real-Docker end-to-end orchestrator test on demo-shop (ZERO fakes for Docker or git)."""
    import hashlib
    from pathlib import Path
    from sqlalchemy import select
    from app.core.config import Settings
    from app.investigation.git_runner import RestrictedGitRunner
    from app.models.detection import DetectionRule, DetectorType, Incident
    from app.models.investigation import (
        Investigation,
        InvestigationStatus,
        Repository,
        RepositoryIndexStatus,
        RepositoryProviderType,
    )
    from app.models.remediation import (
        PatchArtifact,
        PatchArtifactType,
        PatchVersion,
        ProposalReview,
        ProposalStatus,
        RegressionTestArtifact,
        RemediationPlan,
        RemediationProposal,
        RemediationRiskLevel,
        ReviewDecision,
    )
    from app.models.user import User
    from app.models.validation import (
        ExecutionLifecycleHistory,
        RegressionClassification,
        SandboxAuditEvent,
        SandboxExecution,
        TestExecution,
        ValidationReport,
    )
    from app.remediation.diff_engine import apply_structured_edits
    from app.remediation.schemas import FileEditDraft
    from app.remediation.source_reader import compute_directory_sha256_manifest
    from app.sandbox.orchestrator import run_validation_pipeline
    from app.sandbox.persistence import create_validation_run
    from app.sandbox.report_builder import verify_report_hash

    sf = _make_sqlite_sf()
    signing_key = "test-only-s7-real-e2e-signing-key-32-bytes-minimum!"
    cfg = Settings(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        remediation_handoff_signing_key=signing_key,
        investigation_repo_root="/repos",
    )

    repo_root = Path("/repos/demo-shop")
    before_manifest = compute_directory_sha256_manifest(repo_root)
    base_commit = RestrictedGitRunner().rev_parse_head("demo-shop")
    base_pricing = (repo_root / "app" / "pricing.py").read_text(encoding="utf-8")

    applied = apply_structured_edits(
        {"app/pricing.py": base_pricing},
        [
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:\n        return 0\n    return (subtotal_cents * customer.discount_bps) // 10_000",
                new_snippet="    if subtotal_cents <= 0 or customer is None:\n        return 0\n    return (subtotal_cents * customer.discount_bps) // 10_000",
                explanation="Handle guest checkout with customer=None",
            )
        ],
    )
    patched_sha = hashlib.sha256(applied.patched_files["app/pricing.py"].encode("utf-8")).hexdigest()
    repro_code = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    repro_sha = hashlib.sha256(repro_code.encode("utf-8")).hexdigest()

    with sf() as db:
        u1 = User(email="e2e-req@example.com", hashed_password="x", role="analyst", is_active=True)
        u2 = User(email="e2e-rev@example.com", hashed_password="x", role="admin", is_active=True)
        db.add_all([u1, u2])
        db.flush()
        rule = DetectionRule(rule_id="r-s7", name="R", detector_type=DetectorType.ERROR_RATE_SPIKE, window_minutes=5)
        db.add(rule)
        db.flush()
        inc = Incident(incident_key="a" * 64, rule_id="r-s7", primary_service="demo-shop", title="Null ref", detection_source="err", is_test=True)
        db.add(inc)
        db.flush()
        repo = Repository(
            name="demo-shop",
            provider=RepositoryProviderType.LOCAL_GIT,
            default_branch="main",
            indexed_commit=base_commit,
            index_status=RepositoryIndexStatus.READY,
        )
        db.add(repo)
        db.flush()
        inv = Investigation(incident_id=inc.id, status=InvestigationStatus.COMPLETED, triggered_by=u1.id, is_test=True)
        db.add(inv)
        db.flush()
        prop = RemediationProposal(
            incident_id=inc.id,
            investigation_id=inv.id,
            repository_id=repo.id,
            base_commit_hash=base_commit,
            status=ProposalStatus.VALIDATED_FOR_SANDBOX,
            current_version_number=1,
            requested_by=u1.id,
            is_test=True,
        )
        db.add(prop)
        db.flush()
        plan = RemediationPlan(
            proposal_id=prop.id,
            version_number=1,
            base_commit_hash=base_commit,
            summary="Guard None customer",
            allowed_files=["app/pricing.py"],
            target_symbols=["calculate_order_discount"],
            expected_behavior="Return 0 for None customer",
            plan_sha256="b" * 64,
        )
        db.add(plan)
        db.flush()
        ver = PatchVersion(
            proposal_id=prop.id,
            plan_id=plan.id,
            version_number=1,
            base_commit_hash=base_commit,
            provider_name="fake",
            prompt_version="v1",
            unified_diff=applied.unified_diff,
            diff_sha256=applied.diff_sha256,
            changed_files=["app/pricing.py"],
            changed_lines_count=2,
            patch_bytes=applied.patch_bytes,
            risk_level=RemediationRiskLevel.LOW,
            expected_behavior="Return 0",
            validation_passed=True,
            version_sha256="c" * 64,
            created_by=u1.id,
        )
        db.add(ver)
        db.flush()
        db.add(
            PatchArtifact(
                proposal_id=prop.id,
                patch_version_id=ver.id,
                artifact_type=PatchArtifactType.PATCHED_FILE,
                file_path="app/pricing.py",
                operation="modify",
                content=applied.patched_files["app/pricing.py"],
                content_bytes=len(applied.patched_files["app/pricing.py"].encode("utf-8")),
                sha256=patched_sha,
            )
        )
        db.add(
            RegressionTestArtifact(
                proposal_id=prop.id,
                patch_version_id=ver.id,
                test_id="t-guest",
                file_path="tests/test_guest_discount_repro.py",
                framework="pytest",
                defect_description="AttributeError on None customer",
                expected_result="AttributeError",
                why_reproduces="Calls calculate_order_discount with customer=None",
                code=repro_code,
                structural_valid=True,
                sha256=repro_sha,
            )
        )
        db.add(
            ProposalReview(
                proposal_id=prop.id,
                patch_version_id=ver.id,
                reviewer_id=u2.id,
                decision=ReviewDecision.ACCEPT_FOR_SANDBOX,
                reason="Approved for sandbox validation",
            )
        )
        db.flush()
        run = create_validation_run(
            db,
            proposal_id=prop.id,
            patch_version_id=ver.id,
            incident_id=inc.id,
            investigation_id=inv.id,
            repository_id=repo.id,
            base_commit_hash=base_commit,
            profile_name="python-demo-shop",
            requested_by=u1.id,
            is_test=True,
            cfg=cfg,
        )
        db.commit()
        run_id = run.id

    out = run_validation_pipeline(
        validation_run_id=run_id,
        session_factory=sf,
        cfg=cfg,
    )
    with sf() as db:
        r_chk = db.get(ValidationRun, run_id)
        diag = (r_chk.error_class, r_chk.error_message, r_chk.decision_reasons, r_chk.warnings) if r_chk else None
    assert out.final_status == ValidationLifecycleStatus.COMPLETED, f"Unexpected orchestrator result: {out} diag={diag}"
    assert out.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS, f"Unexpected outcome: {out} diag={diag}"

    with sf() as db:
        rep = db.scalar(select(ValidationReport).where(ValidationReport.validation_run_id == run_id))
        assert rep is not None
        assert len(rep.report_sha256) == 64
        assert verify_report_hash(rep.report_payload, rep.report_sha256) is True
        assert rep.isolation_mode == "docker_hardened_dev"
        assert rep.development_only_isolation is True
        assert rep.report_payload["phase7_requires_dev_isolation_ack"] is True
        assert "pip-audit" in rep.report_payload["skipped_scanners"]

        execs = list(db.scalars(select(SandboxExecution).where(SandboxExecution.validation_run_id == run_id)))
        assert len(execs) >= 5
        assert all(e.inspect_verified for e in execs)

        tests = {
            t.run_kind: t.classification
            for t in db.scalars(select(TestExecution).where(TestExecution.validation_run_id == run_id))
        }
        assert tests[TestRunKind.BASELINE_REGRESSION] == RegressionClassification.EXPECTED_FAILURE
        assert tests[TestRunKind.PATCHED_REGRESSION] == RegressionClassification.PASSES
        assert tests[TestRunKind.BASELINE_FULL_SUITE] == RegressionClassification.NO_BASELINE_TESTS

        audits = list(db.scalars(select(SandboxAuditEvent).where(SandboxAuditEvent.validation_run_id == run_id)))
        assert len(audits) >= 6
        history = list(db.scalars(select(ExecutionLifecycleHistory).where(ExecutionLifecycleHistory.validation_run_id == run_id)))
        assert len(history) >= 8

    # Registered repo byte-identical and zero sandbox leftovers
    assert compute_directory_sha256_manifest(repo_root) == before_manifest
    ctrs, vols = SandboxContainerRuntime().list_aegis_sandbox_resources()
    assert ctrs == [] and vols == []
