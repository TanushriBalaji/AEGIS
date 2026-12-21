"""Milestone S7 unit tests: orchestrator, quotas, retry lineage, redelivery, worker retry/DLQ."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from typing import Any

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.database.base import Base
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
    SandboxAuditEvent,
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationReport,
    ValidationRun,
)
from app.remediation.diff_engine import apply_structured_edits
from app.remediation.schemas import FileEditDraft
from app.sandbox.capabilities import ISOLATION_MODE_DOCKER_HARDENED_DEV, DockerCapabilities
from app.sandbox.checkout_and_patch import CheckoutTree
from app.sandbox.container_runtime import SandboxRunResult, SandboxRuntimeError
from app.sandbox.orchestrator import run_validation_pipeline
from app.sandbox.persistence import (
    DuplicateActiveValidationError,
    ValidationQuotaExceededError,
    create_retry_validation_run,
    create_validation_run,
)
from app.sandbox.report_builder import verify_report_hash
from app.workers.sandbox_worker import handle_validation_message

_FIXED_NOW = datetime(2026, 12, 20, 18, 0, 0, tzinfo=timezone.utc)
_SIGNING_KEY = "test-only-s7-orchestrator-signing-key-32-bytes-min!"
_BASE_SRC = (
    "def calculate_order_discount(subtotal_cents, customer):\n"
    "    if subtotal_cents <= 0:\n"
    "        return 0\n"
    "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
)
_REPRO_TEST = (
    "def test_guest():\n"
    "    assert True\n"
)


def _test_settings(**overrides: Any) -> Settings:
    base = dict(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        remediation_handoff_signing_key=_SIGNING_KEY,
    )
    base.update(overrides)
    return Settings(**base)


def _make_session_factory() -> sessionmaker[Session]:
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    return sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)


def _seed_accepted_proposal(sf: sessionmaker[Session]) -> dict[str, int]:
    applied = apply_structured_edits(
        {"app/pricing.py": _BASE_SRC},
        [
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:\n        return 0",
                new_snippet="    if subtotal_cents <= 0 or customer is None:\n        return 0",
                explanation="Guard None customer",
            )
        ],
    )
    patched_sha = hashlib.sha256(applied.patched_files["app/pricing.py"].encode("utf-8")).hexdigest()
    test_sha = hashlib.sha256(_REPRO_TEST.encode("utf-8")).hexdigest()

    with sf() as db:
        u1 = User(email="req@example.com", hashed_password="x", role="analyst", is_active=True)
        u2 = User(email="rev@example.com", hashed_password="x", role="admin", is_active=True)
        db.add_all([u1, u2])
        db.flush()

        rule = DetectionRule(rule_id="r1", name="Rule 1", detector_type=DetectorType.ERROR_RATE_SPIKE, window_minutes=5)
        db.add(rule)
        db.flush()

        inc = Incident(incident_key="1" * 64, rule_id="r1", primary_service="demo-shop", title="Bug", detection_source="err", is_test=True)
        db.add(inc)
        db.flush()

        repo = Repository(
            name="demo-shop",
            provider=RepositoryProviderType.LOCAL_GIT,
            default_branch="main",
            indexed_commit="b764118abcdef01234567890",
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
            base_commit_hash="b764118abcdef01234567890",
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
            base_commit_hash="b764118abcdef01234567890",
            summary="Guard None",
            allowed_files=["app/pricing.py"],
            target_symbols=["calculate_order_discount"],
            expected_behavior="Return 0 for None customer",
            plan_sha256="2" * 64,
        )
        db.add(plan)
        db.flush()

        ver = PatchVersion(
            proposal_id=prop.id,
            plan_id=plan.id,
            version_number=1,
            base_commit_hash="b764118abcdef01234567890",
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
            version_sha256="3" * 64,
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
                test_id="t1",
                file_path="tests/test_guest.py",
                framework="pytest",
                defect_description="AttributeError on None",
                expected_result="AttributeError",
                why_reproduces="Calls with None",
                code=_REPRO_TEST,
                structural_valid=True,
                sha256=test_sha,
            )
        )
        db.add(
            ProposalReview(
                proposal_id=prop.id,
                patch_version_id=ver.id,
                reviewer_id=u2.id,
                decision=ReviewDecision.ACCEPT_FOR_SANDBOX,
                reason="Looks safe for sandbox",
            )
        )
        db.commit()
        return {
            "u1": u1.id,
            "u2": u2.id,
            "inc": inc.id,
            "inv": inv.id,
            "repo": repo.id,
            "prop": prop.id,
            "ver": ver.id,
        }


def _fake_caps() -> DockerCapabilities:
    return DockerCapabilities(
        server_version="29.8.0",
        os_name="Docker Desktop",
        architecture="x86_64",
        storage_driver="overlayfs",
        cgroup_version="2",
        available_runtimes=("runc",),
        default_runtime="runc",
        gvisor_available=False,
        seccomp_available=True,
        apparmor_available=False,
        memory_limit_supported=True,
        swap_limit_supported=True,
        pids_limit_supported=True,
        cpu_quota_supported=True,
        isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV,
        development_only=True,
    )


class _FakeSandboxRuntime:
    def __init__(self, *, raise_infra_on_stage: str | None = None) -> None:
        self.calls: list[str] = []
        self.raise_infra_on_stage = raise_infra_on_stage

    def run_in_sandbox(self, *, profile, command, stage_name="exec", **kwargs) -> SandboxRunResult:
        self.calls.append(stage_name)
        if self.raise_infra_on_stage and stage_name == self.raise_infra_on_stage:
            raise SandboxRuntimeError("Simulated Docker proxy connection drop")

        extracted: dict[str, bytes] = {}
        exit_code = 0
        if stage_name == "baseline_regression":
            exit_code = 1
            extracted["junit.xml"] = (
                b'<?xml version="1.0"?><testsuite><testcase classname="t" name="test_guest" time="0.01">'
                b'<failure type="AttributeError" message="NoneType"/></testcase></testsuite>'
            )
        elif stage_name == "patched_regression":
            exit_code = 0
            extracted["junit.xml"] = (
                b'<?xml version="1.0"?><testsuite><testcase classname="t" name="test_guest" time="0.01"/></testsuite>'
            )
        elif stage_name in ("baseline_full_suite", "patched_full_suite"):
            exit_code = 5
            extracted["junit.xml"] = b'<?xml version="1.0"?><testsuite/>'
        elif stage_name.startswith("scan-"):
            extracted["scan_results.json"] = json.dumps(
                {
                    "manifest": {
                        "tools": {"semgrep": "1.116.0", "gitleaks": "8.24.2", "trivy": "0.77.0"},
                        "artifacts": {
                            "trivy_db_metadata": {"UpdatedAt": (_FIXED_NOW - timedelta(days=1)).isoformat()},
                            "trivy_db_sha256": "a" * 64,
                        },
                    },
                    "executed_scanners": ["semgrep", "gitleaks", "trivy"],
                    "skipped_scanners": {"pip-audit": "not run (requires network)"},
                    "errors": [],
                    "findings": [],
                }
            ).encode("utf-8")

        return SandboxRunResult(
            execution_id=kwargs.get("execution_id") or "fake-exec",
            container_id="fake-ctr-123",
            exit_code=exit_code,
            oom_killed=False,
            timed_out=False,
            duration_ms=12.5,
            inspect_verified=True,
            inspect_snapshot={"network_mode": "none", "readonly_rootfs": True},
            stdout_excerpt="",
            stderr_excerpt="",
            log_sha256="4" * 64,
            log_truncated=False,
            extracted_files=extracted,
            cleanup_succeeded=True,
            cleanup_attempts=1,
            cleanup_error=None,
            isolation_mode=profile.isolation_mode,
            development_only_isolation=profile.development_only,
        )


def test_s7_happy_path_persists_report_audit_and_preserves_proposal(monkeypatch) -> None:
    sf = _make_session_factory()
    ids = _seed_accepted_proposal(sf)
    cfg = _test_settings()
    fake_rt = _FakeSandboxRuntime()

    monkeypatch.setattr(
        "app.sandbox.orchestrator.checkout_base_commit",
        lambda repo_name, base_commit, git_runner=None: CheckoutTree(
            repo_name=repo_name,
            base_commit_hash=base_commit,
            files={"app/pricing.py": _BASE_SRC.encode("utf-8")},
            manifest_sha256="9" * 64,
            file_count=1,
            total_bytes=len(_BASE_SRC),
        ),
    )

    with sf() as db:
        run = create_validation_run(
            db,
            proposal_id=ids["prop"],
            patch_version_id=ids["ver"],
            incident_id=ids["inc"],
            investigation_id=ids["inv"],
            repository_id=ids["repo"],
            base_commit_hash="b764118abcdef01234567890",
            profile_name="python-demo-shop",
            requested_by=ids["u1"],
            is_test=True,
            cfg=cfg,
            now=_FIXED_NOW,
        )
        db.commit()
        run_id = run.id

    out = run_validation_pipeline(
        validation_run_id=run_id,
        session_factory=sf,
        runtime=fake_rt,  # type: ignore[arg-type]
        capabilities_probe=_fake_caps,
        clock=lambda: _FIXED_NOW,
        cfg=cfg,
    )
    assert out.final_status == ValidationLifecycleStatus.COMPLETED
    assert out.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS
    assert out.skipped_already_terminal is False

    with sf() as db:
        rep = db.scalar(select(ValidationReport).where(ValidationReport.validation_run_id == run_id))
        assert rep is not None
        assert verify_report_hash(rep.report_payload, rep.report_sha256) is True
        assert "pip-audit" in rep.report_payload["skipped_scanners"]

        audits = list(db.scalars(select(SandboxAuditEvent).where(SandboxAuditEvent.validation_run_id == run_id)))
        assert len(audits) >= 5
        history = list(db.scalars(select(ExecutionLifecycleHistory).where(ExecutionLifecycleHistory.validation_run_id == run_id)))
        assert len(history) >= 6

        # Proposal approval state untouched
        prop = db.get(RemediationProposal, ids["prop"])
        assert prop is not None and prop.status == ProposalStatus.VALIDATED_FOR_SANDBOX

    # Redelivery of completed run is a clean no-op with zero new container calls
    calls_before = len(fake_rt.calls)
    redeliv = run_validation_pipeline(
        validation_run_id=run_id,
        session_factory=sf,
        runtime=fake_rt,  # type: ignore[arg-type]
        capabilities_probe=_fake_caps,
        clock=lambda: _FIXED_NOW,
        cfg=cfg,
    )
    assert redeliv.skipped_already_terminal is True
    assert len(fake_rt.calls) == calls_before


def test_s7_tampered_handoff_blocks_and_creates_zero_containers() -> None:
    sf = _make_session_factory()
    ids = _seed_accepted_proposal(sf)
    cfg = _test_settings()
    fake_rt = _FakeSandboxRuntime()

    with sf() as db:
        run = create_validation_run(
            db,
            proposal_id=ids["prop"],
            patch_version_id=ids["ver"],
            incident_id=ids["inc"],
            investigation_id=ids["inv"],
            repository_id=ids["repo"],
            base_commit_hash="b764118abcdef01234567890",
            profile_name="python-demo-shop",
            requested_by=ids["u1"],
            is_test=True,
            cfg=cfg,
            now=_FIXED_NOW,
        )
        db.commit()
        run_id = run.id

    tampered = {"payload": {"proposal_id": ids["prop"]}, "payload_sha256": "0" * 64, "signature_algorithm": "HMAC-SHA256", "hmac_sha256": "0" * 64}
    out = run_validation_pipeline(
        validation_run_id=run_id,
        session_factory=sf,
        runtime=fake_rt,  # type: ignore[arg-type]
        capabilities_probe=_fake_caps,
        handoff_manifest_override=tampered,
        clock=lambda: _FIXED_NOW,
        cfg=cfg,
    )
    assert out.final_status == ValidationLifecycleStatus.BLOCKED
    assert out.outcome == ValidationOutcome.BLOCKED
    assert fake_rt.calls == [], "Tampered handoff must NEVER create a sandbox container"


def test_s7_infra_failure_never_becomes_patch_failure_and_retry_creates_new_run(monkeypatch) -> None:
    sf = _make_session_factory()
    ids = _seed_accepted_proposal(sf)
    cfg = _test_settings()
    fake_rt = _FakeSandboxRuntime(raise_infra_on_stage="baseline_regression")

    monkeypatch.setattr(
        "app.sandbox.orchestrator.checkout_base_commit",
        lambda repo_name, base_commit, git_runner=None: CheckoutTree(
            repo_name=repo_name,
            base_commit_hash=base_commit,
            files={"app/pricing.py": _BASE_SRC.encode("utf-8")},
            manifest_sha256="9" * 64,
            file_count=1,
            total_bytes=len(_BASE_SRC),
        ),
    )

    with sf() as db:
        run1 = create_validation_run(
            db,
            proposal_id=ids["prop"],
            patch_version_id=ids["ver"],
            incident_id=ids["inc"],
            investigation_id=ids["inv"],
            repository_id=ids["repo"],
            base_commit_hash="b764118abcdef01234567890",
            profile_name="python-demo-shop",
            requested_by=ids["u1"],
            is_test=True,
            cfg=cfg,
            now=_FIXED_NOW,
        )
        db.commit()
        run1_id = run1.id

    out1 = run_validation_pipeline(
        validation_run_id=run1_id,
        session_factory=sf,
        runtime=fake_rt,  # type: ignore[arg-type]
        capabilities_probe=_fake_caps,
        clock=lambda: _FIXED_NOW,
        cfg=cfg,
    )
    assert out1.final_status == ValidationLifecycleStatus.FAILED
    assert out1.outcome == ValidationOutcome.ENVIRONMENT_FAILURE  # NEVER ValidationOutcome.FAILED (patch failure)

    # Retry creates a brand-new ValidationRun linked via retry_of_run_id
    with sf() as db:
        prior = db.get(ValidationRun, run1_id)
        assert prior is not None
        run2 = create_retry_validation_run(
            db,
            prior_run=prior,
            requested_by=ids["u2"],
            reason="Retry after transient proxy error",
            cfg=cfg,
            now=_FIXED_NOW,
        )
        db.commit()
        assert run2.id != run1_id
        assert run2.retry_of_run_id == run1_id


def test_s7_duplicate_active_validation_and_quotas_enforced() -> None:
    sf = _make_session_factory()
    ids = _seed_accepted_proposal(sf)
    cfg = _test_settings(
        sandbox_max_concurrent_executions=2,
        validation_max_concurrent_per_user=2,
        validation_max_concurrent_per_repo=2,
    )

    with sf() as db:
        create_validation_run(
            db,
            proposal_id=ids["prop"],
            patch_version_id=ids["ver"],
            incident_id=ids["inc"],
            investigation_id=ids["inv"],
            repository_id=ids["repo"],
            base_commit_hash="b764118abcdef01234567890",
            profile_name="python-demo-shop",
            requested_by=ids["u1"],
            is_test=True,
            cfg=cfg,
            now=_FIXED_NOW,
        )
        db.commit()

        # Duplicate active (proposal, patch_version) rejected by DB unique index
        with pytest.raises(DuplicateActiveValidationError):
            create_validation_run(
                db,
                proposal_id=ids["prop"],
                patch_version_id=ids["ver"],
                incident_id=ids["inc"],
                investigation_id=ids["inv"],
                repository_id=ids["repo"],
                base_commit_hash="b764118abcdef01234567890",
                profile_name="python-demo-shop",
                requested_by=ids["u1"],
                is_test=True,
                cfg=cfg,
                now=_FIXED_NOW,
            )

        # Global quota limit = 1 -> rejected before DB insert (for a distinct patch version)
        tight_cfg = _test_settings(sandbox_max_concurrent_executions=1)
        with pytest.raises(ValidationQuotaExceededError, match="Global concurrent"):
            create_validation_run(
                db,
                proposal_id=ids["prop"],
                patch_version_id=ids["ver"] + 1,
                incident_id=ids["inc"],
                investigation_id=ids["inv"],
                repository_id=ids["repo"],
                base_commit_hash="b764118abcdef01234567890",
                profile_name="python-demo-shop",
                requested_by=ids["u2"],
                is_test=True,
                cfg=tight_cfg,
                now=_FIXED_NOW,
            )


@pytest.mark.anyio
async def test_s7_worker_message_handler_retry_and_dlq(monkeypatch) -> None:
    class _FakeMsg:
        def __init__(self, body: bytes, headers: dict | None = None) -> None:
            self.body = body
            self.headers = headers or {}
            self.correlation_id = "corr-1"
            self.acked = False

        async def ack(self) -> None:
            self.acked = True

    class _FakeTransport:
        class topology:
            retry_tiers_seconds = (5, 30)

        def __init__(self) -> None:
            self.retries: list[dict] = []
            self.dlqs: list[dict] = []

        async def publish_retry(self, **kw) -> None:
            self.retries.append(kw)

        async def publish_dead_letter(self, **kw) -> None:
            self.dlqs.append(kw)

    tr = _FakeTransport()

    # 1. Malformed message -> DLQ + ack
    bad_msg = _FakeMsg(b"not-json")
    r1 = await handle_validation_message(bad_msg, transport=tr)  # type: ignore[arg-type]
    assert r1 == "dlq" and bad_msg.acked is True and len(tr.dlqs) == 1

    # 2. Transient error -> retry tier publish + ack
    monkeypatch.setattr(
        "app.workers.sandbox_worker.run_validation_pipeline",
        lambda **kw: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    msg_retry = _FakeMsg(json.dumps({"validation_run_id": 99}).encode(), headers={"x-retry-count": 0})
    r2 = await handle_validation_message(msg_retry, transport=tr)  # type: ignore[arg-type]
    assert r2 == "retried" and msg_retry.acked is True and len(tr.retries) == 1

    # 3. Retries exhausted -> DLQ + ack
    msg_dlq = _FakeMsg(json.dumps({"validation_run_id": 99}).encode(), headers={"x-retry-count": 2})
    r3 = await handle_validation_message(msg_dlq, transport=tr)  # type: ignore[arg-type]
    assert r3 == "dlq" and msg_dlq.acked is True and len(tr.dlqs) == 2

    # 4. Duplicate redelivery while run is still in-flight in this worker -> in_flight_noop (no clobber)
    from app.workers import sandbox_worker as sw_mod

    sw_mod._IN_FLIGHT_RUN_IDS.add(777)
    try:
        msg_dup = _FakeMsg(json.dumps({"validation_run_id": 777}).encode())
        r4 = await handle_validation_message(msg_dup, transport=tr)  # type: ignore[arg-type]
        assert r4 == "in_flight_noop" and msg_dup.acked is True
    finally:
        sw_mod._IN_FLIGHT_RUN_IDS.discard(777)


def test_reconciler_sweeps_expired_foreign_db_scope_but_spares_unexpired() -> None:
    """Expired labelled containers are ALWAYS swept regardless of aegis.db_scope;
    unexpired containers from a foreign db_scope are NOT touched.
    """
    from app.sandbox.container_runtime import (
        SANDBOX_DB_SCOPE_LABEL,
        SANDBOX_EXECUTION_ID_LABEL,
        SANDBOX_EXPIRES_AT_LABEL,
        SANDBOX_LABEL_KEY,
        SANDBOX_LABEL_VALUE,
    )
    from app.sandbox.reconciler import reconcile_sandboxes

    sf = _make_session_factory()
    removed_ctrs: list[str] = []
    removed_vols: list[str] = []

    class _FakeRuntime:
        def list_aegis_sandbox_resources(self):
            return (
                [
                    {
                        "id": "ctr-foreign-expired",
                        "name": "aegis-sbx-run-1-expired",
                        "labels": {
                            SANDBOX_LABEL_KEY: SANDBOX_LABEL_VALUE,
                            SANDBOX_EXECUTION_ID_LABEL: "run-1-scan",
                            SANDBOX_EXPIRES_AT_LABEL: (_FIXED_NOW - timedelta(minutes=5)).isoformat(),
                            SANDBOX_DB_SCOPE_LABEL: "foreign_other_db",
                        },
                    },
                    {
                        "id": "ctr-foreign-unexpired",
                        "name": "aegis-sbx-run-1-active",
                        "labels": {
                            SANDBOX_LABEL_KEY: SANDBOX_LABEL_VALUE,
                            SANDBOX_EXECUTION_ID_LABEL: "run-1-scan",
                            SANDBOX_EXPIRES_AT_LABEL: (_FIXED_NOW + timedelta(minutes=10)).isoformat(),
                            SANDBOX_DB_SCOPE_LABEL: "foreign_other_db",
                        },
                    },
                ],
                [
                    {
                        "name": "aegis-sbx-vol-foreign-expired",
                        "labels": {
                            SANDBOX_LABEL_KEY: SANDBOX_LABEL_VALUE,
                            SANDBOX_EXECUTION_ID_LABEL: "run-1-scan",
                            SANDBOX_EXPIRES_AT_LABEL: (_FIXED_NOW - timedelta(minutes=5)).isoformat(),
                            SANDBOX_DB_SCOPE_LABEL: "foreign_other_db",
                        },
                    },
                    {
                        "name": "aegis-sbx-vol-foreign-unexpired",
                        "labels": {
                            SANDBOX_LABEL_KEY: SANDBOX_LABEL_VALUE,
                            SANDBOX_EXECUTION_ID_LABEL: "run-1-scan",
                            SANDBOX_EXPIRES_AT_LABEL: (_FIXED_NOW + timedelta(minutes=10)).isoformat(),
                            SANDBOX_DB_SCOPE_LABEL: "foreign_other_db",
                        },
                    },
                ],
            )

        def force_remove_labelled_resource(self, *, container_id=None, volume_name=None):
            if container_id:
                removed_ctrs.append(container_id)
            if volume_name:
                removed_vols.append(volume_name)

    summary = reconcile_sandboxes(sf, _FakeRuntime(), clock=lambda: _FIXED_NOW)  # type: ignore[arg-type]
    assert summary.containers_removed == 1
    assert summary.volumes_removed == 1
    assert removed_ctrs == ["ctr-foreign-expired"]
    assert removed_vols == ["aegis-sbx-vol-foreign-expired"]
