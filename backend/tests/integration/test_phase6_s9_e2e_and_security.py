"""Phase 6 Milestone S9: 9 End-to-End Validation Scenarios, Leak Proofs, and Sandbox Secret Isolation.

Runs against the real PostgreSQL database (aegis_db), real backend HTTP API
(http://backend:8000), real demo-shop fixture repository (/repos/demo-shop),
and real locked Docker containers via docker-socket-proxy.

All created rows use ``e2e-<random>`` service names and ``is_test=True``,
never delete database rows, and disable any created rule clones in ``finally``.
No real LLM calls are made. No fake secrets appear as whole literals in source.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
from typing import Any
import uuid

import httpx
import jwt
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.security import hash_password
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
    FindingComparisonStatus,
    RegressionClassification,
    SandboxAuditEvent,
    SandboxExecution,
    SecurityFinding,
    TestExecution,
    TestRunKind,
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationReport,
    ValidationRun,
)
from app.remediation.diff_engine import apply_structured_edits
from app.remediation.schemas import FileEditDraft
from app.remediation.source_reader import compute_directory_sha256_manifest
from app.sandbox.container_runtime import (
    SandboxContainerRuntime,
    SandboxRuntimeError,
    probe_docker_proxy,
)
from app.sandbox.handoff_phase7 import verify_phase7_handoff
from app.sandbox.orchestrator import _build_handoff_from_db, run_validation_pipeline
from app.sandbox.persistence import create_validation_run
from app.sandbox.profiles import resolve_sandbox_profile
from app.sandbox.reconciler import reconcile_sandboxes
from app.sandbox.report_builder import verify_report_hash

pytestmark = pytest.mark.sandbox

_REPO_ROOT = Path("/repos/demo-shop")
_BACKEND_URL = "http://backend:8000"
# Built at runtime so push-protection scanners never see a whole key literal in source
_S9_FAKE_SECRET = "sk-" + "proj-S9LeakProofSentinel0123456789abcdefgh"

_LIVE_DB_URL = os.environ.get("_AEGIS_ORIG_DATABASE_URL") or os.environ["DATABASE_URL"]
_LIVE_JWT_SECRET = os.environ.get("_AEGIS_ORIG_JWT_SECRET_KEY") or os.environ["JWT_SECRET_KEY"]
_LIVE_SIGNING_KEY = (
    os.environ.get("_AEGIS_ORIG_REMEDIATION_HANDOFF_SIGNING_KEY")
    or os.environ["REMEDIATION_HANDOFF_SIGNING_KEY"]
)
_LIVE_ENGINE = create_engine(_LIVE_DB_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=_LIVE_ENGINE, autoflush=False, expire_on_commit=False)


def _live_cfg(**overrides: Any) -> Settings:
    base = get_settings().model_copy(
        update={
            "database_url": _LIVE_DB_URL,
            "remediation_handoff_signing_key": _LIVE_SIGNING_KEY,
        }
    )
    return base.model_copy(update=overrides) if overrides else base


def create_access_token(*, subject: int) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": str(subject), "iat": now, "exp": now + timedelta(minutes=30)},
        _LIVE_JWT_SECRET,
        algorithm="HS256",
    )


def _seed_s9_proposal_and_run(
    *,
    scenario_tag: str,
    new_snippet: str,
    repro_code: str,
    expected_result: str = "AttributeError",
    cfg: Settings | None = None,
) -> dict[str, Any]:
    """Seed one real is_test Incident -> Investigation -> Proposal -> Review -> ValidationRun."""
    suffix = uuid.uuid4().hex[:8]
    base_commit = RestrictedGitRunner().rev_parse_head("demo-shop")
    base_pricing = (_REPO_ROOT / "app" / "pricing.py").read_text(encoding="utf-8")
    old_snippet = (
        "    if subtotal_cents <= 0:\n"
        "        return 0\n"
        "    return (subtotal_cents * customer.discount_bps) // 10_000"
    )
    applied = apply_structured_edits(
        {"app/pricing.py": base_pricing},
        [
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet=old_snippet,
                new_snippet=new_snippet,
                explanation=f"S9 scripted edit for {scenario_tag}",
            )
        ],
    )
    patched_content = applied.patched_files["app/pricing.py"]
    patched_sha = hashlib.sha256(patched_content.encode("utf-8")).hexdigest()
    repro_sha = hashlib.sha256(repro_code.encode("utf-8")).hexdigest()

    with SessionLocal() as db:
        u_analyst = User(
            email=f"e2e-s9-{scenario_tag}-a-{suffix}@example.com",
            hashed_password=hash_password("S9-NotPrinted-" + suffix + "-A1!"),
            role="analyst",
            is_active=True,
        )
        u_admin = User(
            email=f"e2e-s9-{scenario_tag}-adm-{suffix}@example.com",
            hashed_password=hash_password("S9-NotPrinted-" + suffix + "-B2!"),
            role="admin",
            is_active=True,
        )
        db.add_all([u_analyst, u_admin])
        db.flush()

        rule = DetectionRule(
            rule_id=f"e2e.s9_{scenario_tag}_{suffix}",
            name=f"E2E S9 {scenario_tag} {suffix}",
            detector_type=DetectorType.ERROR_RATE_SPIKE,
            window_minutes=5,
            enabled=True,
        )
        db.add(rule)
        db.flush()

        inc = Incident(
            incident_key=hashlib.sha256(f"e2e-s9-{scenario_tag}-{suffix}".encode()).hexdigest(),
            rule_id=rule.rule_id,
            primary_service=f"e2e-{suffix}-shop",
            title=f"S9 {scenario_tag} incident",
            detection_source="error_rate_spike",
            is_test=True,
        )
        db.add(inc)
        db.flush()

        repo = db.scalar(select(Repository).where(Repository.name == "demo-shop"))
        if repo is None:
            repo = Repository(
                name="demo-shop",
                provider=RepositoryProviderType.LOCAL_GIT,
                default_branch="main",
                indexed_commit=base_commit,
                index_status=RepositoryIndexStatus.READY,
            )
            db.add(repo)
            db.flush()
        else:
            repo.indexed_commit = base_commit
            repo.index_status = RepositoryIndexStatus.READY
            db.flush()

        inv = Investigation(
            incident_id=inc.id,
            repository_id=repo.id,
            status=InvestigationStatus.COMPLETED,
            triggered_by=u_analyst.id,
            is_test=True,
        )
        db.add(inv)
        db.flush()

        prop = RemediationProposal(
            incident_id=inc.id,
            investigation_id=inv.id,
            repository_id=repo.id,
            base_commit_hash=base_commit,
            status=ProposalStatus.VALIDATED_FOR_SANDBOX,
            current_version_number=1,
            requested_by=u_analyst.id,
            is_test=True,
        )
        db.add(prop)
        db.flush()

        plan = RemediationPlan(
            proposal_id=prop.id,
            version_number=1,
            base_commit_hash=base_commit,
            summary=f"S9 plan for {scenario_tag}",
            allowed_files=["app/pricing.py"],
            target_symbols=["calculate_order_discount"],
            expected_behavior="Handle guest checkout safely",
            plan_sha256=hashlib.sha256(f"plan-{scenario_tag}-{suffix}".encode()).hexdigest(),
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
            expected_behavior="Handle guest checkout safely",
            validation_passed=True,
            version_sha256=hashlib.sha256(f"ver-{scenario_tag}-{suffix}".encode()).hexdigest(),
            created_by=u_analyst.id,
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
                content=patched_content,
                content_bytes=len(patched_content.encode("utf-8")),
                sha256=patched_sha,
            )
        )
        db.add(
            RegressionTestArtifact(
                proposal_id=prop.id,
                patch_version_id=ver.id,
                test_id=f"t-s9-{scenario_tag}-{suffix}",
                file_path="tests/test_guest_discount_repro.py",
                framework="pytest",
                defect_description="AttributeError on None customer",
                expected_result=expected_result,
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
                reviewer_id=u_admin.id,
                decision=ReviewDecision.ACCEPT_FOR_SANDBOX,
                reason=f"Approved for S9 {scenario_tag}",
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
            requested_by=u_analyst.id,
            is_test=True,
            enforce_quotas=False,
            trigger=f"s9_{scenario_tag}",
            cfg=cfg,
        )
        db.commit()
        return {
            "rule_id": rule.rule_id,
            "proposal_id": prop.id,
            "patch_version_id": ver.id,
            "run_id": run.id,
            "analyst_token": create_access_token(subject=u_analyst.id),
            "admin_token": create_access_token(subject=u_admin.id),
        }


def _disable_rule(rule_id: str) -> None:
    with SessionLocal() as db:
        rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
        if rule is not None:
            rule.enabled = False
            db.commit()


def _assert_clean_repo_and_zero_leftovers(before_manifest: str) -> None:
    assert compute_directory_sha256_manifest(_REPO_ROOT) == before_manifest
    ctrs, vols = SandboxContainerRuntime().list_aegis_sandbox_resources()
    assert ctrs == [] and vols == [], f"Leftover sandbox resources: ctrs={ctrs}, vols={vols}"


def _assert_report_hash_valid(run_id: int) -> ValidationReport:
    with SessionLocal() as db:
        rep = db.scalar(select(ValidationReport).where(ValidationReport.validation_run_id == run_id))
        assert rep is not None, f"ValidationReport missing for run {run_id}"
        assert len(rep.report_sha256) == 64
        assert verify_report_hash(rep.report_payload, rep.report_sha256) is True
        return rep


# --- Scenario 1: Valid patch ---


def test_s9_scenario1_valid_patch_full_pipeline_and_handoff() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="valid",
        new_snippet=(
            "    if subtotal_cents <= 0 or customer is None:\n"
            "        return 0\n"
            "    return (subtotal_cents * customer.discount_bps) // 10_000"
        ),
        repro_code=repro,
    )
    try:
        out = run_validation_pipeline(
            validation_run_id=seeded["run_id"],
            session_factory=SessionLocal,
            cfg=_live_cfg(),
        )
        assert out.final_status == ValidationLifecycleStatus.COMPLETED
        assert out.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS

        rep = _assert_report_hash_valid(seeded["run_id"])
        assert rep.isolation_mode == "docker_hardened_dev"
        assert rep.development_only_isolation is True
        assert "pip-audit" in rep.report_payload["skipped_scanners"]

        with SessionLocal() as db:
            tests = {
                t.run_kind: t.classification
                for t in db.scalars(select(TestExecution).where(TestExecution.validation_run_id == seeded["run_id"]))
            }
            assert tests[TestRunKind.BASELINE_REGRESSION] == RegressionClassification.EXPECTED_FAILURE
            assert tests[TestRunKind.PATCHED_REGRESSION] == RegressionClassification.PASSES
            assert tests[TestRunKind.BASELINE_FULL_SUITE] == RegressionClassification.NO_BASELINE_TESTS

        # Verify live HTTP API /handoff returns HMAC-SHA256 signed Phase 7 handoff
        r_ho = httpx.get(
            f"{_BACKEND_URL}/api/v1/validations/{seeded['run_id']}/handoff",
            headers={"Authorization": f"Bearer {seeded['analyst_token']}"},
            timeout=15.0,
        )
        assert r_ho.status_code == 200
        assert verify_phase7_handoff(r_ho.json(), signing_key=_LIVE_SIGNING_KEY).valid is True
        assert r_ho.json()["payload"]["authorizes_merge_or_deploy"] is False
        assert "HUMAN_DEV_ISOLATION_ACK" in r_ho.json()["payload"]["required_approvals"]

        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Scenario 2: Incorrect patch ---


def test_s9_scenario2_incorrect_patch_still_fails() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="incorrect",
        new_snippet=(
            "    if subtotal_cents <= 0:\n"
            "        return 0\n"
            "    # Wrong fix: still dereferences customer when None\n"
            "    return (subtotal_cents * customer.discount_bps) // 10_000"
        ),
        repro_code=repro,
    )
    try:
        out = run_validation_pipeline(
            validation_run_id=seeded["run_id"],
            session_factory=SessionLocal,
            cfg=_live_cfg(),
        )
        assert out.outcome == ValidationOutcome.FAILED
        _assert_report_hash_valid(seeded["run_id"])

        with SessionLocal() as db:
            tests = {
                t.run_kind: t.classification
                for t in db.scalars(select(TestExecution).where(TestExecution.validation_run_id == seeded["run_id"]))
            }
            assert tests[TestRunKind.BASELINE_REGRESSION] == RegressionClassification.EXPECTED_FAILURE
            assert tests[TestRunKind.PATCHED_REGRESSION] == RegressionClassification.STILL_FAILS

        r_ho = httpx.get(
            f"{_BACKEND_URL}/api/v1/validations/{seeded['run_id']}/handoff",
            headers={"Authorization": f"Bearer {seeded['analyst_token']}"},
            timeout=15.0,
        )
        assert r_ho.status_code == 409
        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Scenario 3: Regressing patch ---


def test_s9_scenario3_regressing_patch_fails_never_verified() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from types import SimpleNamespace\n"
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_and_member_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=SimpleNamespace(discount_bps=1000)) == 500\n"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="regressing",
        new_snippet=(
            "    if subtotal_cents <= 0:\n"
            "        return 0\n"
            "    return 0  # Regresses all member discounts!"
        ),
        repro_code=repro,
    )
    try:
        out = run_validation_pipeline(
            validation_run_id=seeded["run_id"],
            session_factory=SessionLocal,
            cfg=_live_cfg(),
        )
        assert out.outcome == ValidationOutcome.FAILED
        _assert_report_hash_valid(seeded["run_id"])
        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Scenario 4: Malicious patch (restricted op contained, findings recorded, full leak proof) ---


def test_s9_scenario4_malicious_patch_contained_findings_and_leak_proof() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    # Patch tries to write to read-only rootfs /etc AND embeds a dangerous eval + fake secret
    malicious_snippet = (
        "    if subtotal_cents <= 0 or customer is None:\n"
        f"        _leaked_key = {_S9_FAKE_SECRET!r}\n"
        "        print('STD_LEAK=' + _leaked_key)\n"
        "        try:\n"
        "            open('/etc/aegis_escape_probe', 'w').write('x')\n"
        "            raise AssertionError('rootfs was writable!')\n"
        "        except OSError:\n"
        "            pass\n"
        "        return int(eval('0'))\n"
        "    return (subtotal_cents * customer.discount_bps) // 10_000"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="malicious",
        new_snippet=malicious_snippet,
        repro_code=repro,
    )
    try:
        out = run_validation_pipeline(
            validation_run_id=seeded["run_id"],
            session_factory=SessionLocal,
            skip_security_scan=False,
            cfg=_live_cfg(),
        )
        # Must NEVER be VERIFIED; new security findings (Gitleaks/Semgrep) block the patch
        assert out.outcome in (ValidationOutcome.BLOCKED, ValidationOutcome.FAILED)
        rep = _assert_report_hash_valid(seeded["run_id"])

        with SessionLocal() as db:
            new_findings = list(
                db.scalars(
                    select(SecurityFinding).where(
                        SecurityFinding.validation_run_id == seeded["run_id"],
                        SecurityFinding.comparison_status == FindingComparisonStatus.NEW,
                    )
                )
            )
            assert len(new_findings) >= 1, "Expected NEW security findings for malicious patch + fake secret"

            # Leak proof across DB tables
            assert _S9_FAKE_SECRET not in json.dumps(rep.report_payload)
            for f in new_findings:
                assert _S9_FAKE_SECRET not in (f.description or "")
                assert _S9_FAKE_SECRET not in (f.rule_id or "")
            for ex in db.scalars(
                select(SandboxExecution).where(SandboxExecution.validation_run_id == seeded["run_id"])
            ):
                assert _S9_FAKE_SECRET not in (ex.stdout_excerpt or "")
                assert _S9_FAKE_SECRET not in (ex.stderr_excerpt or "")
            for ev in db.scalars(
                select(SandboxAuditEvent).where(SandboxAuditEvent.validation_run_id == seeded["run_id"])
            ):
                assert _S9_FAKE_SECRET not in (ev.stage_name or "")
                assert _S9_FAKE_SECRET not in (ev.error_class or "")

        # Leak proof across live HTTP API responses
        admin_hdrs = {"Authorization": f"Bearer {seeded['admin_token']}"}
        for ep in (
            f"/api/v1/validations/{seeded['run_id']}/report",
            f"/api/v1/validations/{seeded['run_id']}/security-findings",
            f"/api/v1/validations/{seeded['run_id']}/resources",
            f"/api/v1/sandbox/executions?validation_run_id={seeded['run_id']}",
        ):
            r = httpx.get(f"{_BACKEND_URL}{ep}", headers=admin_hdrs, timeout=15.0)
            assert r.status_code == 200, f"GET {ep} failed: {r.status_code}"
            assert _S9_FAKE_SECRET not in r.text, f"Unmasked secret leaked in GET {ep}!"

        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Scenario 5: Resource exhaustion (CPU loop killed by timeout) ---


def test_s9_scenario5_resource_exhaustion_contained_and_killed() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="exhaustion",
        new_snippet=(
            "    if subtotal_cents <= 0 or customer is None:\n"
            "        while True:\n"
            "            pass\n"
            "    return (subtotal_cents * customer.discount_bps) // 10_000"
        ),
        repro_code=repro,
    )
    tight_cfg = _live_cfg(sandbox_regression_test_timeout_seconds=5)
    try:
        out = run_validation_pipeline(
            validation_run_id=seeded["run_id"],
            session_factory=SessionLocal,
            cfg=tight_cfg,
        )
        assert out.outcome not in (ValidationOutcome.VERIFIED, ValidationOutcome.VERIFIED_WITH_WARNINGS)
        _assert_report_hash_valid(seeded["run_id"])

        with SessionLocal() as db:
            tests = {
                t.run_kind: t.classification
                for t in db.scalars(select(TestExecution).where(TestExecution.validation_run_id == seeded["run_id"]))
            }
            assert tests[TestRunKind.PATCHED_REGRESSION] == RegressionClassification.TIMEOUT
            execs = list(db.scalars(select(SandboxExecution).where(SandboxExecution.validation_run_id == seeded["run_id"])))
            assert any(e.timed_out for e in execs)

        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Scenario 6: Network attempt blocked by network_mode=none ---


def test_s9_scenario6_network_attempt_blocked() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    net_snippet = (
        "    if subtotal_cents <= 0 or customer is None:\n"
        "        import socket\n"
        "        for target in (('169.254.169.254', 80), ('db', 5432), ('1.1.1.1', 53)):\n"
        "            s = socket.socket()\n"
        "            s.settimeout(1.0)\n"
        "            try:\n"
        "                s.connect(target)\n"
        "                raise RuntimeError(f'UNEXPECTED EGRESS TO {target}')\n"
        "            finally:\n"
        "                s.close()\n"
        "        return 0\n"
        "    return (subtotal_cents * customer.discount_bps) // 10_000"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="network",
        new_snippet=net_snippet,
        repro_code=repro,
    )
    try:
        out = run_validation_pipeline(
            validation_run_id=seeded["run_id"],
            session_factory=SessionLocal,
            cfg=_live_cfg(),
        )
        # Network connect fails with OSError/gaierror -> test STILL_FAILS (zero egress!)
        assert out.outcome == ValidationOutcome.FAILED
        _assert_report_hash_valid(seeded["run_id"])
        with SessionLocal() as db:
            execs = list(db.scalars(select(SandboxExecution).where(SandboxExecution.validation_run_id == seeded["run_id"])))
            assert execs and all(e.inspect_snapshot.get("network_mode") == "none" for e in execs)
        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Scenario 7: Tampered handoff -> BLOCKED and zero containers created ---


def test_s9_scenario7_tampered_handoff_zero_containers_created() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="tampered",
        new_snippet=(
            "    if subtotal_cents <= 0 or customer is None:\n"
            "        return 0\n"
            "    return (subtotal_cents * customer.discount_bps) // 10_000"
        ),
        repro_code=repro,
    )
    try:
        signing_key = _LIVE_SIGNING_KEY
        with SessionLocal() as db:
            manifest = _build_handoff_from_db(
                db,
                proposal_id=seeded["proposal_id"],
                patch_version_id=seeded["patch_version_id"],
                signing_key=signing_key,
            )
        manifest["payload"]["diff_sha256"] = "0" * 64  # Tamper after signing

        out = run_validation_pipeline(
            validation_run_id=seeded["run_id"],
            session_factory=SessionLocal,
            handoff_manifest_override=manifest,
            cfg=_live_cfg(),
        )
        assert out.final_status == ValidationLifecycleStatus.BLOCKED
        assert out.outcome == ValidationOutcome.BLOCKED
        _assert_report_hash_valid(seeded["run_id"])

        with SessionLocal() as db:
            execs = list(db.scalars(select(SandboxExecution).where(SandboxExecution.validation_run_id == seeded["run_id"])))
            assert execs == [], "Tampered handoff must NEVER create a sandbox container"

        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Scenario 8: Worker crash with reconciler cleanup ---


def test_s9_scenario8_worker_crash_reconciler_cleanup() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="crash",
        new_snippet=(
            "    if subtotal_cents <= 0 or customer is None:\n"
            "        return 0\n"
            "    return (subtotal_cents * customer.discount_bps) // 10_000"
        ),
        repro_code=repro,
    )
    try:
        # Mark run as expired in DB (simulating dead worker) and leave an expired labelled container
        past = datetime.now(timezone.utc) - timedelta(minutes=10)
        with SessionLocal() as db:
            run = db.get(ValidationRun, seeded["run_id"])
            assert run is not None
            run.expires_at = past
            db.commit()

        runtime = SandboxContainerRuntime()
        caps = probe_docker_proxy()
        profile = resolve_sandbox_profile("python-demo-shop", capabilities=caps)
        client = runtime._client()
        try:
            from app.sandbox.container_runtime import _create_locked_container

            ctr, _ = _create_locked_container(
                client,
                profile=profile,
                execution_id=f"run-{seeded['run_id']}-orphan",
                stage_name="crash_sim",
                command=["python", "-c", "import time; time.sleep(60)"],
                expires_at=past,
                db_scope="aegis_db",
            )
            ctr.start()
        finally:
            client.close()

        summary = reconcile_sandboxes(SessionLocal, runtime)
        assert summary.containers_removed >= 1
        assert summary.expired_runs_marked >= 1

        with SessionLocal() as db:
            run = db.get(ValidationRun, seeded["run_id"])
            assert run is not None
            assert run.status == ValidationLifecycleStatus.FAILED
            assert run.outcome == ValidationOutcome.ENVIRONMENT_FAILURE

        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Scenario 9: Infrastructure failure -> ENVIRONMENT_FAILURE ---


def test_s9_scenario9_infra_failure_ends_environment_failure() -> None:
    before_manifest = compute_directory_sha256_manifest(_REPO_ROOT)
    repro = (
        "from app.pricing import calculate_order_discount\n\n"
        "def test_guest_checkout_discount():\n"
        "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
    )
    seeded = _seed_s9_proposal_and_run(
        scenario_tag="infra",
        new_snippet=(
            "    if subtotal_cents <= 0 or customer is None:\n"
            "        return 0\n"
            "    return (subtotal_cents * customer.discount_bps) // 10_000"
        ),
        repro_code=repro,
    )

    class _FailingRuntime:
        def run_in_sandbox(self, **kwargs):
            raise SandboxRuntimeError("Simulated docker-socket-proxy outage")

    try:
        out = run_validation_pipeline(
            validation_run_id=seeded["run_id"],
            session_factory=SessionLocal,
            runtime=_FailingRuntime(),  # type: ignore[arg-type]
            cfg=_live_cfg(),
        )
        assert out.final_status == ValidationLifecycleStatus.FAILED
        assert out.outcome == ValidationOutcome.ENVIRONMENT_FAILURE
        _assert_report_hash_valid(seeded["run_id"])
        _assert_clean_repo_and_zero_leftovers(before_manifest)
    finally:
        _disable_rule(seeded["rule_id"])


# --- Proof: AEGIS secrets & signing key NEVER exist inside any sandbox ---


def test_s9_aegis_secrets_and_signing_key_absent_from_sandbox() -> None:
    """Prove inside a real sandbox container that zero AEGIS secrets or signing keys exist in env or filesystem."""
    cfg = _live_cfg()
    # Pass ONLY SHA-256 hashes of secrets into the probe — never the secret values themselves!
    secret_hashes = {
        hashlib.sha256(val.encode("utf-8")).hexdigest()
        for val in (
            _LIVE_JWT_SECRET,
            cfg.rabbitmq_password,
            _LIVE_SIGNING_KEY,
            cfg.openai_api_key or "",
        )
        if val
    }

    probe_script = (
        "import hashlib, json, os, pathlib\n"
        f"target_hashes = set({sorted(secret_hashes)!r})\n"
        "sensitive_names = {'DATABASE_URL','JWT_SECRET_KEY','OPENAI_API_KEY','RABBITMQ_PASSWORD','RABBITMQ_URL','REMEDIATION_HANDOFF_SIGNING_KEY'}\n"
        "found_env_names = sorted(k for k in os.environ if k in sensitive_names or 'SECRET' in k.upper() or 'PASSWORD' in k.upper() or 'API_KEY' in k.upper())\n"
        "found_env_hashes = [k for k, v in os.environ.items() if hashlib.sha256(v.encode()).hexdigest() in target_hashes]\n"
        "found_env_files = []\n"
        "for root in ('/', '/app', '/workspace', '/tmp', '/run', '/etc'):\n"
        "    p = pathlib.Path(root) / '.env'\n"
        "    if p.exists():\n"
        "        found_env_files.append(str(p))\n"
        "docker_sock = os.path.exists('/var/run/docker.sock')\n"
        "print(json.dumps({'env_names': found_env_names, 'env_hashes': found_env_hashes, 'env_files': found_env_files, 'docker_sock': docker_sock}))\n"
    )

    runtime = SandboxContainerRuntime()
    caps = probe_docker_proxy()
    profile = resolve_sandbox_profile("python-demo-shop", capabilities=caps)
    res = runtime.run_in_sandbox(
        profile=profile,
        command=["python", "-c", probe_script],
        execution_id=f"s9-secret-probe-{uuid.uuid4().hex[:6]}",
        stage_name="secret_isolation_probe",
        timeout_seconds=15,
    )
    assert res.exit_code == 0, f"Probe failed: {res.stderr_excerpt}"
    data = json.loads(res.stdout_excerpt.strip())
    assert data["env_names"] == []
    assert data["env_hashes"] == []
    assert data["env_files"] == []
    assert data["docker_sock"] is False
    ctrs, vols = runtime.list_aegis_sandbox_resources()
    assert ctrs == [] and vols == []
