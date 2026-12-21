"""Phase 6 Milestone S8 tests: 14 RBAC validation endpoints, parametrised RBAC matrix
(no token, analyst, admin, inactive user, ingestion key), rate limits, daily caps,
pagination bounds, no input echo on 422, bounded redacted log excerpts, and
HMAC-SHA256 signed Phase 7 handoff tamper detection.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import create_access_token
from app.ingestion.auth import generate_ingestion_api_key
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.models.detection import DetectionRule, DetectorType, Incident
from app.models.ingestion_client import IngestionClient
from app.models.investigation import (
    Investigation,
    InvestigationStatus,
    Repository,
    RepositoryIndexStatus,
)
from app.models.remediation import (
    PatchVersion,
    ProposalStatus,
    RemediationPlan,
    RemediationProposal,
    RemediationRiskLevel,
)
from app.models.user import User
from app.models.validation import (
    ExecutionLifecycleHistory,
    FindingComparisonStatus,
    FindingSeverity,
    RegressionClassification,
    SandboxAuditEvent,
    SandboxExecution,
    SandboxExecutionStatus,
    SecurityFinding,
    TestCaseOutcome,
    TestCaseResult,
    TestExecution,
    TestRunKind,
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationReport,
    ValidationRun,
)
from app.sandbox.handoff_phase7 import (
    build_phase7_signed_handoff,
    verify_phase7_handoff,
)

COMMIT_SHA = "b76411889f6a615538e44ca14bb6cececa8bb9ee"
TEST_SIGNING_KEY = "test-only-phase6-s8-signing-key-32-bytes-minimum!!"
# Built at runtime so secret scanners never see a whole key literal in source
RUNTIME_FAKE_KEY = "sk-" + "proj-S8FakeSecretKey0123456789abcdefghij"


def _make_user(db: Session, email: str, role: str, *, is_active: bool = True) -> tuple[User, str]:
    user = User(email=email, hashed_password="h", role=role, is_active=is_active)
    db.add(user)
    db.flush()
    token = create_access_token(subject=user.id)
    return user, token


def _make_ingestion_key(db: Session, name: str = "s8-ingest-client") -> str:
    raw_key, key_prefix, key_hash = generate_ingestion_api_key()
    db.add(
        IngestionClient(
            name=name,
            service_name="demo-shop",
            key_prefix=key_prefix,
            key_hash=key_hash,
            is_active=True,
        )
    )
    db.flush()
    return raw_key


def _seed_proposal(
    db: Session,
    *,
    requester: User,
    status: ProposalStatus = ProposalStatus.VALIDATED_FOR_SANDBOX,
    is_test: bool = False,
) -> tuple[RemediationProposal, PatchVersion]:
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == "s8.rule"))
    if rule is None:
        rule = DetectionRule(
            rule_id="s8.rule",
            name="S8 Rule",
            detector_type=DetectorType.EXCEPTION_FREQUENCY,
            window_minutes=5,
            params={},
            recovery_params={},
        )
        db.add(rule)
        db.flush()

    inc = Incident(
        incident_key=hashlib.sha256(f"s8-inc-{requester.id}-{datetime.now(timezone.utc).timestamp()}".encode()).hexdigest(),
        rule_id=rule.rule_id,
        primary_service="demo-shop",
        title="S8 validation test incident",
        detection_source="exception_frequency",
        is_test=is_test,
    )
    db.add(inc)
    db.flush()

    repo = db.scalar(select(Repository).where(Repository.name == "demo-shop"))
    if repo is None:
        repo = Repository(
            name="demo-shop",
            default_branch="main",
            indexed_commit=COMMIT_SHA,
            index_status=RepositoryIndexStatus.READY,
        )
        db.add(repo)
        db.flush()

    inv = Investigation(
        incident_id=inc.id,
        repository_id=repo.id,
        status=InvestigationStatus.COMPLETED,
        triggered_by=requester.id,
        is_test=is_test,
    )
    db.add(inv)
    db.flush()

    prop = RemediationProposal(
        incident_id=inc.id,
        investigation_id=inv.id,
        repository_id=repo.id,
        base_commit_hash=COMMIT_SHA,
        status=status,
        current_version_number=1,
        requested_by=requester.id,
        is_test=is_test,
    )
    db.add(prop)
    db.flush()

    plan = RemediationPlan(
        proposal_id=prop.id,
        version_number=1,
        base_commit_hash=COMMIT_SHA,
        summary="Guard None customer",
        allowed_files=["app/pricing.py"],
        target_symbols=["calculate_order_discount"],
        expected_behavior="Return 0 for None customer",
        plan_sha256="a" * 64,
    )
    db.add(plan)
    db.flush()

    ver = PatchVersion(
        proposal_id=prop.id,
        plan_id=plan.id,
        version_number=1,
        base_commit_hash=COMMIT_SHA,
        provider_name="fake",
        prompt_version="v1",
        unified_diff="--- a/app/pricing.py\n+++ b/app/pricing.py\n",
        diff_sha256="b" * 64,
        changed_files=["app/pricing.py"],
        changed_lines_count=2,
        patch_bytes=42,
        risk_level=RemediationRiskLevel.LOW,
        expected_behavior="Return 0",
        validation_passed=True,
        version_sha256="c" * 64,
        created_by=requester.id,
    )
    db.add(ver)
    db.flush()
    return prop, ver


def _seed_completed_run(
    db: Session,
    *,
    prop: RemediationProposal,
    ver: PatchVersion,
    requester: User,
    status: ValidationLifecycleStatus = ValidationLifecycleStatus.COMPLETED,
    outcome: ValidationOutcome | None = ValidationOutcome.VERIFIED_WITH_WARNINGS,
    stdout_excerpt: str | None = "1 passed in 0.12s",
    is_test: bool = False,
) -> ValidationRun:
    now = datetime.now(timezone.utc)
    run = ValidationRun(
        proposal_id=prop.id,
        patch_version_id=ver.id,
        incident_id=prop.incident_id,
        investigation_id=prop.investigation_id,
        repository_id=prop.repository_id,
        base_commit_hash=COMMIT_SHA,
        profile_name="python-demo-shop",
        isolation_mode="docker_hardened_dev",
        development_only_isolation=True,
        status=status,
        outcome=outcome,
        checkout_manifest_sha256="d" * 64,
        patched_diff_sha256=ver.diff_sha256,
        requested_by=requester.id,
        is_test=is_test,
        warnings=["Development-only isolation (gVisor unavailable)."],
        decision_reasons=["Regression test reproduced defect and passed after patch."],
        started_at=now - timedelta(seconds=10),
        finished_at=now if outcome is not None else None,
        expires_at=now + timedelta(minutes=10),
    )
    db.add(run)
    db.flush()

    db.add(
        ExecutionLifecycleHistory(
            validation_run_id=run.id,
            from_status=None,
            to_status=ValidationLifecycleStatus.REQUESTED,
            actor_type="USER",
            actor_user_id=requester.id,
            trigger="api_request",
        )
    )
    ex = SandboxExecution(
        validation_run_id=run.id,
        stage_name="patched_regression",
        profile_name="python-demo-shop",
        image_ref="aegis-sandbox-python-demo-shop:1.0.0",
        isolation_mode="docker_hardened_dev",
        development_only_isolation=True,
        container_id="abcdef1234567890abcdef",
        workspace_volume_name="aegis-sbx-vol-test",
        status=SandboxExecutionStatus.CLEANED_UP,
        inspect_verified=True,
        inspect_snapshot={"network_mode": "none", "read_only_rootfs": True},
        exit_code=0,
        duration_ms=120.5,
        stdout_excerpt=stdout_excerpt,
        stderr_excerpt="",
        log_sha256="e" * 64,
        expires_at=now + timedelta(minutes=10),
        cleaned_up_at=now,
    )
    db.add(ex)
    db.flush()

    te = TestExecution(
        validation_run_id=run.id,
        sandbox_execution_id=ex.id,
        run_kind=TestRunKind.PATCHED_REGRESSION,
        classification=RegressionClassification.PASSES,
        tests_collected=1,
        tests_passed=1,
        exit_code=0,
        duration_ms=110.0,
        junit_sha256="f" * 64,
        summary="1 passed",
    )
    db.add(te)
    db.flush()

    db.add(
        TestCaseResult(
            validation_run_id=run.id,
            test_execution_id=te.id,
            node_id="tests/test_guest.py::test_guest_discount",
            classname="tests.test_guest",
            test_name="test_guest_discount",
            outcome=TestCaseOutcome.PASSED,
            duration_ms=12.0,
        )
    )
    db.add(
        SecurityFinding(
            validation_run_id=run.id,
            sandbox_execution_id=ex.id,
            scanner="semgrep",
            rule_id="python.lang.correctness.sample",
            file_path="app/pricing.py",
            start_line=10,
            end_line=12,
            severity=FindingSeverity.LOW,
            comparison_status=FindingComparisonStatus.EXISTING,
            description="Existing informational finding",
            fingerprint="1" * 64,
            scanner_version="1.116.0",
        )
    )
    db.add(
        SandboxAuditEvent(
            validation_run_id=run.id,
            sandbox_execution_id=ex.id,
            step_index=0,
            stage_name="patched_regression",
            action="run_pytest",
            input_bytes=1024,
            output_bytes=256,
            input_sha256="2" * 64,
            output_sha256="3" * 64,
            duration_ms=120.0,
            status="OK",
        )
    )
    if outcome is not None:
        db.add(
            ValidationReport(
                validation_run_id=run.id,
                proposal_id=prop.id,
                patch_version_id=ver.id,
                outcome=outcome,
                isolation_mode="docker_hardened_dev",
                development_only_isolation=True,
                report_payload={
                    "report_version": "phase6-report-v1",
                    "outcome": outcome.value,
                    "executed_scanners": ["semgrep", "gitleaks", "trivy"],
                    "skipped_scanners": {"pip-audit": "not run (requires network)"},
                    "security_findings_summary": {"new": 0, "existing": 1, "resolved": 0},
                    "phase7_requires_dev_isolation_ack": True,
                },
                report_sha256="9" * 64,
                scanner_manifest={"semgrep": "1.116.0"},
            )
        )
    db.flush()
    return run


# --- Parametrised RBAC Matrix (all 14 endpoints x 5 roles) ---

RBAC_CASES = [
    ("POST", "/api/v1/remediation-proposals/{proposal_id}/validate", 202, 202),
    ("GET", "/api/v1/validations", 200, 200),
    ("GET", "/api/v1/sandbox/profiles", 200, 200),
    ("GET", "/api/v1/sandbox/health", 403, 200),
    ("GET", "/api/v1/sandbox/executions", 403, 200),
    ("GET", "/api/v1/validations/{run_id}", 200, 200),
    ("GET", "/api/v1/validations/{run_id}/status", 200, 200),
    ("GET", "/api/v1/validations/{run_id}/report", 200, 200),
    ("GET", "/api/v1/validations/{run_id}/tests", 200, 200),
    ("GET", "/api/v1/validations/{run_id}/security-findings", 200, 200),
    ("GET", "/api/v1/validations/{run_id}/resources", 200, 200),
    ("GET", "/api/v1/validations/{run_id}/handoff", 200, 200),
    ("POST", "/api/v1/validations/{active_run_id}/cancel", 200, 200),
    ("POST", "/api/v1/validations/{run_id}/retry", 403, 202),
]


@pytest.mark.parametrize("role_kind", ["no_token", "analyst", "admin", "inactive_user", "ingestion_key"])
@pytest.mark.parametrize("method,path_tpl,analyst_status,admin_status", RBAC_CASES)
def test_s8_rbac_matrix(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    role_kind: str,
    method: str,
    path_tpl: str,
    analyst_status: int,
    admin_status: int,
) -> None:
    monkeypatch.setattr(settings, "remediation_handoff_signing_key", TEST_SIGNING_KEY)
    client.app.state.validation_rate_limiter = TokenBucketRateLimiter(requests_per_minute=1000)

    analyst, analyst_tok = _make_user(db_session, "s8-analyst@example.com", "analyst")
    admin, admin_tok = _make_user(db_session, "s8-admin@example.com", "admin")
    _, inactive_tok = _make_user(db_session, "s8-inactive@example.com", "admin", is_active=False)
    ingest_key = _make_ingestion_key(db_session, "s8-rbac-ingest")

    prop_for_validate, _ = _seed_proposal(db_session, requester=analyst)
    prop_done, ver_done = _seed_proposal(db_session, requester=analyst)
    done_run = _seed_completed_run(db_session, prop=prop_done, ver=ver_done, requester=analyst)

    active_run_id = 0
    if "{active_run_id}" in path_tpl:
        prop_active, ver_active = _seed_proposal(db_session, requester=analyst)
        active_run = _seed_completed_run(
            db_session,
            prop=prop_active,
            ver=ver_active,
            requester=analyst,
            status=ValidationLifecycleStatus.REQUESTED,
            outcome=None,
        )
        active_run_id = active_run.id
    db_session.commit()

    path = path_tpl.format(
        proposal_id=prop_for_validate.id,
        run_id=done_run.id,
        active_run_id=active_run_id,
    )

    headers: dict[str, str] = {}
    if role_kind == "analyst":
        headers["Authorization"] = f"Bearer {analyst_tok}"
        expected = analyst_status
    elif role_kind == "admin":
        headers["Authorization"] = f"Bearer {admin_tok}"
        expected = admin_status
    elif role_kind == "inactive_user":
        headers["Authorization"] = f"Bearer {inactive_tok}"
        expected = 401
    elif role_kind == "ingestion_key":
        headers["X-API-Key"] = ingest_key
        expected = 401
    else:
        expected = 401

    resp = client.request(method, path, headers=headers)
    assert resp.status_code == expected, f"{method} {path} as {role_kind}: got {resp.status_code} ({resp.text})"


# --- Functional, Quota, Isolation, Redaction, and Handoff Tests ---


def test_validate_202_and_duplicate_active_409(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst, tok = _make_user(db_session, "s8-dup@example.com", "analyst")
    prop, _ = _seed_proposal(db_session, requester=analyst)
    db_session.commit()

    headers = {"Authorization": f"Bearer {tok}"}
    r1 = client.post(f"/api/v1/remediation-proposals/{prop.id}/validate", headers=headers)
    assert r1.status_code == 202
    assert r1.json()["status"] == "REQUESTED"

    # Second active validation for same proposal+version -> 409 via DB unique index
    r2 = client.post(f"/api/v1/remediation-proposals/{prop.id}/validate", headers=headers)
    assert r2.status_code == 409


def test_validate_rejects_unaccepted_proposal_409_and_bad_profile_400_no_echo(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst, tok = _make_user(db_session, "s8-unacc@example.com", "analyst")
    prop, _ = _seed_proposal(db_session, requester=analyst, status=ProposalStatus.REVIEW_REQUIRED)
    db_session.commit()

    headers = {"Authorization": f"Bearer {tok}"}
    r_bad_prof = client.post(
        f"/api/v1/remediation-proposals/{prop.id}/validate",
        headers=headers,
        json={"profile_name": "EVIL_PROFILE_SENTINEL_XYZ"},
    )
    assert r_bad_prof.status_code == 400
    assert "EVIL_PROFILE_SENTINEL_XYZ" not in r_bad_prof.text

    r_unacc = client.post(f"/api/v1/remediation-proposals/{prop.id}/validate", headers=headers)
    assert r_unacc.status_code == 409


def test_validate_rate_limit_429_with_retry_after(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst, tok = _make_user(db_session, "s8-rl@example.com", "analyst")
    p1, _ = _seed_proposal(db_session, requester=analyst)
    p2, _ = _seed_proposal(db_session, requester=analyst)
    db_session.commit()

    client.app.state.validation_rate_limiter = TokenBucketRateLimiter(requests_per_minute=1)
    headers = {"Authorization": f"Bearer {tok}"}
    r1 = client.post(f"/api/v1/remediation-proposals/{p1.id}/validate", headers=headers)
    assert r1.status_code == 202
    r2 = client.post(f"/api/v1/remediation-proposals/{p2.id}/validate", headers=headers)
    assert r2.status_code == 429
    assert int(r2.headers["Retry-After"]) >= 1


def test_analyst_cannot_cancel_other_analyst_run_403_but_admin_can(
    client: TestClient,
    db_session: Session,
) -> None:
    a1, _ = _make_user(db_session, "s8-a1@example.com", "analyst")
    _, a2_tok = _make_user(db_session, "s8-a2@example.com", "analyst")
    _, admin_tok = _make_user(db_session, "s8-adm@example.com", "admin")
    prop, ver = _seed_proposal(db_session, requester=a1)
    run = _seed_completed_run(
        db_session,
        prop=prop,
        ver=ver,
        requester=a1,
        status=ValidationLifecycleStatus.REQUESTED,
        outcome=None,
    )
    db_session.commit()

    r_other = client.post(
        f"/api/v1/validations/{run.id}/cancel",
        headers={"Authorization": f"Bearer {a2_tok}"},
    )
    assert r_other.status_code == 403

    r_admin = client.post(
        f"/api/v1/validations/{run.id}/cancel",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"reason": "Admin cancelled"},
    )
    assert r_admin.status_code == 200
    assert r_admin.json()["status"] == "CANCELLED"
    assert r_admin.json()["outcome"] == "CANCELLED"


def test_retry_creates_new_run_linked_by_retry_of_run_id(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst, _ = _make_user(db_session, "s8-ret-a@example.com", "analyst")
    _, admin_tok = _make_user(db_session, "s8-ret-adm@example.com", "admin")
    prop, ver = _seed_proposal(db_session, requester=analyst)
    prior = _seed_completed_run(
        db_session,
        prop=prop,
        ver=ver,
        requester=analyst,
        status=ValidationLifecycleStatus.FAILED,
        outcome=ValidationOutcome.ENVIRONMENT_FAILURE,
    )
    db_session.commit()

    r = client.post(
        f"/api/v1/validations/{prior.id}/retry",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"reason": "Infra recovered"},
    )
    assert r.status_code == 202
    body = r.json()
    assert body["id"] != prior.id
    assert body["retry_of_run_id"] == prior.id
    assert body["status"] == "REQUESTED"


def test_pagination_caps_and_422_no_input_echo(
    client: TestClient,
    db_session: Session,
) -> None:
    _, admin_tok = _make_user(db_session, "s8-pg@example.com", "admin")
    db_session.commit()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    r_default = client.get("/api/v1/validations", headers=headers)
    assert r_default.status_code == 200
    assert r_default.json()["limit"] == 50

    r_over = client.get("/api/v1/validations?limit=201", headers=headers)
    assert r_over.status_code == 422

    sentinel = "SECRET_UNEXPECTED_VALUE_999"
    r_extra = client.post(
        "/api/v1/remediation-proposals/1/validate",
        headers=headers,
        json={"unknown_field": sentinel},
    )
    assert r_extra.status_code == 422
    assert sentinel not in r_extra.text


def test_resources_and_executions_redact_secrets_and_bound_excerpts(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst, _ = _make_user(db_session, "s8-red-a@example.com", "analyst")
    _, admin_tok = _make_user(db_session, "s8-red-adm@example.com", "admin")
    prop, ver = _seed_proposal(db_session, requester=analyst)
    raw_log = f"leaked token={RUNTIME_FAKE_KEY} " + ("x" * 10_000)
    run = _seed_completed_run(
        db_session,
        prop=prop,
        ver=ver,
        requester=analyst,
        stdout_excerpt=raw_log,
    )
    db_session.commit()

    headers = {"Authorization": f"Bearer {admin_tok}"}
    r_res = client.get(f"/api/v1/validations/{run.id}/resources", headers=headers)
    assert r_res.status_code == 200
    assert RUNTIME_FAKE_KEY not in r_res.text
    ex0 = r_res.json()["sandbox_executions"][0]
    assert len(ex0["stdout_excerpt"]) <= 4096

    r_exec = client.get("/api/v1/sandbox/executions", headers=headers)
    assert r_exec.status_code == 200
    assert RUNTIME_FAKE_KEY not in r_exec.text


def test_phase7_handoff_signed_verified_and_tamper_detected_for_every_field(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "remediation_handoff_signing_key", TEST_SIGNING_KEY)
    analyst, tok = _make_user(db_session, "s8-ho@example.com", "analyst")
    prop, ver = _seed_proposal(db_session, requester=analyst)
    run = _seed_completed_run(db_session, prop=prop, ver=ver, requester=analyst)

    # Non-verified run -> 409
    prop_fail, ver_fail = _seed_proposal(db_session, requester=analyst)
    fail_run = _seed_completed_run(
        db_session,
        prop=prop_fail,
        ver=ver_fail,
        requester=analyst,
        status=ValidationLifecycleStatus.FAILED,
        outcome=ValidationOutcome.FAILED,
    )
    db_session.commit()

    headers = {"Authorization": f"Bearer {tok}"}
    r_fail = client.get(f"/api/v1/validations/{fail_run.id}/handoff", headers=headers)
    assert r_fail.status_code == 409

    r_ok = client.get(f"/api/v1/validations/{run.id}/handoff", headers=headers)
    assert r_ok.status_code == 200
    manifest = r_ok.json()
    assert verify_phase7_handoff(manifest, signing_key=TEST_SIGNING_KEY).valid is True
    payload = manifest["payload"]
    assert payload["read_only"] is True
    assert payload["authorizes_merge_or_deploy"] is False
    assert payload["isolation_mode"] == "docker_hardened_dev"
    assert payload["development_only_isolation"] is True
    assert payload["phase7_requires_dev_isolation_ack"] is True
    assert "HUMAN_DEV_ISOLATION_ACK" in payload["required_approvals"]
    assert "pip-audit" in payload["skipped_scanners"]

    # Tampering EVERY top-level and payload field must fail verification
    for key in list(payload.keys()):
        tampered = copy.deepcopy(manifest)
        val = tampered["payload"][key]
        if isinstance(val, bool):
            tampered["payload"][key] = not val
        elif isinstance(val, int):
            tampered["payload"][key] = val + 1
        elif isinstance(val, list):
            tampered["payload"][key] = val + ["TAMPERED"]
        elif isinstance(val, dict):
            tampered["payload"][key] = {**val, "_tampered": True}
        else:
            tampered["payload"][key] = f"{val}-TAMPERED"
        assert verify_phase7_handoff(tampered, signing_key=TEST_SIGNING_KEY).valid is False, (
            f"Tampering payload.{key} was not detected!"
        )

    for outer_key in ("payload_sha256", "hmac_sha256", "signature_algorithm"):
        tampered = copy.deepcopy(manifest)
        tampered[outer_key] = "0" * 64
        assert verify_phase7_handoff(tampered, signing_key=TEST_SIGNING_KEY).valid is False

    # Wrong signing key fails
    assert verify_phase7_handoff(manifest, signing_key="wrong-signing-key-with-sufficient-length-32+").valid is False


def test_static_routes_precede_parameterized_routes_and_health_has_no_docker(
    client: TestClient,
    db_session: Session,
) -> None:
    _, admin_tok = _make_user(db_session, "s8-health@example.com", "admin")
    db_session.commit()
    r = client.get("/api/v1/sandbox/health", headers={"Authorization": f"Bearer {admin_tok}"})
    assert r.status_code == 200
    assert r.json()["backend_docker_access"] is False

    # Verify static /validations route is registered before /validations/{validation_id}
    from app.api.validation_routes import router as validation_router

    paths = [getattr(route, "path", "") for route in validation_router.routes]
    idx_list = paths.index("/api/v1/validations")
    idx_item = paths.index("/api/v1/validations/{validation_id}")
    assert idx_list < idx_item
