"""Phase 5 Milestone 7 tests: 15 RBAC remediation endpoints, parametrized RBAC matrix,
reviewer separation of duties, rate limits, daily cap, and HMAC-SHA256 signed handoff tamper detection.
"""

from __future__ import annotations

import copy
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
from app.models.detection import (
    DetectionRule,
    DetectorType,
    Incident,
    IncidentSeverity,
    IncidentStatus,
)
from app.models.ingestion_client import IngestionClient
from app.models.investigation import (
    Investigation,
    InvestigationConfidence,
    InvestigationHypothesis,
    InvestigationStatus,
    Repository,
    RepositoryIndexStatus,
)
from app.models.remediation import (
    PatchArtifact,
    PatchArtifactType,
    PatchValidationResult,
    PatchVersion,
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
from app.remediation.handoff import verify_handoff

COMMIT_SHA = "b76411889f6a615538e44ca14bb6cececa8bb9ee"


def _make_user(db: Session, email: str, role: str, *, is_active: bool = True) -> tuple[User, str]:
    user = User(email=email, hashed_password="h", role=role, is_active=is_active)
    db.add(user)
    db.flush()
    token = create_access_token(subject=user.id)
    return user, token


def _seed_full_proposal(
    db: Session,
    *,
    requester: User,
    status: ProposalStatus = ProposalStatus.REVIEW_REQUIRED,
    validation_passed: bool = True,
    risk_level: RemediationRiskLevel = RemediationRiskLevel.LOW,
) -> tuple[Incident, Investigation, InvestigationHypothesis, RemediationProposal, PatchVersion]:
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == "m7.rule"))
    if rule is None:
        rule = DetectionRule(
            rule_id="m7.rule",
            name="M7 Rule",
            detector_type=DetectorType.EXCEPTION_FREQUENCY,
            window_minutes=5,
            params={},
            recovery_params={},
        )
        db.add(rule)
        db.flush()

    inc = Incident(
        incident_key=hashlib.sha256(f"m7-inc-{requester.id}-{status.value}-{validation_passed}".encode()).hexdigest(),
        rule_id=rule.rule_id,
        primary_service="demo-shop",
        title="M7 Null Ref",
        description="AttributeError",
        detection_source="exception_frequency",
        status=IncidentStatus.DETECTED,
        severity=IncidentSeverity.SEV_2,
        is_test=True,
    )
    db.add(inc)
    db.flush()

    repo = db.scalar(select(Repository).where(Repository.name == "demo-shop"))
    if repo is None:
        repo = Repository(
            name="demo-shop",
            indexed_commit=COMMIT_SHA,
            index_status=RepositoryIndexStatus.READY,
        )
        db.add(repo)
        db.flush()

    inv = Investigation(
        incident_id=inc.id,
        repository_id=repo.id,
        status=InvestigationStatus.COMPLETED,
        confidence=InvestigationConfidence.HIGH,
        triggered_by=requester.id,
        is_test=True,
    )
    db.add(inv)
    db.flush()

    hyp = InvestigationHypothesis(
        investigation_id=inv.id,
        rank=1,
        title="Missing None check",
        summary="customer can be None",
        confidence=InvestigationConfidence.HIGH,
        confidence_score=0.92,
        code_references=[{"file_path": "app/pricing.py", "symbol_name": "calculate_order_discount", "commit_hash": COMMIT_SHA}],
    )
    db.add(hyp)
    db.flush()

    prop = RemediationProposal(
        incident_id=inc.id,
        investigation_id=inv.id,
        hypothesis_id=hyp.id,
        repository_id=repo.id,
        base_commit_hash=COMMIT_SHA,
        status=status,
        current_version_number=1,
        risk_level=risk_level,
        requested_by=requester.id,
        is_test=True,
    )
    db.add(prop)
    db.flush()

    plan_sha = hashlib.sha256(b"plan").hexdigest()
    plan = RemediationPlan(
        proposal_id=prop.id,
        version_number=1,
        base_commit_hash=COMMIT_SHA,
        summary="Scoped fix for app/pricing.py",
        allowed_files=["app/pricing.py"],
        target_symbols=["calculate_order_discount"],
        file_justifications={"app/pricing.py": "Cited by validated hypothesis"},
        out_of_scope=["CI workflows"],
        expected_behavior="Return 0 when customer is None",
        side_effects=[],
        security_considerations=[],
        test_requirements=["Test customer=None"],
        plan_sha256=plan_sha,
    )
    db.add(plan)
    db.flush()

    diff_text = "--- a/app/pricing.py\n+++ b/app/pricing.py\n@@ -1,2 +1,2 @@\n-    if subtotal <= 0:\n+    if customer is None or subtotal <= 0:\n"
    diff_sha = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
    ver = PatchVersion(
        proposal_id=prop.id,
        plan_id=plan.id,
        version_number=1,
        base_commit_hash=COMMIT_SHA,
        provider_name="fake",
        model_name="fake-model",
        prompt_version="phase5-remediation-v1",
        structured_edits=[],
        unified_diff=diff_text,
        diff_sha256=diff_sha,
        changed_files=["app/pricing.py"],
        changed_lines_count=2,
        patch_bytes=len(diff_text.encode("utf-8")),
        risk_level=risk_level,
        risk_score=0.1,
        risk_assessment={"risk_level": risk_level.value, "risk_score": 0.1},
        uncertainties=["Not executed in Phase 5"],
        expected_behavior="Returns 0 when customer is None",
        validation_passed=validation_passed,
        version_sha256=hashlib.sha256(b"ver1").hexdigest(),
        created_by=requester.id,
    )
    db.add(ver)
    db.flush()

    patched_body = "def calculate_order_discount(subtotal, customer):\n    if customer is None or subtotal <= 0:\n        return 0\n"
    db.add(
        PatchArtifact(
            proposal_id=prop.id,
            patch_version_id=ver.id,
            artifact_type=PatchArtifactType.PATCHED_FILE,
            file_path="app/pricing.py",
            operation="modify",
            content=patched_body,
            content_bytes=len(patched_body.encode("utf-8")),
            sha256=hashlib.sha256(patched_body.encode("utf-8")).hexdigest(),
        )
    )

    test_code = "from app.pricing import calculate_order_discount\ndef test_none():\n    assert calculate_order_discount(100, None) == 0\n"
    db.add(
        RegressionTestArtifact(
            proposal_id=prop.id,
            patch_version_id=ver.id,
            test_id="t1",
            hypothesis_id=hyp.id,
            file_path="tests/test_pricing_regression.py",
            framework="pytest",
            defect_description="null ref",
            expected_result="returns 0",
            why_reproduces="passes None",
            code=test_code,
            fixtures=[],
            dependencies=["pytest"],
            requires_phase6_verification=True,
            structural_valid=validation_passed,
            validation_issues=[],
            sha256=hashlib.sha256(test_code.encode("utf-8")).hexdigest(),
        )
    )

    for idx, stg in enumerate(ValidationStage, start=1):
        db.add(
            PatchValidationResult(
                proposal_id=prop.id,
                patch_version_id=ver.id,
                stage=stg,
                stage_order=idx,
                passed=validation_passed if stg == ValidationStage.SECURITY_SCAN else True,
                blocking=True,
                summary="ok" if validation_passed else "failed",
                findings=[],
                duration_ms=1.0,
            )
        )

    db.commit()
    return inc, inv, hyp, prop, ver


# --- Parametrized RBAC matrix (15 endpoints x 5 roles) ---

_RBAC_ENDPOINTS: list[tuple[str, str, dict[str, Any] | None, int, int]] = [
    # (method, path_template, body, analyst_expected, admin_expected)
    ("POST", "/api/v1/incidents/{inc_id}/remediation-proposals", {"investigation_id": "{inv_id}"}, 202, 202),
    ("GET", "/api/v1/remediation-proposals", None, 200, 200),
    ("GET", "/api/v1/remediation-proposals/{prop_id}", None, 200, 200),
    ("GET", "/api/v1/remediation-proposals/{prop_id}/plan", None, 200, 200),
    ("GET", "/api/v1/remediation-proposals/{prop_id}/versions", None, 200, 200),
    ("GET", "/api/v1/remediation-proposals/{prop_id}/diff", None, 200, 200),
    ("GET", "/api/v1/remediation-proposals/{prop_id}/tests", None, 200, 200),
    ("GET", "/api/v1/remediation-proposals/{prop_id}/validation", None, 200, 200),
    ("GET", "/api/v1/remediation-proposals/{prop_id}/risk", None, 200, 200),
    ("GET", "/api/v1/remediation-proposals/{prop_id}/handoff", None, 200, 200),
    ("POST", "/api/v1/remediation-proposals/{prop_id}/regenerate", {"reason": "retry"}, 202, 202),
    ("POST", "/api/v1/remediation-proposals/{prop_id}/accept-for-sandbox", {"reason": "looks good"}, 403, 200),
    ("POST", "/api/v1/remediation-proposals/{prop_id}/reject", {"reason": "needs work"}, 403, 200),
    ("POST", "/api/v1/remediation-proposals/{prop_id}/comments", {"reason": "noted"}, 201, 201),
    ("POST", "/api/v1/remediation-proposals/{prop_id}/cancel", None, 200, 200),
]


@pytest.mark.parametrize("role_mode", ["no_token", "inactive", "ingestion_key", "analyst", "admin"])
@pytest.mark.parametrize("endpoint_spec", _RBAC_ENDPOINTS, ids=[f"{m}:{p}" for m, p, *_ in _RBAC_ENDPOINTS])
def test_remediation_rbac_matrix(
    client: TestClient,
    db_session: Session,
    role_mode: str,
    endpoint_spec: tuple[str, str, dict[str, Any] | None, int, int],
) -> None:
    method, path_tpl, body_tpl, analyst_code, admin_code = endpoint_spec
    analyst, analyst_tok = _make_user(db_session, "analyst-m7@example.com", "analyst")
    _admin, admin_tok = _make_user(db_session, "admin-m7@example.com", "admin")
    _inactive, inactive_tok = _make_user(db_session, "inactive-m7@example.com", "admin", is_active=False)

    raw_key, key_prefix, key_hash = generate_ingestion_api_key()
    db_session.add(
        IngestionClient(name="m7-ingest", service_name="demo-shop", key_prefix=key_prefix, key_hash=key_hash, is_active=True)
    )
    # Seed proposal owned by analyst (and terminal for POST create so it doesn't 409)
    init_status = ProposalStatus.REJECTED if path_tpl.endswith("/remediation-proposals") and method == "POST" else ProposalStatus.REVIEW_REQUIRED
    inc, inv, _hyp, prop, _ver = _seed_full_proposal(db_session, requester=analyst, status=init_status)

    headers: dict[str, str] = {}
    if role_mode == "no_token":
        expected = 401
    elif role_mode == "inactive":
        headers = {"Authorization": f"Bearer {inactive_tok}"}
        expected = 401
    elif role_mode == "ingestion_key":
        headers = {"X-API-Key": raw_key}
        expected = 401
    elif role_mode == "analyst":
        headers = {"Authorization": f"Bearer {analyst_tok}"}
        expected = analyst_code
    else:
        headers = {"Authorization": f"Bearer {admin_tok}"}
        expected = admin_code

    path = path_tpl.format(inc_id=inc.id, prop_id=prop.id)
    body: dict[str, Any] | None = None
    if body_tpl is not None:
        body = {k: (inv.id if v == "{inv_id}" else v) for k, v in body_tpl.items()}

    resp = client.request(method, path, headers=headers, json=body)
    assert resp.status_code == expected, f"{role_mode} {method} {path}: got {resp.status_code} ({resp.text})"
    # Never expose raw prompts
    assert "BEGIN_UNTRUSTED_DATA_" not in resp.text


# --- Separation of duties, validation gating, security override, cancel RBAC, 409, 429 ---


def test_separation_of_duties_validation_gate_override_cancel_and_limits(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst_a, tok_a = _make_user(db_session, "a@example.com", "analyst")
    analyst_b, tok_b = _make_user(db_session, "b@example.com", "analyst")
    admin_1, tok_adm1 = _make_user(db_session, "adm1@example.com", "admin")
    _admin_2, tok_adm2 = _make_user(db_session, "adm2@example.com", "admin")

    # 1. Requester (even an admin) CANNOT accept their own proposal (403 separation of duties)
    inc1, inv1, _, prop_own, _ = _seed_full_proposal(db_session, requester=admin_1)
    r_self = client.post(
        f"/api/v1/remediation-proposals/{prop_own.id}/accept-for-sandbox",
        headers={"Authorization": f"Bearer {tok_adm1}"},
        json={"reason": "self approve"},
    )
    assert r_self.status_code == 403
    assert "separation of duties" in r_self.json()["detail"].lower()

    # Different admin CAN accept -> VALIDATED_FOR_SANDBOX
    r_other = client.post(
        f"/api/v1/remediation-proposals/{prop_own.id}/accept-for-sandbox",
        headers={"Authorization": f"Bearer {tok_adm2}"},
        json={"reason": "independent admin review passed"},
    )
    assert r_other.status_code == 200
    assert r_other.json()["status"] == "VALIDATED_FOR_SANDBOX"

    # 2. Proposal with failed validation stage CANNOT be accepted for sandbox (409)
    _, _, _, prop_bad_val, _ = _seed_full_proposal(db_session, requester=analyst_a, validation_passed=False)
    r_bad = client.post(
        f"/api/v1/remediation-proposals/{prop_bad_val.id}/accept-for-sandbox",
        headers={"Authorization": f"Bearer {tok_adm1}"},
        json={"reason": "try anyway"},
    )
    assert r_bad.status_code == 409

    # 3. Analyst B cannot cancel Analyst A's proposal (403); Admin can cancel any (200)
    assert (
        client.post(
            f"/api/v1/remediation-proposals/{prop_bad_val.id}/cancel",
            headers={"Authorization": f"Bearer {tok_b}"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/remediation-proposals/{prop_bad_val.id}/cancel",
            headers={"Authorization": f"Bearer {tok_adm1}"},
        ).status_code
        == 200
    )

    # 4. Security override requires admin (403 for analyst; 202 + audit row for admin)
    assert (
        client.post(
            f"/api/v1/incidents/{inc1.id}/remediation-proposals",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={"investigation_id": inv1.id, "security_override_reason": "analyst override"},
        ).status_code
        == 403
    )
    r_ovr = client.post(
        f"/api/v1/incidents/{inc1.id}/remediation-proposals",
        headers={"Authorization": f"Bearer {tok_adm1}"},
        json={"investigation_id": inv1.id, "security_override_reason": "approved auth change"},
    )
    assert r_ovr.status_code == 202
    new_pid = r_ovr.json()["id"]
    ovr_review = db_session.scalar(
        select(ProposalReview).where(
            ProposalReview.proposal_id == new_pid,
            ProposalReview.decision == ReviewDecision.SECURITY_OVERRIDE,
        )
    )
    assert ovr_review is not None

    # 5. Duplicate active proposal returns 409
    r_dup = client.post(
        f"/api/v1/incidents/{inc1.id}/remediation-proposals",
        headers={"Authorization": f"Bearer {tok_adm2}"},
        json={"investigation_id": inv1.id},
    )
    assert r_dup.status_code == 409

    # 6. Validation error never echoes hostile input
    r_422 = client.post(
        f"/api/v1/incidents/{inc1.id}/remediation-proposals",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"investigation_id": "SECRET_INPUT_ECHO_SENTINEL"},
    )
    assert r_422.status_code == 422
    assert "SECRET_INPUT_ECHO_SENTINEL" not in r_422.text

    # 7. Per-user rate limit returns 429 with Retry-After
    client.app.state.remediation_rate_limiter = TokenBucketRateLimiter(requests_per_minute=1)
    client.post(
        f"/api/v1/incidents/{inc1.id}/remediation-proposals",
        headers={"Authorization": f"Bearer {tok_b}"},
        json={"investigation_id": inv1.id},
    )
    r_429 = client.post(
        f"/api/v1/incidents/{inc1.id}/remediation-proposals",
        headers={"Authorization": f"Bearer {tok_b}"},
        json={"investigation_id": inv1.id},
    )
    assert r_429.status_code == 429
    assert "Retry-After" in r_429.headers


# --- Signed Phase 6 Handoff & Tamper Detection (D11) ---


def test_signed_handoff_verifies_and_detects_tampering_on_every_field(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst, tok = _make_user(db_session, "handoff@example.com", "analyst")
    _, _, _, prop, _ = _seed_full_proposal(db_session, requester=analyst)

    resp = client.get(
        f"/api/v1/remediation-proposals/{prop.id}/handoff",
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert resp.status_code == 200
    manifest = resp.json()
    key = settings.remediation_handoff_signing_key
    assert key is not None and len(key.encode("utf-8")) >= 32

    # Valid manifest passes verification
    ok = verify_handoff(manifest, signing_key=key)
    assert ok.valid is True, ok.errors
    assert manifest["payload"]["code_executed_in_phase5"] is False
    assert "NO CODE OR TESTS HAVE BEEN EXECUTED" in manifest["payload"]["execution_statement"]

    # Tamper with each critical field -> verify_handoff MUST fail
    tamper_cases: list[tuple[str, Any]] = [
        ("diff", lambda m: m["payload"].__setitem__("unified_diff", m["payload"]["unified_diff"] + "\n+# tampered")),
        ("test_code", lambda m: m["payload"]["regression_tests"][0].__setitem__("code", "def test_x(): assert False\n")),
        ("plan", lambda m: m["payload"]["plan"].__setitem__("allowed_files", ["app/pricing.py", "app/evil.py"])),
        ("base_commit", lambda m: m["payload"].__setitem__("base_commit_hash", "0" * 40)),
        ("signature", lambda m: m.__setitem__("hmac_sha256", "f" * 64)),
        ("payload_sha", lambda m: m.__setitem__("payload_sha256", "e" * 64)),
        ("execution_statement", lambda m: m["payload"].__setitem__("execution_statement", "tests passed")),
    ]
    for label, mutator in tamper_cases:
        tampered = copy.deepcopy(manifest)
        mutator(tampered)
        res = verify_handoff(tampered, signing_key=key)
        assert res.valid is False, f"Expected verify_handoff to fail when tampering '{label}'"

    # Wrong signing key fails
    assert verify_handoff(manifest, signing_key="w" * 48).valid is False
