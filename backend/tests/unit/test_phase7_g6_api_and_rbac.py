"""Milestone G6 unit tests: GitHub Integration REST APIs, parameterized RBAC matrix, separation of duties, rate limits & security."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.github_routes import router as github_router
from app.core.config import Settings
from app.core.security import create_access_token
from app.database.base import Base
from app.database.connection import get_db
from app.github.branch_policy import generate_branch_name
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.ingestion.service import sanitize_validation_errors
from app.models.detection import DetectionRule, DetectorType, Incident
from app.models.github import (
    AuthorizationDecision,
    GitHubAuditEvent,
    GitHubInstallation,
    GitHubInstallationStatus,
    GitHubPublication,
    GitHubPublicationAuthorization,
    GitHubPullRequest,
    GitHubRepository,
    PublicationStatus,
    PullRequestState,
)
from app.models.investigation import (
    Investigation,
    InvestigationStatus,
    Repository,
    RepositoryIndexStatus,
    RepositoryProviderType,
)
from app.models.remediation import (
    PatchVersion,
    ProposalReview,
    ProposalStatus,
    RemediationPlan,
    RemediationProposal,
    RemediationRiskLevel,
    ReviewDecision,
)
from app.models.user import User
from app.models.validation import (
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationReport,
    ValidationRun,
)
from app.sandbox.capabilities import ISOLATION_MODE_DOCKER_HARDENED_DEV
from app.sandbox.report_builder import _canonical_json_bytes

_SIGNING_KEY = "test-only-g6-api-signing-key-32-bytes-minimum!!"
_WEBHOOK_SECRET = "whsec_" + "g6_never_leak_secret_1234567890"
_BASE_SHA = "b764118abcdef01234567890abcdef0123456789"
_DIFF_SHA = "1" * 64
_NOW = datetime.now(timezone.utc).replace(microsecond=0)


class _StubGitHubTransport:
    def __init__(self) -> None:
        self.published_jobs: list[int] = []

    async def publish_publication_job(self, *, publication_id: int, correlation_id: str | None = None) -> None:
        self.published_jobs.append(publication_id)


def _make_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    allow_warnings: bool = True,
    rate_limit_rpm: int = 100,
    daily_cap: int = 20,
    require_separate_p5: bool = True,
) -> dict[str, Any]:
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    sf = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)

    cfg = Settings(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        remediation_handoff_signing_key=_SIGNING_KEY,
        github_webhook_secret=_WEBHOOK_SECRET,
        publish_allow_warnings=allow_warnings,
        publish_daily_cap_per_user=daily_cap,
        publish_rate_limit_per_minute=rate_limit_rpm,
        publish_require_separate_phase5_reviewer=require_separate_p5,
    )
    monkeypatch.setattr("app.api.github_routes.get_settings", lambda: cfg)

    app = FastAPI()

    @app.exception_handler(RequestValidationError)
    async def _safe_validation(_req, exc: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": sanitize_validation_errors(list(exc.errors()))})

    transport = _StubGitHubTransport()
    app.state.github_transport = transport
    app.state.publish_rate_limiter = TokenBucketRateLimiter(requests_per_minute=rate_limit_rpm)
    app.include_router(github_router)

    def _override_db():
        with sf() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db

    report_payload = {
        "schema_version": 1,
        "outcome": ValidationOutcome.VERIFIED_WITH_WARNINGS.value,
        "security_findings_summary": {"new_findings": 0},
        "executed_scanners": ["semgrep", "gitleaks", "trivy"],
        "skipped_scanners": {"pip_audit": "not run (requires network)"},
    }
    report_sha = hashlib.sha256(_canonical_json_bytes(report_payload)).hexdigest()

    with sf() as db:
        analyst = User(email="analyst@example.com", hashed_password="x", role="analyst", is_active=True)
        analyst2 = User(email="analyst2@example.com", hashed_password="x", role="analyst", is_active=True)
        admin = User(email="admin@example.com", hashed_password="x", role="admin", is_active=True)
        p5_admin = User(email="p5rev@example.com", hashed_password="x", role="admin", is_active=True)
        inactive = User(email="inactive@example.com", hashed_password="x", role="admin", is_active=False)
        db.add_all([analyst, analyst2, admin, p5_admin, inactive])
        db.flush()

        rule = DetectionRule(rule_id="r-g6", name="Rule G6", detector_type=DetectorType.ERROR_RATE_SPIKE, window_minutes=5)
        db.add(rule)
        db.flush()

        inc = Incident(incident_key="7" * 64, rule_id="r-g6", primary_service="demo-shop", title="Bug", detection_source="err", is_test=True)
        db.add(inc)
        db.flush()

        lrepo1 = Repository(name="demo-shop", provider=RepositoryProviderType.LOCAL_GIT, default_branch="main", indexed_commit=_BASE_SHA, index_status=RepositoryIndexStatus.READY)
        lrepo2 = Repository(name="other-repo", provider=RepositoryProviderType.LOCAL_GIT, default_branch="main", indexed_commit=_BASE_SHA, index_status=RepositoryIndexStatus.READY)
        db.add_all([lrepo1, lrepo2])
        db.flush()

        inv = Investigation(incident_id=inc.id, status=InvestigationStatus.COMPLETED, triggered_by=analyst.id, is_test=True)
        db.add(inv)
        db.flush()

        prop = RemediationProposal(incident_id=inc.id, investigation_id=inv.id, repository_id=lrepo1.id, base_commit_hash=_BASE_SHA, status=ProposalStatus.VALIDATED_FOR_SANDBOX, current_version_number=1, requested_by=analyst.id, is_test=True)
        db.add(prop)
        db.flush()

        plan = RemediationPlan(proposal_id=prop.id, version_number=1, base_commit_hash=_BASE_SHA, summary="Guard None", allowed_files=["app/pricing.py"], target_symbols=[], expected_behavior="ok", plan_sha256="2" * 64)
        db.add(plan)
        db.flush()

        ver = PatchVersion(proposal_id=prop.id, plan_id=plan.id, version_number=1, base_commit_hash=_BASE_SHA, provider_name="fake", prompt_version="v1", unified_diff="--- a/app/pricing.py\n+++ b/app/pricing.py\n", diff_sha256=_DIFF_SHA, changed_files=["app/pricing.py"], changed_lines_count=1, patch_bytes=40, risk_level=RemediationRiskLevel.LOW, risk_score=0.1, expected_behavior="ok", validation_passed=True, version_sha256="3" * 64, created_by=analyst.id)
        db.add(ver)
        db.flush()

        db.add(
            ProposalReview(
                proposal_id=prop.id,
                patch_version_id=ver.id,
                reviewer_id=p5_admin.id,
                decision=ReviewDecision.ACCEPT_FOR_SANDBOX,
                reason="Looks safe",
            )
        )

        vrun = ValidationRun(proposal_id=prop.id, patch_version_id=ver.id, incident_id=inc.id, investigation_id=inv.id, repository_id=lrepo1.id, base_commit_hash=_BASE_SHA, profile_name="python-standard", patched_diff_sha256=_DIFF_SHA, checkout_manifest_sha256="c" * 64, status=ValidationLifecycleStatus.COMPLETED, outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS, isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV, development_only_isolation=True, warnings=["development_only_isolation"], requested_by=analyst.id, finished_at=_NOW - timedelta(minutes=5), is_test=True)
        db.add(vrun)
        db.flush()

        vrep = ValidationReport(validation_run_id=vrun.id, proposal_id=prop.id, patch_version_id=ver.id, outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS, isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV, development_only_isolation=True, report_payload=report_payload, report_sha256=report_sha)
        db.add(vrep)
        db.flush()

        inst = GitHubInstallation(github_installation_id=50001, account_login="aegis-org", account_type="Organization", status=GitHubInstallationStatus.ACTIVE, connected_by=admin.id)
        db.add(inst)
        db.flush()

        gh_repo1 = GitHubRepository(installation_id=inst.id, local_repository_id=lrepo1.id, github_repo_id=60001, owner="aegis-org", repo_name="demo-shop", full_name="aegis-org/demo-shop", default_branch="main", is_private=True, is_active=True, connected_by=admin.id)
        gh_repo2 = GitHubRepository(installation_id=inst.id, local_repository_id=lrepo2.id, github_repo_id=60002, owner="aegis-org", repo_name="other-repo", full_name="aegis-org/other-repo", default_branch="main", is_private=True, is_active=True, connected_by=admin.id)
        gh_repo_inactive = GitHubRepository(installation_id=inst.id, local_repository_id=None, github_repo_id=60003, owner="aegis-org", repo_name="disabled-repo", full_name="aegis-org/disabled-repo", default_branch="main", is_private=True, is_active=False, connected_by=admin.id)
        db.add_all([gh_repo1, gh_repo2, gh_repo_inactive])
        db.flush()

        pub_key = "pub_g6seed001"
        branch = generate_branch_name(prefix="aegis/fix", publication_key=pub_key, incident_id=inc.id)
        pub = GitHubPublication(publication_key=pub_key, github_repository_id=gh_repo1.id, proposal_id=prop.id, patch_version_id=ver.id, validation_run_id=vrun.id, incident_id=inc.id, investigation_id=inv.id, status=PublicationStatus.PUBLISHED, base_branch="main", base_commit_sha=_BASE_SHA, branch_name=branch, patch_sha256=_DIFF_SHA, report_sha256=report_sha, validation_outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS.value, development_only_isolation=True, branch_created=True, commit_created=True, pr_created=True, published_commit_sha="d" * 40, pr_number=1, requested_by=analyst.id, is_test=True)
        db.add(pub)
        db.flush()

        pr = GitHubPullRequest(publication_id=pub.id, github_repository_id=gh_repo1.id, github_pr_id=70001, pr_number=1, title="[AEGIS] Seed PR", html_url="https://github.example.test/aegis-org/demo-shop/pull/1", head_branch=branch, head_sha="d" * 40, base_branch="main", base_sha=_BASE_SHA, state=PullRequestState.DRAFT, is_draft=True)
        db.add(pr)
        db.commit()

        tokens = {
            "no_token": {},
            "analyst": {"Authorization": f"Bearer {create_access_token(subject=str(analyst.id))}"},
            "analyst2": {"Authorization": f"Bearer {create_access_token(subject=str(analyst2.id))}"},
            "admin": {"Authorization": f"Bearer {create_access_token(subject=str(admin.id))}"},
            "p5_admin": {"Authorization": f"Bearer {create_access_token(subject=str(p5_admin.id))}"},
            "inactive": {"Authorization": f"Bearer {create_access_token(subject=str(inactive.id))}"},
            "ingestion_key": {"X-API-Key": "aegis_ing_fake_key_rejected_everywhere"},
        }

        return {
            "client": TestClient(app),
            "sf": sf,
            "transport": transport,
            "tokens": tokens,
            "inst_id": inst.id,
            "gh_repo1_id": gh_repo1.id,
            "gh_repo2_id": gh_repo2.id,
            "gh_repo_inactive_id": gh_repo_inactive.id,
            "vrun_id": vrun.id,
            "ver_id": ver.id,
            "pub_id": pub.id,
            "pr_id": pr.id,
            "report_sha": report_sha,
            "analyst_id": analyst.id,
            "admin_id": admin.id,
        }


# =====================================================================
# 1. PARAMETERIZED RBAC MATRIX (every endpoint x 5 identities)
# =====================================================================

_RBAC_CASES = [
    # (method, path_template, body_fn, analyst_allowed, admin_allowed)
    ("GET", "/api/v1/integrations/github/installations", None, True, True),
    ("POST", "/api/v1/integrations/github/installations", lambda _e: {"github_installation_id": 50099, "account_login": "org2"}, False, True),
    ("GET", "/api/v1/integrations/github/installations/{inst_id}", None, True, True),
    ("GET", "/api/v1/integrations/github/repositories", None, True, True),
    ("POST", "/api/v1/integrations/github/repositories", lambda e: {"installation_id": e["inst_id"], "github_repo_id": 60099, "owner": "aegis-org", "repo_name": "new-repo"}, False, True),
    ("GET", "/api/v1/integrations/github/repositories/{gh_repo1_id}", None, True, True),
    ("DELETE", "/api/v1/integrations/github/repositories/{gh_repo2_id}", None, False, True),
    ("GET", "/api/v1/integrations/github/publications", None, True, True),
    ("POST", "/api/v1/integrations/github/publications", lambda e: {"github_repository_id": e["gh_repo1_id"], "validation_run_id": e["vrun_id"]}, True, True),
    ("GET", "/api/v1/integrations/github/publications/{pub_id}", None, True, True),
    ("POST", "/api/v1/integrations/github/publications/{pub_id}/approve", lambda e: {"github_repo_id": 60001, "base_commit_sha": _BASE_SHA, "patch_version_id": e["ver_id"], "patch_sha256": _DIFF_SHA, "validation_run_id": e["vrun_id"], "report_sha256": e["report_sha"], "validation_outcome": "VERIFIED_WITH_WARNINGS", "dev_isolation_acknowledged": True, "reason": "ok"}, False, True),
    ("POST", "/api/v1/integrations/github/publications/{pub_id}/reject", lambda _e: {"reason": "no"}, False, True),
    ("POST", "/api/v1/integrations/github/publications/{pub_id}/revoke", lambda _e: {"reason": "revoke"}, False, True),
    ("POST", "/api/v1/integrations/github/publications/{pub_id}/cancel", lambda _e: {"reason": "cancel"}, True, True),
    ("GET", "/api/v1/integrations/github/pull-requests", None, True, True),
    ("GET", "/api/v1/integrations/github/pull-requests/{pr_id}", None, True, True),
]


@pytest.mark.parametrize("role", ["no_token", "analyst", "admin", "inactive", "ingestion_key"])
@pytest.mark.parametrize("method,path_tpl,body_fn,analyst_ok,admin_ok", _RBAC_CASES)
def test_rbac_matrix_all_endpoints(
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    method: str,
    path_tpl: str,
    body_fn: Any,
    analyst_ok: bool,
    admin_ok: bool,
) -> None:
    env = _make_env(monkeypatch)
    path = path_tpl.format(**env)
    payload = body_fn(env) if body_fn else None
    resp = env["client"].request(method, path, headers=env["tokens"][role], json=payload)

    if role in ("no_token", "inactive", "ingestion_key"):
        assert resp.status_code in (401, 403), f"{role} must be denied on {method} {path}, got {resp.status_code}"
    elif role == "analyst":
        if analyst_ok:
            assert resp.status_code not in (401, 403), f"analyst should pass RBAC on {method} {path}, got {resp.status_code}"
        else:
            assert resp.status_code == 403, f"analyst must get 403 on {method} {path}, got {resp.status_code}"
    elif role == "admin":
        assert admin_ok
        assert resp.status_code not in (401, 403), f"admin should pass RBAC on {method} {path}, got {resp.status_code}"


# =====================================================================
# 2. BUSINESS, SECURITY, SEPARATION OF DUTIES & POLICY TESTS
# =====================================================================


def test_cross_repository_access_and_inactive_repo_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _make_env(monkeypatch)
    # Validation run belongs to lrepo1 (gh_repo1), requesting on gh_repo2 -> 403
    r_cross = env["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env["tokens"]["analyst"],
        json={"github_repository_id": env["gh_repo2_id"], "validation_run_id": env["vrun_id"]},
    )
    assert r_cross.status_code == 403
    assert r_cross.json()["detail"] == "CROSS_REPOSITORY_ACCESS_DENIED"

    # Analyst cannot read deactivated repository -> 403
    r_inactive = env["client"].get(
        f"/api/v1/integrations/github/repositories/{env['gh_repo_inactive_id']}",
        headers=env["tokens"]["analyst"],
    )
    assert r_inactive.status_code == 403


def test_approval_verifies_exact_facts_separation_of_duties_and_warnings_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _make_env(monkeypatch, allow_warnings=True)
    # Create a new publication (as analyst)
    r_create = env["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env["tokens"]["analyst"],
        json={"github_repository_id": env["gh_repo1_id"], "validation_run_id": env["vrun_id"]},
    )
    assert r_create.status_code == 201
    pub = r_create.json()
    pub_id = pub["id"]
    bf = pub["bound_facts"]
    approve_base = {
        "github_repo_id": bf["github_repo_id"],
        "base_commit_sha": bf["base_commit_sha"],
        "patch_version_id": bf["patch_version_id"],
        "patch_sha256": bf["patch_sha256"],
        "validation_run_id": bf["validation_run_id"],
        "report_sha256": bf["report_sha256"],
        "validation_outcome": bf["validation_outcome"],
    }

    # 1. Tampered bound fact (patch_sha256 mismatch) -> 409 BOUND_FACT_MISMATCH
    r_tamper = env["client"].post(
        f"/api/v1/integrations/github/publications/{pub_id}/approve",
        headers=env["tokens"]["admin"],
        json={**approve_base, "patch_sha256": "9" * 64, "dev_isolation_acknowledged": True, "reason": "tamper"},
    )
    assert r_tamper.status_code == 409
    assert "BOUND_FACT_MISMATCH:patch_sha256" in r_tamper.json()["detail"]["reason_codes"]

    # 2. Missing dev_isolation_acknowledged for VERIFIED_WITH_WARNINGS -> 403
    r_noack = env["client"].post(
        f"/api/v1/integrations/github/publications/{pub_id}/approve",
        headers=env["tokens"]["admin"],
        json={**approve_base, "dev_isolation_acknowledged": False, "reason": "missing ack"},
    )
    assert r_noack.status_code == 403
    assert "DEV_ISOLATION_ACK_REQUIRED" in r_noack.json()["detail"]["reason_codes"]

    # 3. Separation of duties: Phase 5 reviewer (p5_admin) cannot approve Phase 7 -> 403
    r_p5 = env["client"].post(
        f"/api/v1/integrations/github/publications/{pub_id}/approve",
        headers=env["tokens"]["p5_admin"],
        json={**approve_base, "dev_isolation_acknowledged": True, "reason": "same p5 reviewer"},
    )
    assert r_p5.status_code == 403
    assert "APPROVER_CANNOT_BE_PHASE5_REVIEWER" in r_p5.json()["detail"]["reason_codes"]

    # 4. Valid separate admin approval with exact facts & dev ack -> 202 + job dispatched + audit
    valid_approve_body = {
        **approve_base,
        "dev_isolation_acknowledged": True,
        "reason": "Verified facts and acknowledged dev-only isolation",
    }
    r_ok = env["client"].post(
        f"/api/v1/integrations/github/publications/{pub_id}/approve",
        headers=env["tokens"]["admin"],
        json=valid_approve_body,
    )
    assert r_ok.status_code == 202
    data = r_ok.json()
    assert data["status"] == "APPROVED"
    assert data["authorization_active"] is True
    assert data["authorizations"][0]["expires_at"] is not None
    assert env["transport"].published_jobs == [pub_id]

    with env["sf"]() as db:
        audits = list(db.scalars(select(GitHubAuditEvent).where(GitHubAuditEvent.publication_id == pub_id)))
        assert {a.action for a in audits} >= {"publication_requested", "publication_approved"}


def test_self_approval_by_admin_requester_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _make_env(monkeypatch, allow_warnings=True)
    # Admin requests publication, then attempts to approve own publication -> 403
    r_create = env["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env["tokens"]["admin"],
        json={"github_repository_id": env["gh_repo1_id"], "validation_run_id": env["vrun_id"]},
    )
    assert r_create.status_code == 201
    pub = r_create.json()
    bf = pub["bound_facts"]
    r_self = env["client"].post(
        f"/api/v1/integrations/github/publications/{pub['id']}/approve",
        headers=env["tokens"]["admin"],
        json={
            "github_repo_id": bf["github_repo_id"],
            "base_commit_sha": bf["base_commit_sha"],
            "patch_version_id": bf["patch_version_id"],
            "patch_sha256": bf["patch_sha256"],
            "validation_run_id": bf["validation_run_id"],
            "report_sha256": bf["report_sha256"],
            "validation_outcome": bf["validation_outcome"],
            "dev_isolation_acknowledged": True,
            "reason": "self approve attempt",
        },
    )
    assert r_self.status_code == 403
    assert "APPROVER_CANNOT_BE_PUBLICATION_REQUESTER" in r_self.json()["detail"]["reason_codes"]


def test_expired_and_revoked_authorizations_reflected_and_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _make_env(monkeypatch, allow_warnings=True)
    r_create = env["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env["tokens"]["analyst"],
        json={"github_repository_id": env["gh_repo1_id"], "validation_run_id": env["vrun_id"]},
    )
    pub = r_create.json()
    pub_id = pub["id"]
    bf = pub["bound_facts"]
    env["client"].post(
        f"/api/v1/integrations/github/publications/{pub_id}/approve",
        headers=env["tokens"]["admin"],
        json={
            "github_repo_id": bf["github_repo_id"],
            "base_commit_sha": bf["base_commit_sha"],
            "patch_version_id": bf["patch_version_id"],
            "patch_sha256": bf["patch_sha256"],
            "validation_run_id": bf["validation_run_id"],
            "report_sha256": bf["report_sha256"],
            "validation_outcome": bf["validation_outcome"],
            "dev_isolation_acknowledged": True,
            "reason": "approve",
        },
    )

    # Simulate expiry
    with env["sf"]() as db:
        auth = db.scalar(select(GitHubPublicationAuthorization).where(GitHubPublicationAuthorization.publication_id == pub_id))
        assert auth is not None
        auth.expires_at = _NOW - timedelta(minutes=1)
        db.commit()

    r_exp = env["client"].get(f"/api/v1/integrations/github/publications/{pub_id}", headers=env["tokens"]["analyst"])
    assert r_exp.status_code == 200
    assert r_exp.json()["authorization_active"] is False
    assert "AUTHORIZATION_EXPIRED" in r_exp.json()["authorization_reasons"]

    # Revoke authorization via admin endpoint
    r_rev = env["client"].post(
        f"/api/v1/integrations/github/publications/{pub_id}/revoke",
        headers=env["tokens"]["admin"],
        json={"reason": "Revoking authorization"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["status"] == "REVOKED"
    assert r_rev.json()["authorization_active"] is False
    assert "AUTHORIZATION_REVOKED" in r_rev.json()["authorization_reasons"]


def test_duplicate_publication_request_rejected_409_and_cancel_ownership(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _make_env(monkeypatch, allow_warnings=True)
    r1 = env["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env["tokens"]["analyst"],
        json={"github_repository_id": env["gh_repo1_id"], "validation_run_id": env["vrun_id"]},
    )
    assert r1.status_code == 201
    pub_id = r1.json()["id"]

    # Duplicate active request -> 409
    r2 = env["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env["tokens"]["analyst"],
        json={"github_repository_id": env["gh_repo1_id"], "validation_run_id": env["vrun_id"]},
    )
    assert r2.status_code == 409

    # Analyst 2 cannot cancel Analyst 1's publication -> 403
    r_other = env["client"].post(
        f"/api/v1/integrations/github/publications/{pub_id}/cancel",
        headers=env["tokens"]["analyst2"],
        json={"reason": "not mine"},
    )
    assert r_other.status_code == 403

    # Analyst 1 cancels own publication -> 200
    r_own = env["client"].post(
        f"/api/v1/integrations/github/publications/{pub_id}/cancel",
        headers=env["tokens"]["analyst"],
        json={"reason": "cancelling my own"},
    )
    assert r_own.status_code == 200
    assert r_own.json()["status"] == "CANCELLED"


def test_pagination_boundaries_invalid_ids_no_input_echo_and_no_secret_leakage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _make_env(monkeypatch)
    # Pagination boundaries
    assert env["client"].get("/api/v1/integrations/github/publications?limit=0", headers=env["tokens"]["analyst"]).status_code == 422
    assert env["client"].get("/api/v1/integrations/github/publications?limit=201", headers=env["tokens"]["analyst"]).status_code == 422
    assert env["client"].get("/api/v1/integrations/github/publications?offset=-1", headers=env["tokens"]["analyst"]).status_code == 422
    r_page = env["client"].get("/api/v1/integrations/github/publications?limit=1&offset=0", headers=env["tokens"]["analyst"])
    assert r_page.status_code == 200
    assert r_page.json()["limit"] == 1

    # Invalid ID -> 404
    assert env["client"].get("/api/v1/integrations/github/publications/999999", headers=env["tokens"]["analyst"]).status_code == 404

    # Extra unknown field -> 422 and NO input echo of untrusted value
    sentinel = "UNTRUSTED_INPUT_SENTINEL_XYZ123"
    r_extra = env["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env["tokens"]["analyst"],
        json={"github_repository_id": env["gh_repo1_id"], "validation_run_id": env["vrun_id"], "evil": sentinel},
    )
    assert r_extra.status_code == 422
    assert sentinel not in r_extra.text

    # No secrets in API responses
    all_bodies = "\n".join(
        env["client"].get(p, headers=env["tokens"]["admin"]).text
        for p in (
            "/api/v1/integrations/github/installations",
            "/api/v1/integrations/github/repositories",
            "/api/v1/integrations/github/publications",
            "/api/v1/integrations/github/pull-requests",
        )
    )
    assert _SIGNING_KEY not in all_bodies
    assert _WEBHOOK_SECRET not in all_bodies
    assert "private_key" not in all_bodies.lower()


def test_rate_limit_and_daily_cap_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Per-minute rate limit (1 rpm)
    env_rl = _make_env(monkeypatch, rate_limit_rpm=1, daily_cap=20)
    r1 = env_rl["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env_rl["tokens"]["analyst"],
        json={"github_repository_id": env_rl["gh_repo1_id"], "validation_run_id": env_rl["vrun_id"]},
    )
    assert r1.status_code == 201
    r2 = env_rl["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env_rl["tokens"]["analyst"],
        json={"github_repository_id": env_rl["gh_repo1_id"], "validation_run_id": env_rl["vrun_id"]},
    )
    assert r2.status_code == 429
    assert "Retry-After" in r2.headers

    # 2. Daily cap (cap = 1, and analyst already has 1 seeded publication in last 24h)
    env_cap = _make_env(monkeypatch, rate_limit_rpm=100, daily_cap=1)
    r_cap = env_cap["client"].post(
        "/api/v1/integrations/github/publications",
        headers=env_cap["tokens"]["analyst"],
        json={"github_repository_id": env_cap["gh_repo1_id"], "validation_run_id": env_cap["vrun_id"]},
    )
    assert r_cap.status_code == 429
    assert "Daily publication request cap" in r_cap.json()["detail"]
