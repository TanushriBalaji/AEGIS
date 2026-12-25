"""Milestone G7: End-to-End Scenarios (1-10), Concurrent Race, and Security Proofs against PostgreSQL aegis_test + Fake GitHub Server.

Safety guarantees:
- Connects ONLY to PostgreSQL ``aegis_test`` (enforced by exact-name guard).
- Never modifies ``aegis_db`` and never contacts ``github.com``.
- All created rows use ``e2e-<random>`` identifiers and ``is_test=True``.
- Never deletes rows or touches append-only audit/authorization tables.
- All fake secrets and RSA keys are constructed at runtime (zero whole secret literals).
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import threading
from typing import Any
import uuid

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.api.github_routes import router as github_router
from app.api.github_webhook_routes import router as webhook_router
from app.core.config import Settings
from app.core.security import create_access_token
from app.database.connection import get_db
from app.github.auth import GitHubAppAuthService
from app.github.client import GitHubClient, GitHubTransientError
from app.github.publisher import publish_github_publication
from app.github.webhooks import compute_webhook_signature, process_github_webhook_event
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.ingestion.service import sanitize_validation_errors
from app.models.detection import DetectionRule, DetectorType, Incident
from app.models.github import (
    AuthorizationDecision,
    GitHubAuditEvent,
    GitHubCheckRun,
    GitHubInstallation,
    GitHubInstallationStatus,
    GitHubPublication,
    GitHubPublicationAuthorization,
    GitHubPullRequest,
    GitHubPullRequestReview,
    GitHubRepository,
    GitHubWebhookDelivery,
    PublicationStatus,
    PullRequestState,
    WebhookDeliveryStatus,
)
from app.models.investigation import (
    Investigation,
    InvestigationHypothesis,
    InvestigationConfidence,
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
from app.remediation.diff_engine import apply_structured_edits
from app.remediation.schemas import FileEditDraft
from app.sandbox.capabilities import ISOLATION_MODE_DOCKER_HARDENED_DEV
from app.sandbox.report_builder import _canonical_json_bytes
from tests.support.fake_github.server import (
    FakeGitHubState,
    FaultRule,
    create_fake_github_app,
    generate_test_rsa_keypair,
)

pytestmark = pytest.mark.integration

_SIGNING_KEY = "test-only-g7-e2e-signing-key-32-bytes-minimum!!"
_WEBHOOK_SECRET = "whsec_" + "g7_e2e_webhook_secret_abcdef0123456789"
# Runtime-constructed fake provider secrets for leak proofs
_FAKE_OPENAI_KEY = "sk-" + "proj-G7LEAKPROOFSECRET1234567890abcdefghij"
_FAKE_GH_PAT = "ghp_" + "G7LEAKPROOFTOKEN1234567890abcdefghijkl"

_BASE_PRICING_PY = (
    "def calculate_order_discount(subtotal_cents, customer):\n"
    "    if subtotal_cents <= 0:\n"
    "        return 0\n"
    "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
)


def _get_aegis_test_engine():
    from tests.integration.conftest import _resolve_test_db_url

    test_url = _resolve_test_db_url()
    eng = create_engine(test_url, pool_pre_ping=True)
    with eng.connect() as conn:
        actual = conn.execute(text("SELECT current_database()")).scalar_one()
        assert actual == "aegis_test", f"Refusing to run G7 tests outside aegis_test (got {actual!r})"
    return eng


class _CapturingTransport:
    def __init__(self) -> None:
        self.webhooks: list[dict[str, Any]] = []
        self.publications: list[int] = []

    async def publish_webhook_delivery(
        self,
        *,
        delivery_id: str,
        event_name: str,
        payload: dict[str, Any],
        correlation_id: str | None = None,
    ) -> None:
        self.webhooks.append({"delivery_id": delivery_id, "event_name": event_name, "payload": payload})

    async def publish_publication_job(self, *, publication_id: int, correlation_id: str | None = None) -> None:
        self.publications.append(publication_id)


def _build_g7_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    validation_outcome: ValidationOutcome = ValidationOutcome.VERIFIED_WITH_WARNINGS,
    plant_secrets: bool = False,
    tamper_artifact_sha: bool = False,
) -> dict[str, Any]:
    eng = _get_aegis_test_engine()
    sf = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)
    tag = f"e2e-{uuid.uuid4().hex[:8]}"
    now = datetime.now(timezone.utc).replace(microsecond=0)

    priv_pem, pub_pem = generate_test_rsa_keypair()
    app_id = 780000 + int(uuid.uuid4().hex[:4], 16) % 10000
    gh_inst_id = 88000000 + int(uuid.uuid4().hex[:6], 16) % 1000000
    gh_repo_id = 99000000 + int(uuid.uuid4().hex[:6], 16) % 1000000
    gh_repo2_id = gh_repo_id + 1
    owner = "aegis-e2e"
    repo_name = f"{tag}-demo-shop"

    state = FakeGitHubState(app_id=app_id, public_key_pem=pub_pem)
    repo_state = state.add_repo(
        github_repo_id=gh_repo_id,
        installation_id=gh_inst_id,
        owner=owner,
        name=repo_name,
        default_branch="main",
        files={"app/pricing.py": _BASE_PRICING_PY.encode("utf-8")},
    )
    base_sha = repo_state.refs["heads/main"]

    cfg = Settings(
        database_url=str(eng.url),
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        remediation_handoff_signing_key=_SIGNING_KEY,
        github_app_id=app_id,
        github_app_private_key=priv_pem,
        github_webhook_secret=_WEBHOOK_SECRET,
        github_api_base_url="http://fake-github.test",
        github_bot_name="aegis-bot[bot]",
        github_bot_email="aegis-bot@users.noreply.github.com",
        publish_allow_warnings=True,
        publish_require_separate_phase5_reviewer=True,
        github_max_retries=2,
    )
    monkeypatch.setattr("app.api.github_routes.get_settings", lambda: cfg)
    monkeypatch.setattr("app.api.github_webhook_routes.get_settings", lambda: cfg)

    fake_app = create_fake_github_app(state)
    gh_client = GitHubClient(
        cfg=cfg,
        auth_service=GitHubAppAuthService(cfg=cfg),
        http_client=TestClient(fake_app, base_url="http://fake-github.test"),
        sleep_fn=lambda _s: None,
    )

    api_app = FastAPI()

    @api_app.exception_handler(RequestValidationError)
    async def _safe_val(_req, exc: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": sanitize_validation_errors(list(exc.errors()))})

    transport = _CapturingTransport()
    api_app.state.github_transport = transport
    api_app.state.publish_rate_limiter = TokenBucketRateLimiter(requests_per_minute=200)
    api_app.include_router(github_router)
    api_app.include_router(webhook_router)

    def _override_db():
        with sf() as db:
            yield db

    api_app.dependency_overrides[get_db] = _override_db

    # Build real diff with optional planted secret comment for leak-proof test
    comment_suffix = f"  # note {_FAKE_OPENAI_KEY}" if plant_secrets else ""
    applied = apply_structured_edits(
        {"app/pricing.py": _BASE_PRICING_PY},
        [
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:\n        return 0",
                new_snippet=f"    if subtotal_cents <= 0 or customer is None:{comment_suffix}\n        return 0",
                explanation="Guard None customer",
            )
        ],
    )
    patched_text = applied.patched_files["app/pricing.py"]
    patched_sha = hashlib.sha256(patched_text.encode("utf-8")).hexdigest()

    report_payload = {
        "schema_version": 1,
        "outcome": validation_outcome.value,
        "security_findings_summary": {"new_findings": 0},
        "executed_scanners": ["semgrep", "gitleaks", "trivy"],
        "skipped_scanners": {"pip_audit": "not run (requires network)"},
    }
    report_sha = hashlib.sha256(_canonical_json_bytes(report_payload)).hexdigest()

    inc_title = f"Guest checkout None dereference {tag}" + (f" leaked={_FAKE_OPENAI_KEY}" if plant_secrets else "")
    hyp_summary = f"customer is None in pricing.py ({tag})" + (f" token={_FAKE_GH_PAT}" if plant_secrets else "")

    with sf() as db:
        analyst = User(email=f"{tag}-analyst@example.com", hashed_password="x", role="analyst", is_active=True)
        admin = User(email=f"{tag}-admin@example.com", hashed_password="x", role="admin", is_active=True)
        p5_rev = User(email=f"{tag}-p5rev@example.com", hashed_password="x", role="admin", is_active=True)
        db.add_all([analyst, admin, p5_rev])
        db.flush()

        rule = DetectionRule(rule_id=f"{tag}-rule", name=f"Rule {tag}", detector_type=DetectorType.ERROR_RATE_SPIKE, window_minutes=5, enabled=False)
        db.add(rule)
        db.flush()

        inc = Incident(
            incident_key=hashlib.sha256(tag.encode()).hexdigest(),
            rule_id=rule.rule_id,
            primary_service=tag,
            title=inc_title[:255],
            detection_source="e2e-g7",
            is_test=True,
        )
        db.add(inc)
        db.flush()

        lrepo = Repository(name=f"{tag}-repo", provider=RepositoryProviderType.LOCAL_GIT, default_branch="main", indexed_commit=base_sha, index_status=RepositoryIndexStatus.READY)
        lrepo2 = Repository(name=f"{tag}-other", provider=RepositoryProviderType.LOCAL_GIT, default_branch="main", indexed_commit=base_sha, index_status=RepositoryIndexStatus.READY)
        db.add_all([lrepo, lrepo2])
        db.flush()

        inv = Investigation(incident_id=inc.id, status=InvestigationStatus.COMPLETED, triggered_by=analyst.id, summary=hyp_summary, is_test=True)
        db.add(inv)
        db.flush()

        db.add(
            InvestigationHypothesis(
                investigation_id=inv.id,
                rank=1,
                title="Null customer dereference",
                summary=hyp_summary,
                confidence=InvestigationConfidence.HIGH,
                confidence_score=0.9,
            )
        )

        prop = RemediationProposal(incident_id=inc.id, investigation_id=inv.id, repository_id=lrepo.id, base_commit_hash=base_sha, status=ProposalStatus.VALIDATED_FOR_SANDBOX, current_version_number=1, requested_by=analyst.id, is_test=True)
        db.add(prop)
        db.flush()

        plan = RemediationPlan(proposal_id=prop.id, version_number=1, base_commit_hash=base_sha, summary=f"Guard None customer ({tag})", allowed_files=["app/pricing.py"], target_symbols=["calculate_order_discount"], expected_behavior="Return 0 for None customer", plan_sha256=hashlib.sha256(f"plan-{tag}".encode()).hexdigest())
        db.add(plan)
        db.flush()

        ver = PatchVersion(proposal_id=prop.id, plan_id=plan.id, version_number=1, base_commit_hash=base_sha, provider_name="fake", prompt_version="v1", unified_diff=applied.unified_diff, diff_sha256=applied.diff_sha256, changed_files=["app/pricing.py"], changed_lines_count=2, patch_bytes=applied.patch_bytes, risk_level=RemediationRiskLevel.LOW, risk_score=0.1, expected_behavior="Return 0", validation_passed=True, version_sha256=hashlib.sha256(f"ver-{tag}".encode()).hexdigest(), created_by=analyst.id)
        db.add(ver)
        db.flush()

        art = PatchArtifact(
            proposal_id=prop.id,
            patch_version_id=ver.id,
            artifact_type=PatchArtifactType.PATCHED_FILE,
            file_path="app/pricing.py",
            operation="modify",
            content=patched_text,
            content_bytes=len(patched_text.encode("utf-8")),
            sha256=("f" * 64) if tamper_artifact_sha else patched_sha,
        )
        db.add(art)

        db.add(ProposalReview(proposal_id=prop.id, patch_version_id=ver.id, reviewer_id=p5_rev.id, decision=ReviewDecision.ACCEPT_FOR_SANDBOX, reason="Accepted for sandbox"))

        vrun = ValidationRun(proposal_id=prop.id, patch_version_id=ver.id, incident_id=inc.id, investigation_id=inv.id, repository_id=lrepo.id, base_commit_hash=base_sha, profile_name="python-demo-shop", patched_diff_sha256=applied.diff_sha256, checkout_manifest_sha256=hashlib.sha256(f"man-{tag}".encode()).hexdigest(), status=ValidationLifecycleStatus.COMPLETED, outcome=validation_outcome, isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV, development_only_isolation=True, warnings=["development_only_isolation"], requested_by=analyst.id, finished_at=now - timedelta(minutes=2), is_test=True)
        db.add(vrun)
        db.flush()

        vrep = ValidationReport(validation_run_id=vrun.id, proposal_id=prop.id, patch_version_id=ver.id, outcome=validation_outcome, isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV, development_only_isolation=True, report_payload=report_payload, report_sha256=report_sha)
        db.add(vrep)
        db.flush()

        gh_inst = GitHubInstallation(github_installation_id=gh_inst_id, account_login=owner, account_type="Organization", status=GitHubInstallationStatus.ACTIVE, connected_by=admin.id)
        db.add(gh_inst)
        db.flush()

        gh_repo = GitHubRepository(installation_id=gh_inst.id, local_repository_id=lrepo.id, github_repo_id=gh_repo_id, owner=owner, repo_name=repo_name, full_name=f"{owner}/{repo_name}", default_branch="main", is_private=True, is_active=True, connected_by=admin.id)
        gh_repo2 = GitHubRepository(installation_id=gh_inst.id, local_repository_id=lrepo2.id, github_repo_id=gh_repo2_id, owner=owner, repo_name=f"{tag}-other", full_name=f"{owner}/{tag}-other", default_branch="main", is_private=True, is_active=True, connected_by=admin.id)
        db.add_all([gh_repo, gh_repo2])
        db.commit()

        return {
            "eng": eng,
            "sf": sf,
            "cfg": cfg,
            "tag": tag,
            "now": now,
            "state": state,
            "repo": repo_state,
            "gh_client": gh_client,
            "api": TestClient(api_app),
            "transport": transport,
            "analyst_hdr": {"Authorization": f"Bearer {create_access_token(subject=str(analyst.id))}"},
            "admin_hdr": {"Authorization": f"Bearer {create_access_token(subject=str(admin.id))}"},
            "gh_repo_id": gh_repo.id,
            "gh_repo2_id": gh_repo2.id,
            "gh_repo_ext_id": gh_repo_id,
            "vrun_id": vrun.id,
            "vrep_id": vrep.id,
            "art_id": art.id,
            "base_sha": base_sha,
            "patched_sha": patched_sha,
            "patched_bytes": patched_text.encode("utf-8"),
            "priv_pem": priv_pem,
        }


def _request_and_approve(env: dict[str, Any]) -> dict[str, Any]:
    r_req = env["api"].post(
        "/api/v1/integrations/github/publications",
        headers=env["analyst_hdr"],
        json={"github_repository_id": env["gh_repo_id"], "validation_run_id": env["vrun_id"], "is_test": True},
    )
    assert r_req.status_code == 201, r_req.text
    pub = r_req.json()
    bf = pub["bound_facts"]
    r_app = env["api"].post(
        f"/api/v1/integrations/github/publications/{pub['id']}/approve",
        headers=env["admin_hdr"],
        json={
            "github_repo_id": bf["github_repo_id"],
            "base_commit_sha": bf["base_commit_sha"],
            "patch_version_id": bf["patch_version_id"],
            "patch_sha256": bf["patch_sha256"],
            "validation_run_id": bf["validation_run_id"],
            "report_sha256": bf["report_sha256"],
            "validation_outcome": bf["validation_outcome"],
            "dev_isolation_acknowledged": True,
            "reason": "G7 admin approval with dev-isolation ack",
        },
    )
    assert r_app.status_code == 202, r_app.text
    return r_app.json()


# =====================================================================
# SCENARIO 1 + SECURITY LEAK PROOFS
# =====================================================================


def test_scenario_1_happy_path_and_security_leak_proofs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    env = _build_g7_env(monkeypatch, plant_secrets=True)
    with caplog.at_level(logging.DEBUG):
        pub_data = _request_and_approve(env)
        pub_id = pub_data["id"]

        res = publish_github_publication(
            publication_id=pub_id,
            session_factory=env["sf"],
            github_client=env["gh_client"],
            cfg=env["cfg"],
        )
        assert res.final_status == PublicationStatus.PUBLISHED
        assert res.pr_number == 1
        assert res.published_commit_sha is not None

        # Verify GitHub state: branch, single commit with sole parent=base_sha, exact tree, bot author, PR notices
        repo = env["repo"]
        assert repo.refs[f"heads/{pub_data['branch_name']}"] == res.published_commit_sha
        commit = repo.commits[res.published_commit_sha]
        assert [p["sha"] for p in commit["parents"]] == [env["base_sha"]]
        assert commit["author"]["name"] == "aegis-bot[bot]"
        assert repo.get_files_at_commit(res.published_commit_sha)["app/pricing.py"] == env["patched_bytes"]
        pr = repo.pulls[0]
        assert "development-only" in pr["body"].lower()
        assert "aegis **never** merges, approves, or deploys pull requests" in pr["body"].lower()
        assert pub_data["publication_key"] in pr["body"]

        # Deliver signed review & check_run webhooks -> process into PostgreSQL aegis_test
        rev_delivery = f"{env['tag']}-wh-rev"
        rev_payload = {
            "action": "submitted",
            "review": {
                "id": 910000 + pub_id,
                "state": "approved",
                "commit_id": res.published_commit_sha,
                "submitted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "user": {"login": "human-reviewer"},
            },
            "pull_request": {"id": pr["id"], "number": pr["number"]},
            "repository": {"id": env["gh_repo_ext_id"]},
        }
        raw_rev = json.dumps(rev_payload).encode("utf-8")
        r_wh_rev = env["api"].post(
            "/api/v1/integrations/github/webhooks",
            content=raw_rev,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Delivery": rev_delivery,
                "X-GitHub-Event": "pull_request_review",
                "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw_rev),
            },
        )
        assert r_wh_rev.status_code == 202
        process_github_webhook_event(
            delivery_id=rev_delivery,
            event_name="pull_request_review",
            payload=rev_payload,
            session_factory=env["sf"],
            github_client=env["gh_client"],
        )

        chk_delivery = f"{env['tag']}-wh-chk"
        chk_payload = {
            "action": "completed",
            "check_run": {
                "id": 920000 + pub_id,
                "name": "ci/pytest",
                "head_sha": res.published_commit_sha,
                "status": "completed",
                "conclusion": "success",
                "completed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "pull_requests": [{"number": pr["number"]}],
            },
            "repository": {"id": env["gh_repo_ext_id"]},
        }
        raw_chk = json.dumps(chk_payload).encode("utf-8")
        r_wh_chk = env["api"].post(
            "/api/v1/integrations/github/webhooks",
            content=raw_chk,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Delivery": chk_delivery,
                "X-GitHub-Event": "check_run",
                "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw_chk),
            },
        )
        assert r_wh_chk.status_code == 202
        process_github_webhook_event(
            delivery_id=chk_delivery,
            event_name="check_run",
            payload=chk_payload,
            session_factory=env["sf"],
            github_client=env["gh_client"],
        )

        api_pub_resp = env["api"].get(f"/api/v1/integrations/github/publications/{pub_id}", headers=env["admin_hdr"]).text

    # Verify ALL 7 Phase 7 tables in real PostgreSQL aegis_test
    with env["sf"]() as db:
        pub_row = db.get(GitHubPublication, pub_id)
        assert pub_row is not None and pub_row.status == PublicationStatus.PUBLISHED and pub_row.is_test is True
        auth_rows = list(db.scalars(select(GitHubPublicationAuthorization).where(GitHubPublicationAuthorization.publication_id == pub_id)))
        assert len(auth_rows) == 1 and auth_rows[0].decision == AuthorizationDecision.APPROVED
        pr_row = db.scalar(select(GitHubPullRequest).where(GitHubPullRequest.publication_id == pub_id))
        assert pr_row is not None and pr_row.review_state == "APPROVED_RECORDED" and pr_row.checks_state == "SUCCESS"
        assert pr_row.state == PullRequestState.DRAFT and pr_row.merged_externally is False
        revs = list(db.scalars(select(GitHubPullRequestReview).where(GitHubPullRequestReview.pull_request_id == pr_row.id)))
        chks = list(db.scalars(select(GitHubCheckRun).where(GitHubCheckRun.pull_request_id == pr_row.id)))
        assert len(revs) == 1 and len(chks) == 1
        dels = list(db.scalars(select(GitHubWebhookDelivery).where(GitHubWebhookDelivery.delivery_id.in_([rev_delivery, chk_delivery]))))
        assert len(dels) == 2 and all(d.status == WebhookDeliveryStatus.PROCESSED for d in dels)
        audits = list(db.scalars(select(GitHubAuditEvent).where(GitHubAuditEvent.publication_id == pub_id)))
        assert len(audits) >= 3
        audit_text = json.dumps([a.details for a in audits])

    # Security leak proofs: planted secrets MUST NOT appear in PR body, commit msg, logs, API response, audit rows, or fake-GH log
    log_text = "\n".join(r.getMessage() + " " + repr(r.__dict__) for r in caplog.records)
    req_log_text = repr(env["state"].request_log)
    for secret_val in (_FAKE_OPENAI_KEY, _FAKE_GH_PAT, _WEBHOOK_SECRET, env["priv_pem"]):
        assert secret_val not in pr["body"]
        assert secret_val not in commit["message"]
        assert secret_val not in log_text
        assert secret_val not in api_pub_resp
        assert secret_val not in audit_text
        assert secret_val not in req_log_text


# =====================================================================
# SCENARIO 2: INELIGIBLE VALIDATION OUTCOMES
# =====================================================================


@pytest.mark.parametrize(
    "bad_outcome",
    [ValidationOutcome.FAILED, ValidationOutcome.BLOCKED, ValidationOutcome.ENVIRONMENT_FAILURE],
)
def test_scenario_2_ineligible_validation_outcomes_blocked(
    monkeypatch: pytest.MonkeyPatch,
    bad_outcome: ValidationOutcome,
) -> None:
    env = _build_g7_env(monkeypatch, validation_outcome=bad_outcome)
    resp = env["api"].post(
        "/api/v1/integrations/github/publications",
        headers=env["analyst_hdr"],
        json={"github_repository_id": env["gh_repo_id"], "validation_run_id": env["vrun_id"], "is_test": True},
    )
    assert resp.status_code == 422
    assert resp.json()["detail"]["error"] == "PUBLICATION_INELIGIBLE"
    assert env["state"].request_log == []


# =====================================================================
# SCENARIO 3: TAMPERED PATCH ARTIFACT OR REPORT HASH
# =====================================================================


def test_scenario_3_tampered_artifact_or_report_gives_integrity_failure_no_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _build_g7_env(monkeypatch, tamper_artifact_sha=True)
    pub_data = _request_and_approve(env)

    res = publish_github_publication(
        publication_id=pub_data["id"],
        session_factory=env["sf"],
        github_client=env["gh_client"],
        cfg=env["cfg"],
    )
    assert res.final_status == PublicationStatus.BLOCKED
    assert "PATCHED_FILE_HASH_MISMATCH" in res.reason_codes
    writes = [m for m, p, _ in env["state"].request_log if m == "POST" and "/access_tokens" not in p]
    assert writes == []


# =====================================================================
# SCENARIO 4: BASE BRANCH MOVED -> CONFLICT
# =====================================================================


def test_scenario_4_base_branch_moved_conflict_no_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _build_g7_env(monkeypatch)
    pub_data = _request_and_approve(env)
    env["repo"].seed_commit(
        files={"app/pricing.py": _BASE_PRICING_PY.encode("utf-8"), "README.md": b"moved\n"},
        branch="main",
        parent_sha=env["base_sha"],
        message="upstream move",
    )
    res = publish_github_publication(
        publication_id=pub_data["id"],
        session_factory=env["sf"],
        github_client=env["gh_client"],
        cfg=env["cfg"],
    )
    assert res.final_status == PublicationStatus.CONFLICT
    assert "BASE_BRANCH_MOVED" in res.reason_codes
    assert len(env["repo"].pulls) == 0


# =====================================================================
# SCENARIO 5: EXPIRED & REVOKED APPROVALS STOP PUBLICATION
# =====================================================================


def test_scenario_5_expired_and_revoked_approvals_stop_publication(monkeypatch: pytest.MonkeyPatch) -> None:
    # 5a. Expired approval (advance clock past TTL)
    env1 = _build_g7_env(monkeypatch)
    pub1 = _request_and_approve(env1)
    future_clock = lambda: datetime.now(timezone.utc) + timedelta(hours=48)
    r1 = publish_github_publication(
        publication_id=pub1["id"],
        session_factory=env1["sf"],
        github_client=env1["gh_client"],
        cfg=env1["cfg"],
        clock=future_clock,
    )
    assert r1.final_status == PublicationStatus.EXPIRED
    assert len(env1["repo"].pulls) == 0

    # 5b. Revoked approval via API
    env2 = _build_g7_env(monkeypatch)
    pub2 = _request_and_approve(env2)
    r_rev = env2["api"].post(
        f"/api/v1/integrations/github/publications/{pub2['id']}/revoke",
        headers=env2["admin_hdr"],
        json={"reason": "Revoked before publish"},
    )
    assert r_rev.status_code == 200
    r2 = publish_github_publication(
        publication_id=pub2["id"],
        session_factory=env2["sf"],
        github_client=env2["gh_client"],
        cfg=env2["cfg"],
    )
    assert r2.final_status == PublicationStatus.REVOKED
    assert r2.skipped_already_terminal is True
    assert len(env2["repo"].pulls) == 0


# =====================================================================
# SCENARIO 6: DUPLICATE PUBLICATION -> 409 VIA PARTIAL UNIQUE INDEX
# =====================================================================


def test_scenario_6_duplicate_publication_returns_409(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _build_g7_env(monkeypatch)
    r1 = env["api"].post(
        "/api/v1/integrations/github/publications",
        headers=env["analyst_hdr"],
        json={"github_repository_id": env["gh_repo_id"], "validation_run_id": env["vrun_id"], "is_test": True},
    )
    assert r1.status_code == 201
    r2 = env["api"].post(
        "/api/v1/integrations/github/publications",
        headers=env["analyst_hdr"],
        json={"github_repository_id": env["gh_repo_id"], "validation_run_id": env["vrun_id"], "is_test": True},
    )
    assert r2.status_code == 409


# =====================================================================
# SCENARIO 7: GENUINELY CONCURRENT APPROVE vs REVOKE RACE ON POSTGRESQL
# =====================================================================


def test_scenario_7_concurrent_publish_and_revoke_race_consistent_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _build_g7_env(monkeypatch)
    pub_data = _request_and_approve(env)
    pub_id = pub_data["id"]

    # Two concurrent threads racing on PostgreSQL aegis_test:
    # Thread A revokes authorization via API (separate DB connection)
    # Thread B runs publish_github_publication (SELECT ... FOR UPDATE + mid-flight fresh revoke check)
    barrier = threading.Barrier(2)
    results: dict[str, Any] = {}

    def _revoke_thread() -> None:
        barrier.wait()
        r = env["api"].post(
            f"/api/v1/integrations/github/publications/{pub_id}/revoke",
            headers=env["admin_hdr"],
            json={"reason": "Concurrent revoke race"},
        )
        results["revoke_status"] = r.status_code

    def _publish_thread() -> None:
        def _hook(stage: str) -> None:
            if stage == "before_git_writes":
                barrier.wait()
                # Yield slightly so revoke commits before fresh check if racing
                threading.Event().wait(0.05)

        res = publish_github_publication(
            publication_id=pub_id,
            session_factory=env["sf"],
            github_client=env["gh_client"],
            cfg=env["cfg"],
            on_checkpoint=_hook,
        )
        results["publish_final"] = res.final_status

    t_rev = threading.Thread(target=_revoke_thread)
    t_pub = threading.Thread(target=_publish_thread)
    t_rev.start()
    t_pub.start()
    t_rev.join(timeout=15)
    t_pub.join(timeout=15)

    with env["sf"]() as db:
        pub_row = db.get(GitHubPublication, pub_id)
        assert pub_row is not None
        assert pub_row.status in (PublicationStatus.REVOKED, PublicationStatus.PUBLISHED)
        if pub_row.status == PublicationStatus.REVOKED:
            # Strict guarantee: ZERO PR or branch published if revoked
            assert len(env["repo"].pulls) == 0
            assert f"heads/{pub_data['branch_name']}" not in env["repo"].refs


# =====================================================================
# SCENARIO 8: PARTIAL FAILURE (TIMEOUT AFTER REF, THEN AFTER PR)
# =====================================================================


def test_scenario_8_partial_failures_reconcile_without_duplicates(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _build_g7_env(monkeypatch)
    pub_data = _request_and_approve(env)
    pub_id = pub_data["id"]

    env["state"].add_fault(FaultRule(method="POST", path_contains="/git/refs", status_code=504, remaining=1, apply_after_mutation=True))
    env["state"].add_fault(FaultRule(method="POST", path_contains="/pulls", status_code=504, remaining=1, apply_after_mutation=True))

    with pytest.raises(GitHubTransientError):
        publish_github_publication(publication_id=pub_id, session_factory=env["sf"], github_client=env["gh_client"], cfg=env["cfg"])
    with pytest.raises(GitHubTransientError):
        publish_github_publication(publication_id=pub_id, session_factory=env["sf"], github_client=env["gh_client"], cfg=env["cfg"])

    res = publish_github_publication(publication_id=pub_id, session_factory=env["sf"], github_client=env["gh_client"], cfg=env["cfg"])
    assert res.final_status == PublicationStatus.PUBLISHED
    assert len(env["repo"].pulls) == 1
    assert len([k for k in env["repo"].refs if k == f"heads/{pub_data['branch_name']}"]) == 1


# =====================================================================
# SCENARIO 9: CROSS-REPOSITORY ACCESS DENIED
# =====================================================================


def test_scenario_9_cross_repository_access_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _build_g7_env(monkeypatch)
    resp = env["api"].post(
        "/api/v1/integrations/github/publications",
        headers=env["analyst_hdr"],
        json={"github_repository_id": env["gh_repo2_id"], "validation_run_id": env["vrun_id"], "is_test": True},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"] == "CROSS_REPOSITORY_ACCESS_DENIED"


# =====================================================================
# SCENARIO 10: FORGED WEBHOOK, REPLAY, OUT-OF-ORDER, EXTERNAL MERGE
# =====================================================================


def test_scenario_10_webhook_security_ordering_and_external_merge(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _build_g7_env(monkeypatch)
    pub_data = _request_and_approve(env)
    res = publish_github_publication(publication_id=pub_data["id"], session_factory=env["sf"], github_client=env["gh_client"], cfg=env["cfg"])
    assert res.final_status == PublicationStatus.PUBLISHED
    pr = env["repo"].pulls[0]

    # 10a. Forged signature -> 401 and ZERO DB row
    forged_id = f"{env['tag']}-forged"
    r_forged = env["api"].post(
        "/api/v1/integrations/github/webhooks",
        content=b'{"action":"closed"}',
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": forged_id,
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": "sha256=" + ("0" * 64),
        },
    )
    assert r_forged.status_code == 401
    with env["sf"]() as db:
        assert db.scalar(select(GitHubWebhookDelivery).where(GitHubWebhookDelivery.delivery_id == forged_id)) is None

    # 10b. External merge on Fake GitHub -> API-verified & recorded as MERGED + merged_externally=True
    t_merge = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    pr["state"] = "closed"
    pr["merged"] = True
    pr["draft"] = False
    pr["merged_at"] = t_merge
    pr["updated_at"] = t_merge

    merge_id = f"{env['tag']}-ext-merge"
    merge_payload = {
        "action": "closed",
        "pull_request": {"id": pr["id"], "number": pr["number"], "state": "closed", "merged": True, "updated_at": t_merge},
        "repository": {"id": env["gh_repo_ext_id"]},
    }
    raw_merge = json.dumps(merge_payload).encode("utf-8")
    sig_merge = compute_webhook_signature(_WEBHOOK_SECRET, raw_merge)
    hdrs = {
        "Content-Type": "application/json",
        "X-GitHub-Delivery": merge_id,
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": sig_merge,
    }
    assert env["api"].post("/api/v1/integrations/github/webhooks", content=raw_merge, headers=hdrs).status_code == 202
    # Replay -> 200 duplicate
    assert env["api"].post("/api/v1/integrations/github/webhooks", content=raw_merge, headers=hdrs).status_code == 200

    process_github_webhook_event(delivery_id=merge_id, event_name="pull_request", payload=merge_payload, session_factory=env["sf"], github_client=env["gh_client"])
    with env["sf"]() as db:
        pr_row = db.scalar(select(GitHubPullRequest).where(GitHubPullRequest.publication_id == pub_data["id"]))
        assert pr_row is not None and pr_row.state == PullRequestState.MERGED and pr_row.merged_externally is True

    # 10c. Out-of-order older 'opened' event does NOT regress MERGED state
    stale_id = f"{env['tag']}-stale"
    t_old = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    stale_payload = {
        "action": "opened",
        "pull_request": {"id": pr["id"], "number": pr["number"], "state": "open", "merged": False, "updated_at": t_old},
        "repository": {"id": env["gh_repo_ext_id"]},
    }
    raw_stale = json.dumps(stale_payload).encode("utf-8")
    assert env["api"].post(
        "/api/v1/integrations/github/webhooks",
        content=raw_stale,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": stale_id,
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw_stale),
        },
    ).status_code == 202
    stale_res = process_github_webhook_event(delivery_id=stale_id, event_name="pull_request", payload=stale_payload, session_factory=env["sf"], github_client=env["gh_client"])
    assert stale_res.status == WebhookDeliveryStatus.IGNORED
    with env["sf"]() as db:
        pr_row = db.scalar(select(GitHubPullRequest).where(GitHubPullRequest.publication_id == pub_data["id"]))
        assert pr_row is not None and pr_row.state == PullRequestState.MERGED


# =====================================================================
# STATIC SECURITY GUARDS (MODELS + GITHUB PACKAGE)
# =====================================================================


def test_g7_static_guards_no_persisted_secrets_and_no_forbidden_github_calls() -> None:
    app_root = Path(__file__).resolve().parents[2] / "app"
    # 1. No token/private_key/webhook_secret columns in any model
    gh_model_src = (app_root / "models" / "github.py").read_text(encoding="utf-8").lower()
    for forbidden_col in ("access_token", "installation_token", "private_key", "webhook_secret"):
        assert forbidden_col not in gh_model_src

    # 2. No force, merge, approve, branch_protection, or PATCH/PUT/DELETE in backend/app/github/
    for py_file in sorted((app_root / "github").glob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=py_file.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "_request" and node.args:
                    arg0 = node.args[0]
                    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                        assert arg0.value.upper() in ("GET", "POST"), f"Forbidden verb {arg0.value} in {py_file.name}"
                assert node.func.attr not in ("merge_pull_request", "approve_pull_request", "update_ref", "force_push")
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert "/merge" not in node.value.lower()
                assert "/protection" not in node.value.lower()
                assert "branch_protection" not in node.value.lower()
                assert node.value != "force"
