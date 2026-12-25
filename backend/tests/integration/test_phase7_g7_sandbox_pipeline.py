"""Milestone G7 Real-Sandbox End-to-End Pipeline Test (Phase 1-7 on demo-shop + aegis_test + Fake GitHub Server).

Runs inside ``sandbox-worker`` (marker ``sandbox``):
  demo-shop incident -> investigation -> proposal -> accept ->
  REAL Phase 6 Docker sandbox validation (run_validation_pipeline) ->
  publication request -> admin approval with dev-isolation ack ->
  publish_github_publication -> Fake GitHub PR -> webhook sync ->
  verified against PostgreSQL ``aegis_test`` rows AND zero leftover containers/volumes.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.github.auth import GitHubAppAuthService
from app.github.branch_policy import generate_branch_name
from app.github.client import GitHubClient
from app.github.publisher import publish_github_publication
from app.github.webhooks import process_github_webhook_event
from app.investigation.git_runner import RestrictedGitRunner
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
    GitHubWebhookDelivery,
    PublicationStatus,
    PullRequestState,
    WebhookDeliveryStatus,
)
from app.models.investigation import (
    Investigation,
    InvestigationConfidence,
    InvestigationHypothesis,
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
    ValidationOutcome,
    ValidationReport,
)
from app.remediation.diff_engine import apply_structured_edits
from app.remediation.schemas import FileEditDraft
from app.sandbox.container_runtime import SandboxContainerRuntime
from app.sandbox.orchestrator import run_validation_pipeline
from app.sandbox.persistence import create_validation_run
from tests.support.fake_github.server import (
    FakeGitHubState,
    create_fake_github_app,
    generate_test_rsa_keypair,
)

pytestmark = pytest.mark.sandbox

_SIGNING_KEY = "test-only-g7-sandbox-signing-key-32-bytes-min!!"
_REPRO_TEST = (
    "from app.pricing import calculate_order_discount\n\n"
    "def test_guest_customer_discount_returns_zero():\n"
    "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
)


def test_g7_real_sandbox_to_github_pr_and_webhook_sync_on_demo_shop() -> None:
    from tests.integration.conftest import _resolve_test_db_url

    eng = create_engine(_resolve_test_db_url(), pool_pre_ping=True)
    with eng.connect() as conn:
        assert conn.execute(text("SELECT current_database()")).scalar_one() == "aegis_test"

    sf = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)
    tag = f"e2e-{uuid.uuid4().hex[:8]}"
    now = datetime.now(timezone.utc).replace(microsecond=0)

    repo_root = Path("/repos/demo-shop")
    base_sha = RestrictedGitRunner().rev_parse_head("demo-shop")
    base_pricing_src = (repo_root / "app" / "pricing.py").read_text(encoding="utf-8")

    applied = apply_structured_edits(
        {"app/pricing.py": base_pricing_src},
        [
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:\n        return 0",
                new_snippet="    if subtotal_cents <= 0 or customer is None:\n        return 0",
                explanation="Guard None customer in demo-shop pricing",
            )
        ],
    )
    patched_text = applied.patched_files["app/pricing.py"]
    patched_sha = hashlib.sha256(patched_text.encode("utf-8")).hexdigest()
    test_sha = hashlib.sha256(_REPRO_TEST.encode("utf-8")).hexdigest()

    priv_pem, pub_pem = generate_test_rsa_keypair()
    app_id = 790001
    gh_inst_id = 89000000 + int(uuid.uuid4().hex[:6], 16) % 1000000
    gh_repo_id = 99500000 + int(uuid.uuid4().hex[:6], 16) % 1000000
    owner = "aegis-e2e"
    repo_name = f"{tag}-demo-shop"

    state = FakeGitHubState(app_id=app_id, public_key_pem=pub_pem)
    repo_state = state.add_repo(
        github_repo_id=gh_repo_id,
        installation_id=gh_inst_id,
        owner=owner,
        name=repo_name,
        default_branch="main",
        files={"app/pricing.py": base_pricing_src.encode("utf-8")},
        base_commit_sha=base_sha,
    )

    cfg = Settings(
        database_url=str(eng.url),
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        remediation_handoff_signing_key=_SIGNING_KEY,
        github_app_id=app_id,
        github_app_private_key=priv_pem,
        github_api_base_url="http://fake-github.test",
        github_bot_name="aegis-bot[bot]",
        github_bot_email="aegis-bot@users.noreply.github.com",
        publish_allow_warnings=True,
    )
    gh_client = GitHubClient(
        cfg=cfg,
        auth_service=GitHubAppAuthService(cfg=cfg),
        http_client=TestClient(create_fake_github_app(state), base_url="http://fake-github.test"),
        sleep_fn=lambda _s: None,
    )

    with sf() as db:
        analyst = User(email=f"{tag}-sb-analyst@example.com", hashed_password="x", role="analyst", is_active=True)
        p5_admin = User(email=f"{tag}-sb-p5@example.com", hashed_password="x", role="admin", is_active=True)
        p7_admin = User(email=f"{tag}-sb-p7@example.com", hashed_password="x", role="admin", is_active=True)
        db.add_all([analyst, p5_admin, p7_admin])
        db.flush()

        rule = DetectionRule(rule_id=f"{tag}-sb-rule", name=f"Rule {tag}", detector_type=DetectorType.ERROR_RATE_SPIKE, window_minutes=5, enabled=False)
        db.add(rule)
        db.flush()

        inc = Incident(incident_key=hashlib.sha256(f"sb-{tag}".encode()).hexdigest(), rule_id=rule.rule_id, primary_service=tag, title=f"Demo-shop None customer ({tag})", detection_source="e2e-g7-sandbox", is_test=True)
        db.add(inc)
        db.flush()

        lrepo = Repository(name="demo-shop", provider=RepositoryProviderType.LOCAL_GIT, default_branch="main", indexed_commit=base_sha, index_status=RepositoryIndexStatus.READY)
        existing_demo = db.scalar(select(Repository).where(Repository.name == "demo-shop"))
        if existing_demo is not None:
            lrepo = existing_demo
        else:
            db.add(lrepo)
            db.flush()

        inv = Investigation(incident_id=inc.id, status=InvestigationStatus.COMPLETED, triggered_by=analyst.id, summary="None customer in pricing.py", is_test=True)
        db.add(inv)
        db.flush()
        db.add(InvestigationHypothesis(investigation_id=inv.id, rank=1, title="Null customer", summary="pricing.py dereferences None", confidence=InvestigationConfidence.HIGH, confidence_score=0.9))

        prop = RemediationProposal(incident_id=inc.id, investigation_id=inv.id, repository_id=lrepo.id, base_commit_hash=base_sha, status=ProposalStatus.VALIDATED_FOR_SANDBOX, current_version_number=1, requested_by=analyst.id, is_test=True)
        db.add(prop)
        db.flush()

        plan = RemediationPlan(proposal_id=prop.id, version_number=1, base_commit_hash=base_sha, summary="Guard None customer", allowed_files=["app/pricing.py"], target_symbols=["calculate_order_discount"], expected_behavior="Return 0", plan_sha256=hashlib.sha256(f"p-{tag}".encode()).hexdigest())
        db.add(plan)
        db.flush()

        ver = PatchVersion(proposal_id=prop.id, plan_id=plan.id, version_number=1, base_commit_hash=base_sha, provider_name="fake", prompt_version="v1", unified_diff=applied.unified_diff, diff_sha256=applied.diff_sha256, changed_files=["app/pricing.py"], changed_lines_count=2, patch_bytes=applied.patch_bytes, risk_level=RemediationRiskLevel.LOW, risk_score=0.1, expected_behavior="Return 0", validation_passed=True, version_sha256=hashlib.sha256(f"v-{tag}".encode()).hexdigest(), created_by=analyst.id)
        db.add(ver)
        db.flush()

        db.add(PatchArtifact(proposal_id=prop.id, patch_version_id=ver.id, artifact_type=PatchArtifactType.PATCHED_FILE, file_path="app/pricing.py", operation="modify", content=patched_text, content_bytes=len(patched_text.encode("utf-8")), sha256=patched_sha))
        db.add(RegressionTestArtifact(proposal_id=prop.id, patch_version_id=ver.id, test_id="t1", file_path="tests/test_guest_discount.py", framework="pytest", defect_description="AttributeError on None", expected_result="AttributeError", why_reproduces="Passes None customer", code=_REPRO_TEST, structural_valid=True, sha256=test_sha))
        db.add(ProposalReview(proposal_id=prop.id, patch_version_id=ver.id, reviewer_id=p5_admin.id, decision=ReviewDecision.ACCEPT_FOR_SANDBOX, reason="Accept for sandbox"))
        db.commit()

        vrun = create_validation_run(
            db,
            proposal_id=prop.id,
            patch_version_id=ver.id,
            incident_id=inc.id,
            investigation_id=inv.id,
            repository_id=lrepo.id,
            base_commit_hash=base_sha,
            requested_by=analyst.id,
            profile_name="python-demo-shop",
            is_test=True,
        )
        db.commit()
        vrun_id = vrun.id
        prop_id, ver_id, inc_id, inv_id = prop.id, ver.id, inc.id, inv.id
        analyst_id, p7_admin_id = analyst.id, p7_admin.id

    # REAL Phase 6 Docker sandbox validation on demo-shop!
    runtime = SandboxContainerRuntime()
    val_res = run_validation_pipeline(
        validation_run_id=vrun_id,
        session_factory=sf,
        runtime=runtime,
        cfg=cfg,
    )
    assert val_res.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS

    # Create publication + admin approval with dev-isolation ack -> publish via Fake GitHub
    with sf() as db:
        vrep = db.scalar(select(ValidationReport).where(ValidationReport.validation_run_id == vrun_id))
        assert vrep is not None
        gh_inst = GitHubInstallation(github_installation_id=gh_inst_id, account_login=owner, account_type="Organization", status=GitHubInstallationStatus.ACTIVE, connected_by=p7_admin_id)
        db.add(gh_inst)
        db.flush()
        gh_repo = GitHubRepository(installation_id=gh_inst.id, local_repository_id=None, github_repo_id=gh_repo_id, owner=owner, repo_name=repo_name, full_name=f"{owner}/{repo_name}", default_branch="main", is_private=True, is_active=True, connected_by=p7_admin_id)
        db.add(gh_repo)
        db.flush()

        pub_key = f"pub_{uuid.uuid4().hex[:10]}"
        branch_name = generate_branch_name(prefix="aegis/fix", publication_key=pub_key, incident_id=inc_id)
        pub = GitHubPublication(publication_key=pub_key, github_repository_id=gh_repo.id, proposal_id=prop_id, patch_version_id=ver_id, validation_run_id=vrun_id, incident_id=inc_id, investigation_id=inv_id, status=PublicationStatus.APPROVED, base_branch="main", base_commit_sha=base_sha, branch_name=branch_name, patch_sha256=applied.diff_sha256, report_sha256=vrep.report_sha256, validation_outcome=val_res.outcome.value, development_only_isolation=True, requested_by=analyst_id, is_test=True)
        db.add(pub)
        db.flush()

        db.add(
            GitHubPublicationAuthorization(
                publication_id=pub.id,
                decision=AuthorizationDecision.APPROVED,
                actor_user_id=p7_admin_id,
                github_repo_id=gh_repo_id,
                base_commit_sha=base_sha,
                patch_version_id=ver_id,
                patch_sha256=applied.diff_sha256,
                validation_run_id=vrun_id,
                report_sha256=vrep.report_sha256,
                validation_outcome=val_res.outcome.value,
                dev_isolation_acknowledged=True,
                reason="Real sandbox validated; admin approved with dev-isolation ack",
                created_at=now,
            )
        )
        db.commit()
        pub_id = pub.id

    pub_res = publish_github_publication(
        publication_id=pub_id,
        session_factory=sf,
        github_client=gh_client,
        cfg=cfg,
    )
    assert pub_res.final_status == PublicationStatus.PUBLISHED
    assert pub_res.pr_number == 1
    assert repo_state.get_files_at_commit(pub_res.published_commit_sha)["app/pricing.py"] == patched_text.encode("utf-8")

    # Sync webhook delivery into aegis_test
    deliv_id = f"{tag}-sb-wh"
    with sf() as db:
        db.add(GitHubWebhookDelivery(delivery_id=deliv_id, event_name="check_run", payload_sha256="0" * 64, payload_bytes=64, status=WebhookDeliveryStatus.RECEIVED))
        db.commit()

    wh_res = process_github_webhook_event(
        delivery_id=deliv_id,
        event_name="check_run",
        payload={
            "action": "completed",
            "check_run": {"id": 950000 + pub_id, "name": "ci", "head_sha": pub_res.published_commit_sha, "status": "completed", "conclusion": "success"},
            "repository": {"id": gh_repo_id},
        },
        session_factory=sf,
        github_client=gh_client,
    )
    assert wh_res.status == WebhookDeliveryStatus.PROCESSED

    with sf() as db:
        pr_row = db.scalar(select(GitHubPullRequest).where(GitHubPullRequest.publication_id == pub_id))
        assert pr_row is not None and pr_row.checks_state == "SUCCESS" and pr_row.state == PullRequestState.DRAFT
        assert db.scalar(select(GitHubAuditEvent).where(GitHubAuditEvent.publication_id == pub_id)) is not None

    # Confirm zero leftover sandbox containers or volumes
    containers, volumes = runtime.list_aegis_sandbox_resources()
    assert containers == []
    assert volumes == []
