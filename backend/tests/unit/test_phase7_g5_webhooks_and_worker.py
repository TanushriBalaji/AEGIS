"""Milestone G5 unit tests: GitHub webhooks, github-worker, PR/review/check/installation sync, security & static guards."""

from __future__ import annotations

import ast
import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.github_webhook_routes import router as webhook_router
from app.core.config import Settings
from app.database.base import Base
from app.database.connection import get_db
from app.github.auth import GitHubAppAuthService
from app.github.branch_policy import generate_branch_name
from app.github.client import GitHubClient
from app.github.webhooks import (
    compute_webhook_signature,
    process_github_webhook_event,
    verify_webhook_signature,
)
from app.messaging.github_topology import GitHubTopology
from app.models.detection import DetectionRule, DetectorType, Incident
from app.models.github import (
    GitHubCheckRun,
    GitHubInstallation,
    GitHubInstallationStatus,
    GitHubPublication,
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
    InvestigationStatus,
    Repository,
    RepositoryIndexStatus,
    RepositoryProviderType,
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
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationRun,
)
from app.sandbox.capabilities import ISOLATION_MODE_DOCKER_HARDENED_DEV
from app.workers.github_worker import handle_github_message
from tests.support.fake_github.server import (
    FakeGitHubState,
    create_fake_github_app,
    generate_test_rsa_keypair,
)

# Runtime-constructed webhook secret (never a real or whole provider-key literal)
_WEBHOOK_SECRET = "whsec_" + "g5_unit_test_secret_9876543210abcdef"
_APP_ID = 777005
_GH_INST_ID = 888005
_GH_REPO_ID = 999005
_OWNER = "aegis-org"
_REPO = "demo-shop"
_BASE_SHA = "a" * 40
_HEAD_SHA = "b" * 40
_FIXED_NOW = datetime.now(timezone.utc).replace(microsecond=0)


def _clock() -> datetime:
    return _FIXED_NOW


class _StubTransport:
    def __init__(self, *, fail_publish: bool = False) -> None:
        self.topology = GitHubTopology(retry_tiers_seconds=(5, 30, 120))
        self.fail_publish = fail_publish
        self.published: list[dict[str, Any]] = []
        self.retries: list[dict[str, Any]] = []
        self.dlq: list[dict[str, Any]] = []

    async def publish_webhook_delivery(
        self,
        *,
        delivery_id: str,
        event_name: str,
        payload: dict[str, Any],
        correlation_id: str | None = None,
    ) -> None:
        if self.fail_publish:
            raise ConnectionError("RabbitMQ unavailable")
        self.published.append(
            {
                "delivery_id": delivery_id,
                "event_name": event_name,
                "payload": payload,
                "correlation_id": correlation_id,
            }
        )

    async def publish_retry(
        self,
        *,
        body: bytes,
        retry_count: int,
        tier_seconds: int,
        error_class: str,
        correlation_id: str | None = None,
    ) -> None:
        self.retries.append(
            {
                "body": body,
                "retry_count": retry_count,
                "tier_seconds": tier_seconds,
                "error_class": error_class,
                "correlation_id": correlation_id,
            }
        )

    async def publish_dead_letter(
        self,
        *,
        body: bytes,
        error_class: str,
        retry_count: int,
        correlation_id: str | None = None,
    ) -> None:
        self.dlq.append(
            {
                "body": body,
                "error_class": error_class,
                "retry_count": retry_count,
                "correlation_id": correlation_id,
            }
        )


class _FakeIncomingMessage:
    def __init__(
        self,
        body: bytes,
        *,
        headers: dict[str, Any] | None = None,
        correlation_id: str | None = "corr-g5",
    ) -> None:
        self.body = body
        self.headers = headers or {}
        self.correlation_id = correlation_id
        self.acked = False

    async def ack(self) -> None:
        self.acked = True


def _make_session_factory() -> sessionmaker[Session]:
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    return sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)


def _make_webhook_test_client(
    monkeypatch: pytest.MonkeyPatch,
    *,
    sf: sessionmaker[Session] | None = None,
    transport: _StubTransport | None = None,
    max_body_bytes: int = 1_048_576,
    webhook_secret: str | None = _WEBHOOK_SECRET,
    fail_db: bool = False,
) -> tuple[TestClient, sessionmaker[Session], _StubTransport]:
    session_factory = sf or _make_session_factory()
    stub_transport = transport if transport is not None else _StubTransport()

    test_cfg = Settings(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        github_webhook_secret=webhook_secret,
        github_webhook_max_body_bytes=max_body_bytes,
    )
    monkeypatch.setattr("app.api.github_webhook_routes.get_settings", lambda: test_cfg)

    app = FastAPI()
    app.state.github_transport = stub_transport
    app.include_router(webhook_router)

    def _override_db():
        if fail_db:
            class _BrokenSession:
                def add(self, _obj: Any) -> None:
                    pass

                def flush(self) -> None:
                    raise OperationalError("SELECT 1", {}, Exception("db down"))

                def rollback(self) -> None:
                    pass

                def commit(self) -> None:
                    pass

            yield _BrokenSession()
            return
        with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), session_factory, stub_transport


def _seed_pr_and_fake_github() -> dict[str, Any]:
    sf = _make_session_factory()
    priv_pem, pub_pem = generate_test_rsa_keypair()
    state = FakeGitHubState(app_id=_APP_ID, public_key_pem=pub_pem)
    repo_state = state.add_repo(
        github_repo_id=_GH_REPO_ID,
        installation_id=_GH_INST_ID,
        owner=_OWNER,
        name=_REPO,
        default_branch="main",
        files={"app/pricing.py": b"print(1)\n"},
        base_commit_sha=_BASE_SHA,
    )
    pub_key = "pub_g5sync001"
    branch_name = generate_branch_name(prefix="aegis/fix", publication_key=pub_key, incident_id=1)
    repo_state.seed_commit(
        files={"app/pricing.py": b"print(2)\n"},
        branch=branch_name,
        commit_sha=_HEAD_SHA,
        parent_sha=_BASE_SHA,
    )
    repo_state.pulls.append(
        {
            "id": 200001,
            "number": 7,
            "state": "open",
            "draft": True,
            "merged": False,
            "title": "[AEGIS] Guarded remediation",
            "body": "body",
            "html_url": f"https://github.example.test/{_OWNER}/{_REPO}/pull/7",
            "head": {"ref": branch_name, "sha": _HEAD_SHA},
            "base": {"ref": "main", "sha": _BASE_SHA},
            "updated_at": _FIXED_NOW.isoformat().replace("+00:00", "Z"),
        }
    )

    cfg = Settings(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        github_app_id=_APP_ID,
        github_app_private_key=priv_pem,
        github_api_base_url="http://fake-github.test",
    )
    fake_app = create_fake_github_app(state)
    gh_client = GitHubClient(
        cfg=cfg,
        auth_service=GitHubAppAuthService(cfg=cfg),
        http_client=TestClient(fake_app, base_url="http://fake-github.test"),
        sleep_fn=lambda _s: None,
    )

    with sf() as db:
        u = User(email="analyst@example.com", hashed_password="x", role="analyst", is_active=True)
        db.add(u)
        db.flush()
        rule = DetectionRule(rule_id="r-g5", name="R", detector_type=DetectorType.ERROR_RATE_SPIKE, window_minutes=5)
        db.add(rule)
        db.flush()
        inc = Incident(incident_key="9" * 64, rule_id="r-g5", primary_service="demo-shop", title="Bug", detection_source="err", is_test=True)
        db.add(inc)
        db.flush()
        lrepo = Repository(name=_REPO, provider=RepositoryProviderType.LOCAL_GIT, default_branch="main", indexed_commit=_BASE_SHA, index_status=RepositoryIndexStatus.READY)
        db.add(lrepo)
        db.flush()
        inv = Investigation(incident_id=inc.id, status=InvestigationStatus.COMPLETED, triggered_by=u.id, is_test=True)
        db.add(inv)
        db.flush()
        prop = RemediationProposal(incident_id=inc.id, investigation_id=inv.id, repository_id=lrepo.id, base_commit_hash=_BASE_SHA, status=ProposalStatus.VALIDATED_FOR_SANDBOX, current_version_number=1, requested_by=u.id, is_test=True)
        db.add(prop)
        db.flush()
        plan = RemediationPlan(proposal_id=prop.id, version_number=1, base_commit_hash=_BASE_SHA, summary="s", allowed_files=["app/pricing.py"], target_symbols=[], expected_behavior="ok", plan_sha256="2" * 64)
        db.add(plan)
        db.flush()
        ver = PatchVersion(proposal_id=prop.id, plan_id=plan.id, version_number=1, base_commit_hash=_BASE_SHA, provider_name="fake", prompt_version="v1", unified_diff="--- a/x\n+++ b/x\n", diff_sha256="3" * 64, changed_files=["app/pricing.py"], changed_lines_count=1, patch_bytes=16, risk_level=RemediationRiskLevel.LOW, risk_score=0.1, expected_behavior="ok", validation_passed=True, version_sha256="4" * 64, created_by=u.id)
        db.add(ver)
        db.flush()
        vrun = ValidationRun(proposal_id=prop.id, patch_version_id=ver.id, incident_id=inc.id, investigation_id=inv.id, repository_id=lrepo.id, base_commit_hash=_BASE_SHA, profile_name="python-standard", patched_diff_sha256="3" * 64, status=ValidationLifecycleStatus.COMPLETED, outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS, isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV, development_only_isolation=True, requested_by=u.id, is_test=True)
        db.add(vrun)
        db.flush()
        gh_inst = GitHubInstallation(github_installation_id=_GH_INST_ID, account_login=_OWNER, account_type="Organization", status=GitHubInstallationStatus.ACTIVE)
        db.add(gh_inst)
        db.flush()
        gh_repo = GitHubRepository(installation_id=gh_inst.id, local_repository_id=lrepo.id, github_repo_id=_GH_REPO_ID, owner=_OWNER, repo_name=_REPO, full_name=f"{_OWNER}/{_REPO}", default_branch="main", is_private=True, is_active=True)
        db.add(gh_repo)
        db.flush()
        pub = GitHubPublication(publication_key=pub_key, github_repository_id=gh_repo.id, incident_id=inc.id, investigation_id=inv.id, proposal_id=prop.id, patch_version_id=ver.id, validation_run_id=vrun.id, status=PublicationStatus.PUBLISHED, base_branch="main", base_commit_sha=_BASE_SHA, branch_name=branch_name, patch_sha256="3" * 64, report_sha256="5" * 64, validation_outcome="VERIFIED_WITH_WARNINGS", development_only_isolation=True, branch_created=True, commit_created=True, pr_created=True, published_commit_sha=_HEAD_SHA, pr_number=7, requested_by=u.id, is_test=True)
        db.add(pub)
        db.flush()
        pr = GitHubPullRequest(
            publication_id=pub.id,
            github_repository_id=gh_repo.id,
            github_pr_id=200001,
            pr_number=7,
            title="[AEGIS] Guarded remediation",
            html_url=f"https://github.example.test/{_OWNER}/{_REPO}/pull/7",
            head_branch=branch_name,
            head_sha=_HEAD_SHA,
            base_branch="main",
            base_sha=_BASE_SHA,
            state=PullRequestState.DRAFT,
            is_draft=True,
            github_updated_at=_FIXED_NOW,
        )
        db.add(pr)
        db.commit()
        return {
            "sf": sf,
            "state": state,
            "repo": repo_state,
            "client": gh_client,
            "gh_inst_id": gh_inst.id,
            "gh_repo_id": gh_repo.id,
            "pr_id": pr.id,
        }


def _seed_delivery(sf: sessionmaker[Session], delivery_id: str, event_name: str) -> None:
    with sf() as db:
        db.add(
            GitHubWebhookDelivery(
                delivery_id=delivery_id,
                event_name=event_name,
                payload_sha256="0" * 64,
                payload_bytes=128,
                status=WebhookDeliveryStatus.RECEIVED,
            )
        )
        db.commit()


# --- 1..9: Webhook Endpoint Validation & Delivery Acceptance Tests ---


def test_1_valid_webhook_accepted_persisted_and_published(monkeypatch: pytest.MonkeyPatch) -> None:
    client, sf, transport = _make_webhook_test_client(monkeypatch)
    raw = json.dumps({"action": "opened", "installation": {"id": _GH_INST_ID}}).encode("utf-8")
    sig = compute_webhook_signature(_WEBHOOK_SECRET, raw)

    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": "deliv-valid-1",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": sig,
        },
    )
    assert resp.status_code == 202
    assert resp.json()["status"] == "accepted"
    assert len(transport.published) == 1
    assert transport.published[0]["delivery_id"] == "deliv-valid-1"

    with sf() as db:
        row = db.scalar(select(GitHubWebhookDelivery).where(GitHubWebhookDelivery.delivery_id == "deliv-valid-1"))
        assert row is not None
        assert row.status == WebhookDeliveryStatus.RECEIVED
        assert row.payload_bytes == len(raw)


def test_2_missing_signature_rejected_401(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, transport = _make_webhook_test_client(monkeypatch)
    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=b'{"action":"opened"}',
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": "deliv-nosig-1",
            "X-GitHub-Event": "pull_request",
        },
    )
    assert resp.status_code == 401
    assert transport.published == []


def test_3_invalid_signature_rejected_401_before_json_parse(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, transport = _make_webhook_test_client(monkeypatch)
    # Malformed JSON must still return 401 (proving signature is checked BEFORE json.loads)
    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=b"{not-valid-json",
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": "deliv-badsig-1",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": "sha256=" + ("0" * 64),
        },
    )
    assert resp.status_code == 401
    assert transport.published == []


def test_4_forged_signature_with_wrong_secret_rejected_401(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, transport = _make_webhook_test_client(monkeypatch)
    raw = b'{"action":"closed"}'
    forged_sig = compute_webhook_signature("wrong-secret-forged", raw)
    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": "deliv-forged-1",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": forged_sig,
        },
    )
    assert resp.status_code == 401
    assert transport.published == []


def test_5_missing_delivery_id_rejected_400(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, _ = _make_webhook_test_client(monkeypatch)
    raw = b'{"action":"opened"}'
    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw),
        },
    )
    assert resp.status_code == 400


def test_6_missing_event_header_rejected_400(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, _ = _make_webhook_test_client(monkeypatch)
    raw = b'{"action":"opened"}'
    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": "deliv-noev-1",
            "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw),
        },
    )
    assert resp.status_code == 400


def test_7_oversized_body_rejected_413(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, transport = _make_webhook_test_client(monkeypatch, max_body_bytes=4096)
    big_raw = b'{"pad":"' + (b"x" * 5000) + b'"}'
    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=big_raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": "deliv-big-1",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, big_raw),
        },
    )
    assert resp.status_code == 413
    assert transport.published == []


def test_8_duplicate_delivery_returns_200_without_reprocessing(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, transport = _make_webhook_test_client(monkeypatch)
    raw = b'{"action":"synchronize"}'
    headers = {
        "Content-Type": "application/json",
        "X-GitHub-Delivery": "deliv-dup-1",
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw),
    }
    first = client.post("/api/v1/integrations/github/webhooks", content=raw, headers=headers)
    second = client.post("/api/v1/integrations/github/webhooks", content=raw, headers=headers)
    assert first.status_code == 202
    assert second.status_code == 200
    assert second.json()["status"] == "duplicate"
    assert len(transport.published) == 1


def test_9_invalid_content_type_rejected_415(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _, _ = _make_webhook_test_client(monkeypatch)
    raw = b"payload=%7B%7D"
    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=raw,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-GitHub-Delivery": "deliv-ct-1",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw),
        },
    )
    assert resp.status_code == 415


# --- 10..14: Event Ordering & Synchronization Tests ---


def test_10_out_of_order_events_do_not_overwrite_newer_state() -> None:
    env = _seed_pr_and_fake_github()
    _seed_delivery(env["sf"], "deliv-stale-pr", "pull_request")
    older_ts = (_FIXED_NOW - timedelta(minutes=15)).isoformat().replace("+00:00", "Z")
    res = process_github_webhook_event(
        delivery_id="deliv-stale-pr",
        event_name="pull_request",
        payload={
            "action": "edited",
            "pull_request": {
                "id": 200001,
                "number": 7,
                "state": "open",
                "draft": False,
                "title": "STALE TITLE",
                "updated_at": older_ts,
            },
            "repository": {"id": _GH_REPO_ID},
        },
        session_factory=env["sf"],
        github_client=env["client"],
        clock=_clock,
    )
    assert res.status == WebhookDeliveryStatus.IGNORED
    assert res.detail == "stale_pull_request_event"
    with env["sf"]() as db:
        pr = db.get(GitHubPullRequest, env["pr_id"])
        assert pr is not None
        assert pr.state == PullRequestState.DRAFT
        assert pr.title == "[AEGIS] Guarded remediation"


def test_11_pull_request_sync_re_verifies_closed_and_merged_via_github_api() -> None:
    env = _seed_pr_and_fake_github()
    newer_ts = (_FIXED_NOW + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

    # Case A: Webhook claims merged=True, but Fake GitHub API still says state=open, merged=False -> API wins!
    _seed_delivery(env["sf"], "deliv-spoof-merge", "pull_request")
    process_github_webhook_event(
        delivery_id="deliv-spoof-merge",
        event_name="pull_request",
        payload={
            "action": "closed",
            "pull_request": {
                "id": 200001,
                "number": 7,
                "state": "closed",
                "merged": True,
                "updated_at": newer_ts,
            },
            "repository": {"id": _GH_REPO_ID},
        },
        session_factory=env["sf"],
        github_client=env["client"],
        clock=_clock,
    )
    with env["sf"]() as db:
        pr = db.get(GitHubPullRequest, env["pr_id"])
        assert pr is not None
        assert pr.state == PullRequestState.DRAFT
        assert pr.merged_externally is False

    # Case B: Fake GitHub API confirms external merge -> state=MERGED, merged_externally=True
    env["repo"].pulls[0]["state"] = "closed"
    env["repo"].pulls[0]["merged"] = True
    env["repo"].pulls[0]["draft"] = False
    env["repo"].pulls[0]["merged_at"] = newer_ts
    env["repo"].pulls[0]["updated_at"] = newer_ts

    _seed_delivery(env["sf"], "deliv-real-merge", "pull_request")
    res = process_github_webhook_event(
        delivery_id="deliv-real-merge",
        event_name="pull_request",
        payload={
            "action": "closed",
            "pull_request": {
                "id": 200001,
                "number": 7,
                "state": "closed",
                "merged": True,
                "updated_at": newer_ts,
            },
            "repository": {"id": _GH_REPO_ID},
        },
        session_factory=env["sf"],
        github_client=env["client"],
        clock=_clock,
    )
    assert res.status == WebhookDeliveryStatus.PROCESSED
    with env["sf"]() as db:
        pr = db.get(GitHubPullRequest, env["pr_id"])
        assert pr is not None
        assert pr.state == PullRequestState.MERGED
        assert pr.merged_externally is True
        assert pr.merged_at is not None


def test_12_review_synchronization_never_infers_all_requirements_satisfied() -> None:
    env = _seed_pr_and_fake_github()
    _seed_delivery(env["sf"], "deliv-rev-1", "pull_request_review")
    process_github_webhook_event(
        delivery_id="deliv-rev-1",
        event_name="pull_request_review",
        payload={
            "action": "submitted",
            "review": {
                "id": 9001,
                "state": "approved",
                "commit_id": _HEAD_SHA,
                "submitted_at": _FIXED_NOW.isoformat().replace("+00:00", "Z"),
                "user": {"login": "reviewer-a"},
            },
            "pull_request": {"id": 200001, "number": 7},
            "repository": {"id": _GH_REPO_ID},
        },
        session_factory=env["sf"],
        clock=_clock,
    )
    with env["sf"]() as db:
        pr = db.get(GitHubPullRequest, env["pr_id"])
        assert pr is not None
        assert pr.review_state == "APPROVED_RECORDED"
        assert pr.state == PullRequestState.DRAFT  # never auto-merged or promoted

    # Second reviewer requests changes -> CHANGES_REQUESTED takes precedence
    _seed_delivery(env["sf"], "deliv-rev-2", "pull_request_review")
    process_github_webhook_event(
        delivery_id="deliv-rev-2",
        event_name="pull_request_review",
        payload={
            "action": "submitted",
            "review": {
                "id": 9002,
                "state": "changes_requested",
                "commit_id": _HEAD_SHA,
                "submitted_at": (_FIXED_NOW + timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "user": {"login": "reviewer-b"},
            },
            "pull_request": {"id": 200001, "number": 7},
            "repository": {"id": _GH_REPO_ID},
        },
        session_factory=env["sf"],
        clock=_clock,
    )
    with env["sf"]() as db:
        pr = db.get(GitHubPullRequest, env["pr_id"])
        assert pr is not None
        assert pr.review_state == "CHANGES_REQUESTED"
        reviews = list(db.scalars(select(GitHubPullRequestReview)))
        assert len(reviews) == 2


def test_13_check_run_synchronization_and_stale_regression_guard() -> None:
    env = _seed_pr_and_fake_github()
    _seed_delivery(env["sf"], "deliv-chk-1", "check_run")
    process_github_webhook_event(
        delivery_id="deliv-chk-1",
        event_name="check_run",
        payload={
            "action": "completed",
            "check_run": {
                "id": 5001,
                "name": "pytest-ci",
                "head_sha": _HEAD_SHA,
                "status": "completed",
                "conclusion": "success",
                "completed_at": _FIXED_NOW.isoformat().replace("+00:00", "Z"),
                "pull_requests": [{"number": 7}],
            },
            "repository": {"id": _GH_REPO_ID},
        },
        session_factory=env["sf"],
        clock=_clock,
    )
    with env["sf"]() as db:
        pr = db.get(GitHubPullRequest, env["pr_id"])
        assert pr is not None
        assert pr.checks_state == "SUCCESS"

    # Out-of-order 'in_progress' for already completed check_run must be ignored
    _seed_delivery(env["sf"], "deliv-chk-stale", "check_run")
    res = process_github_webhook_event(
        delivery_id="deliv-chk-stale",
        event_name="check_run",
        payload={
            "action": "created",
            "check_run": {
                "id": 5001,
                "name": "pytest-ci",
                "head_sha": _HEAD_SHA,
                "status": "in_progress",
                "conclusion": None,
                "pull_requests": [{"number": 7}],
            },
            "repository": {"id": _GH_REPO_ID},
        },
        session_factory=env["sf"],
        clock=_clock,
    )
    assert res.status == WebhookDeliveryStatus.IGNORED
    with env["sf"]() as db:
        chk = db.scalar(select(GitHubCheckRun).where(GitHubCheckRun.github_check_run_id == 5001))
        assert chk is not None
        assert chk.status == "completed"


def test_14_installation_revocation_and_repo_removal() -> None:
    env = _seed_pr_and_fake_github()
    _seed_delivery(env["sf"], "deliv-inst-del", "installation")
    res = process_github_webhook_event(
        delivery_id="deliv-inst-del",
        event_name="installation",
        payload={
            "action": "deleted",
            "installation": {"id": _GH_INST_ID},
        },
        session_factory=env["sf"],
        clock=_clock,
    )
    assert res.status == WebhookDeliveryStatus.PROCESSED
    with env["sf"]() as db:
        inst = db.get(GitHubInstallation, env["gh_inst_id"])
        repo = db.get(GitHubRepository, env["gh_repo_id"])
        assert inst is not None and inst.status == GitHubInstallationStatus.REVOKED
        assert repo is not None and repo.is_active is False


# --- 15..18: Worker Crash/Redelivery, Poison/DLQ, RabbitMQ & DB Unavailability ---


def test_15_worker_crash_retry_and_idempotent_redelivery() -> None:
    env = _seed_pr_and_fake_github()
    transport = _StubTransport()
    _seed_delivery(env["sf"], "deliv-worker-1", "check_run")
    msg_body = json.dumps(
        {
            "job_type": "webhook",
            "delivery_id": "deliv-worker-1",
            "event_name": "check_run",
            "payload": {
                "action": "completed",
                "check_run": {
                    "id": 7001,
                    "name": "lint",
                    "head_sha": _HEAD_SHA,
                    "status": "completed",
                    "conclusion": "success",
                },
                "repository": {"id": _GH_REPO_ID},
            },
        }
    ).encode("utf-8")

    # First delivery processes and acks after commit
    msg1 = _FakeIncomingMessage(msg_body)
    r1 = asyncio.run(
        handle_github_message(msg1, transport=transport, session_factory=env["sf"], github_client=env["client"])
    )
    assert r1 == "acked"
    assert msg1.acked is True

    # Simulated worker crash after commit / before ack -> redelivery is idempotent noop
    msg2 = _FakeIncomingMessage(msg_body)
    r2 = asyncio.run(
        handle_github_message(msg2, transport=transport, session_factory=env["sf"], github_client=env["client"])
    )
    assert r2 == "noop"
    assert msg2.acked is True


def test_16_poison_message_and_retry_exhaustion_go_to_dlq() -> None:
    env = _seed_pr_and_fake_github()
    transport = _StubTransport()

    # Poison malformed JSON -> straight to DLQ
    bad_msg = _FakeIncomingMessage(b"{malformed-json")
    r_bad = asyncio.run(handle_github_message(bad_msg, transport=transport, session_factory=env["sf"]))
    assert r_bad == "dlq"
    assert bad_msg.acked is True
    assert len(transport.dlq) == 1

    # Missing delivery row -> retry tier 0, then at retry_count=3 -> DLQ
    missing_body = json.dumps(
        {"job_type": "webhook", "delivery_id": "does-not-exist", "event_name": "check_run", "payload": {}}
    ).encode("utf-8")
    m_retry = _FakeIncomingMessage(missing_body, headers={"x-retry-count": 0})
    r_ret = asyncio.run(handle_github_message(m_retry, transport=transport, session_factory=env["sf"]))
    assert r_ret == "retried"
    assert len(transport.retries) == 1
    assert transport.retries[0]["tier_seconds"] == 5

    m_exhaust = _FakeIncomingMessage(missing_body, headers={"x-retry-count": 3})
    r_dlq = asyncio.run(handle_github_message(m_exhaust, transport=transport, session_factory=env["sf"]))
    assert r_dlq == "dlq"
    assert len(transport.dlq) == 2


def test_17_rabbitmq_unavailable_returns_503_and_rolls_back_for_safe_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sf = _make_session_factory()
    transport = _StubTransport(fail_publish=True)
    client, _, _ = _make_webhook_test_client(monkeypatch, sf=sf, transport=transport)
    raw = b'{"action":"opened"}'
    headers = {
        "Content-Type": "application/json",
        "X-GitHub-Delivery": "deliv-rmq-down-1",
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw),
    }

    r_down = client.post("/api/v1/integrations/github/webhooks", content=raw, headers=headers)
    assert r_down.status_code == 503
    # Row must NOT be committed so redelivery succeeds once RabbitMQ recovers
    with sf() as db:
        assert db.scalar(select(GitHubWebhookDelivery).where(GitHubWebhookDelivery.delivery_id == "deliv-rmq-down-1")) is None

    # RabbitMQ recovers -> exact same delivery_id now accepted (202)
    transport.fail_publish = False
    r_ok = client.post("/api/v1/integrations/github/webhooks", content=raw, headers=headers)
    assert r_ok.status_code == 202
    assert len(transport.published) == 1


def test_18_database_unavailable_returns_503_with_zero_publish(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _StubTransport()
    client, _, _ = _make_webhook_test_client(monkeypatch, transport=transport, fail_db=True)
    raw = b'{"action":"opened"}'
    resp = client.post(
        "/api/v1/integrations/github/webhooks",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-GitHub-Delivery": "deliv-db-down-1",
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": compute_webhook_signature(_WEBHOOK_SECRET, raw),
        },
    )
    assert resp.status_code == 503
    assert transport.published == []


# --- 19..20: No Log Leakage & Static Webhook Security Guards ---


def test_19_no_payload_or_secret_leakage_in_logs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sentinel_body_secret = "SENSITIVE_WEBHOOK_BODY_TOKEN_" + "9988776655"
    client, _, _ = _make_webhook_test_client(monkeypatch)
    raw = json.dumps({"action": "opened", "secret_field": sentinel_body_secret}).encode("utf-8")
    valid_sig = compute_webhook_signature(_WEBHOOK_SECRET, raw)

    with caplog.at_level(logging.DEBUG):
        client.post(
            "/api/v1/integrations/github/webhooks",
            content=raw,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Delivery": "deliv-log-1",
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": "sha256=" + ("f" * 64),
            },
        )
        client.post(
            "/api/v1/integrations/github/webhooks",
            content=raw,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Delivery": "deliv-log-2",
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": valid_sig,
            },
        )

    combined = "\n".join(rec.getMessage() + " " + repr(rec.__dict__) for rec in caplog.records)
    assert _WEBHOOK_SECRET not in combined
    assert sentinel_body_secret not in combined
    assert valid_sig not in combined


def test_20_static_checks_for_webhook_security() -> None:
    root = Path(__file__).resolve().parents[2] / "app"
    webhooks_src = (root / "github" / "webhooks.py").read_text(encoding="utf-8")
    routes_src = (root / "api" / "github_webhook_routes.py").read_text(encoding="utf-8")
    worker_src = (root / "workers" / "github_worker.py").read_text(encoding="utf-8")

    # 1. Constant-time comparison used for HMAC verification
    assert "hmac.compare_digest" in webhooks_src

    # 2. Signature verification occurs strictly BEFORE json.loads in the route handler
    sig_idx = routes_src.index("verify_webhook_signature(")
    json_idx = routes_src.index("json.loads(")
    assert sig_idx < json_idx, "verify_webhook_signature must be called BEFORE json.loads"

    # 3. No merge, approve, or force-push operations anywhere in G5 files
    for name, src in (
        ("webhooks.py", webhooks_src),
        ("github_webhook_routes.py", routes_src),
        ("github_worker.py", worker_src),
    ):
        tree = ast.parse(src, filename=name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in (
                    "merge_pull_request",
                    "approve_pull_request",
                    "update_ref",
                    "force_push",
                ), f"Forbidden call {node.func.attr} in {name}"
