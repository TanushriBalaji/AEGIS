"""Milestone G4 unit tests: Reconciliation-first GitHub publishing engine against Fake GitHub Server."""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.database.base import Base
from app.github.auth import GitHubAppAuthService
from app.github.branch_policy import generate_branch_name
from app.github.client import GitHubClient, GitHubTransientError
from app.github.publisher import publish_github_publication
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
    ProposalStatus,
    RemediationPlan,
    RemediationProposal,
    RemediationRiskLevel,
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

_FIXED_NOW = datetime.now(timezone.utc).replace(microsecond=0)
_SIGNING_KEY = "test-only-g4-publisher-signing-key-32-bytes-minimum!"
_APP_ID = 777001
_GH_INST_ID = 888001
_GH_REPO_ID = 999001
_OWNER = "aegis-org"
_REPO = "demo-shop"

_BASE_PRICING_PY = (
    "def calculate_order_discount(subtotal_cents, customer):\n"
    "    if subtotal_cents <= 0:\n"
    "        return 0\n"
    "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
)
_OTHER_FILE_PY = "def helper():\n    return 42\n"


def _clock() -> datetime:
    return _FIXED_NOW


def _make_session_factory() -> sessionmaker[Session]:
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    return sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)


def _make_test_env(
    *,
    base_files: dict[str, bytes] | None = None,
    plan_allowed_files: list[str] | None = None,
    edit_path: str = "app/pricing.py",
    edit_old: str = "    if subtotal_cents <= 0:\n        return 0",
    edit_new: str = "    if subtotal_cents <= 0 or customer is None:\n        return 0",
    validation_outcome: ValidationOutcome = ValidationOutcome.VERIFIED_WITH_WARNINGS,
    allow_warnings: bool = True,
    dev_only_isolation: bool = True,
    dev_ack: bool = True,
) -> dict[str, Any]:
    priv_pem, pub_pem = generate_test_rsa_keypair()
    state = FakeGitHubState(app_id=_APP_ID, public_key_pem=pub_pem)
    files = (
        dict(base_files)
        if base_files is not None
        else {
            "app/pricing.py": _BASE_PRICING_PY.encode("utf-8"),
            "app/other.py": _OTHER_FILE_PY.encode("utf-8"),
        }
    )
    repo_state = state.add_repo(
        github_repo_id=_GH_REPO_ID,
        installation_id=_GH_INST_ID,
        owner=_OWNER,
        name=_REPO,
        default_branch="main",
        files=files,
    )
    base_sha = repo_state.refs["heads/main"]

    cfg = Settings(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        remediation_handoff_signing_key=_SIGNING_KEY,
        github_app_id=_APP_ID,
        github_app_private_key=priv_pem,
        github_api_base_url="http://fake-github.test",
        github_bot_name="aegis-bot[bot]",
        github_bot_email="aegis-bot@users.noreply.github.com",
        publish_allow_warnings=allow_warnings,
        github_max_retries=3,
    )
    fake_app = create_fake_github_app(state)
    http_client = TestClient(fake_app, base_url="http://fake-github.test")
    sleeps: list[float] = []
    auth_svc = GitHubAppAuthService(cfg=cfg)
    gh_client = GitHubClient(
        cfg=cfg,
        auth_service=auth_svc,
        http_client=http_client,
        sleep_fn=lambda s: sleeps.append(s),
    )

    # Build real diff via Phase 5 diff engine
    source_for_diff = {edit_path: files[edit_path].decode("utf-8", errors="replace")}
    applied = apply_structured_edits(
        source_for_diff,
        [
            FileEditDraft(
                path=edit_path,
                operation="modify",
                old_snippet=edit_old,
                new_snippet=edit_new,
                explanation="Guard None customer",
            )
        ],
    )
    patched_text = applied.patched_files[edit_path]
    patched_bytes = patched_text.encode("utf-8")
    patched_file_sha = hashlib.sha256(patched_bytes).hexdigest()

    sf = _make_session_factory()
    pub_key = "pub_g4test001"
    branch_name = generate_branch_name(
        prefix="aegis/fix",
        publication_key=pub_key,
        incident_id=1,
    )
    report_payload = {
        "schema_version": 1,
        "outcome": validation_outcome.value,
        "security_findings_summary": {"new_findings": 0, "existing_findings": 0},
        "executed_scanners": ["semgrep", "gitleaks", "trivy"],
        "skipped_scanners": {"pip_audit": "not run (requires network)"},
    }
    report_sha = hashlib.sha256(_canonical_json_bytes(report_payload)).hexdigest()

    with sf() as db:
        req_user = User(email="analyst@example.com", hashed_password="x", role="analyst", is_active=True)
        adm_user = User(email="admin@example.com", hashed_password="x", role="admin", is_active=True)
        db.add_all([req_user, adm_user])
        db.flush()

        rule = DetectionRule(
            rule_id="r-g4",
            name="Rule G4",
            detector_type=DetectorType.ERROR_RATE_SPIKE,
            window_minutes=5,
        )
        db.add(rule)
        db.flush()

        inc = Incident(
            incident_key="a" * 64,
            rule_id="r-g4",
            primary_service="demo-shop",
            title="AttributeError on guest checkout discount",
            detection_source="err",
            is_test=True,
        )
        db.add(inc)
        db.flush()

        local_repo = Repository(
            name=_REPO,
            provider=RepositoryProviderType.LOCAL_GIT,
            default_branch="main",
            indexed_commit=base_sha,
            index_status=RepositoryIndexStatus.READY,
        )
        db.add(local_repo)
        db.flush()

        inv = Investigation(
            incident_id=inc.id,
            status=InvestigationStatus.COMPLETED,
            triggered_by=req_user.id,
            summary="Guest customer None dereference in pricing.py",
            is_test=True,
        )
        db.add(inv)
        db.flush()

        hyp = InvestigationHypothesis(
            investigation_id=inv.id,
            rank=1,
            title="Null customer dereference",
            summary="calculate_order_discount accesses customer.discount_bps without None check.",
            confidence=InvestigationConfidence.HIGH,
            confidence_score=0.88,
        )
        db.add(hyp)
        db.flush()

        prop = RemediationProposal(
            incident_id=inc.id,
            investigation_id=inv.id,
            repository_id=local_repo.id,
            base_commit_hash=base_sha,
            status=ProposalStatus.VALIDATED_FOR_SANDBOX,
            current_version_number=1,
            requested_by=req_user.id,
            is_test=True,
        )
        db.add(prop)
        db.flush()

        plan = RemediationPlan(
            proposal_id=prop.id,
            version_number=1,
            base_commit_hash=base_sha,
            summary="Guard None customer before reading discount_bps",
            allowed_files=plan_allowed_files if plan_allowed_files is not None else [edit_path],
            target_symbols=["calculate_order_discount"],
            expected_behavior="Return 0 when customer is None",
            plan_sha256="2" * 64,
        )
        db.add(plan)
        db.flush()

        ver = PatchVersion(
            proposal_id=prop.id,
            plan_id=plan.id,
            version_number=1,
            base_commit_hash=base_sha,
            provider_name="fake",
            prompt_version="v1",
            unified_diff=applied.unified_diff,
            diff_sha256=applied.diff_sha256,
            changed_files=[edit_path],
            changed_lines_count=2,
            patch_bytes=applied.patch_bytes,
            risk_level=RemediationRiskLevel.LOW,
            risk_score=0.1,
            expected_behavior="Return 0 when customer is None",
            validation_passed=True,
            version_sha256="3" * 64,
            created_by=req_user.id,
        )
        db.add(ver)
        db.flush()

        art = PatchArtifact(
            proposal_id=prop.id,
            patch_version_id=ver.id,
            artifact_type=PatchArtifactType.PATCHED_FILE,
            file_path=edit_path,
            operation="modify",
            content=patched_text,
            content_bytes=len(patched_bytes),
            sha256=patched_file_sha,
        )
        db.add(art)
        db.flush()

        vrun = ValidationRun(
            proposal_id=prop.id,
            patch_version_id=ver.id,
            incident_id=inc.id,
            investigation_id=inv.id,
            repository_id=local_repo.id,
            base_commit_hash=base_sha,
            profile_name="python-standard",
            patched_diff_sha256=applied.diff_sha256,
            checkout_manifest_sha256="c" * 64,
            status=ValidationLifecycleStatus.COMPLETED,
            outcome=validation_outcome,
            isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV,
            development_only_isolation=dev_only_isolation,
            warnings=["development_only_isolation"] if dev_only_isolation else [],
            requested_by=req_user.id,
            finished_at=_FIXED_NOW - timedelta(minutes=10),
            is_test=True,
        )
        db.add(vrun)
        db.flush()

        vrep = ValidationReport(
            validation_run_id=vrun.id,
            proposal_id=prop.id,
            patch_version_id=ver.id,
            outcome=validation_outcome,
            isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV,
            development_only_isolation=dev_only_isolation,
            report_payload=report_payload,
            report_sha256=report_sha,
        )
        db.add(vrep)
        db.flush()

        gh_inst = GitHubInstallation(
            github_installation_id=_GH_INST_ID,
            account_login=_OWNER,
            account_type="Organization",
            status=GitHubInstallationStatus.ACTIVE,
        )
        db.add(gh_inst)
        db.flush()

        gh_repo = GitHubRepository(
            installation_id=gh_inst.id,
            local_repository_id=local_repo.id,
            github_repo_id=_GH_REPO_ID,
            owner=_OWNER,
            repo_name=_REPO,
            full_name=f"{_OWNER}/{_REPO}",
            default_branch="main",
            is_private=True,
            is_active=True,
        )
        db.add(gh_repo)
        db.flush()

        pub = GitHubPublication(
            publication_key=pub_key,
            github_repository_id=gh_repo.id,
            incident_id=inc.id,
            investigation_id=inv.id,
            proposal_id=prop.id,
            patch_version_id=ver.id,
            validation_run_id=vrun.id,
            status=PublicationStatus.APPROVED,
            base_branch="main",
            base_commit_sha=base_sha,
            branch_name=branch_name,
            patch_sha256=applied.diff_sha256,
            report_sha256=report_sha,
            validation_outcome=validation_outcome.value,
            development_only_isolation=dev_only_isolation,
            requested_by=req_user.id,
            is_test=True,
        )
        db.add(pub)
        db.flush()

        auth_row = GitHubPublicationAuthorization(
            publication_id=pub.id,
            decision=AuthorizationDecision.APPROVED,
            actor_user_id=adm_user.id,
            github_repo_id=_GH_REPO_ID,
            base_commit_sha=base_sha,
            patch_version_id=ver.id,
            patch_sha256=applied.diff_sha256,
            validation_run_id=vrun.id,
            report_sha256=report_sha,
            validation_outcome=validation_outcome.value,
            dev_isolation_acknowledged=dev_ack,
            reason="Approved for guarded PR publishing",
            expires_at=_FIXED_NOW + timedelta(hours=2),
            created_at=_FIXED_NOW - timedelta(minutes=1),
        )
        db.add(auth_row)
        db.commit()

        return {
            "sf": sf,
            "cfg": cfg,
            "state": state,
            "repo": repo_state,
            "client": gh_client,
            "sleeps": sleeps,
            "pub_id": pub.id,
            "pub_key": pub_key,
            "branch_name": branch_name,
            "base_sha": base_sha,
            "patched_bytes": patched_bytes,
            "patched_file_sha": patched_file_sha,
            "admin_user_id": adm_user.id,
            "ver_id": ver.id,
            "vrun_id": vrun.id,
            "diff_sha256": applied.diff_sha256,
            "report_sha": report_sha,
            "outcome_val": validation_outcome.value,
        }


def test_happy_path_publishes_exact_tree_sole_parent_bot_author_and_pr() -> None:
    env = _make_test_env()
    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.PUBLISHED
    assert res.pr_number == 1
    assert res.published_commit_sha is not None

    repo = env["repo"]
    # Branch points to published commit
    assert repo.refs[f"heads/{env['branch_name']}"] == res.published_commit_sha
    # Sole parent equals validated base commit SHA
    commit_obj = repo.commits[res.published_commit_sha]
    assert [p["sha"] for p in commit_obj["parents"]] == [env["base_sha"]]
    # Bot author & committer identity
    assert commit_obj["author"]["name"] == "aegis-bot[bot]"
    assert commit_obj["committer"]["name"] == "aegis-bot[bot]"
    assert commit_obj["author"]["email"] == "aegis-bot@users.noreply.github.com"

    # Exact tree contents & SHA-256 verification (unchanged file preserved, patched file exact)
    committed_files = repo.get_files_at_commit(res.published_commit_sha)
    assert set(committed_files.keys()) == {"app/pricing.py", "app/other.py"}
    assert committed_files["app/other.py"] == _OTHER_FILE_PY.encode("utf-8")
    assert committed_files["app/pricing.py"] == env["patched_bytes"]
    assert hashlib.sha256(committed_files["app/pricing.py"]).hexdigest() == env["patched_file_sha"]

    # PR created as draft with sanitized body & mandatory notices
    assert len(repo.pulls) == 1
    pr = repo.pulls[0]
    assert pr["draft"] is True
    assert pr["head"]["ref"] == env["branch_name"]
    assert pr["base"]["ref"] == "main"
    assert "development-only" in pr["body"].lower()
    assert "aegis **never** merges, approves, or deploys pull requests" in pr["body"].lower()

    # Persisted checkpoints, PR mirror row, and audit event
    with env["sf"]() as db:
        pub = db.get(GitHubPublication, env["pub_id"])
        assert pub is not None
        assert pub.commit_created is True
        assert pub.branch_created is True
        assert pub.pr_created is True
        assert pub.pr_number == 1
        pr_row = db.scalar(select(GitHubPullRequest).where(GitHubPullRequest.publication_id == pub.id))
        assert pr_row is not None
        assert pr_row.pr_number == 1
        audits = list(db.scalars(select(GitHubAuditEvent).where(GitHubAuditEvent.publication_id == pub.id)))
        assert any(a.action == "publish_completed" for a in audits)


def test_base_branch_moved_results_in_conflict_with_zero_writes() -> None:
    env = _make_test_env()
    repo = env["repo"]
    # Advance remote main branch after validation
    repo.seed_commit(
        files={"app/pricing.py": _BASE_PRICING_PY.encode("utf-8"), "app/other.py": b"updated\n"},
        branch="main",
        parent_sha=env["base_sha"],
        message="unrelated upstream commit",
    )

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.CONFLICT
    assert "BASE_BRANCH_MOVED" in res.reason_codes
    assert f"heads/{env['branch_name']}" not in repo.refs
    assert len(repo.pulls) == 0


def test_branch_exists_with_different_commit_results_in_conflict_and_preserves_ref() -> None:
    env = _make_test_env()
    repo = env["repo"]
    foreign_sha = repo.seed_commit(
        files={"app/pricing.py": b"# someone else's edit\n"},
        branch=env["branch_name"],
        parent_sha=env["base_sha"],
        message="foreign commit on same branch name",
    )

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.CONFLICT
    assert "BRANCH_EXISTS_DIFFERENT_COMMIT" in res.reason_codes
    # Existing ref MUST NOT be overwritten or force-pushed
    assert repo.refs[f"heads/{env['branch_name']}"] == foreign_sha
    assert len(repo.pulls) == 0


def test_branch_exists_with_expected_commit_reconciles_and_resumes_at_pr_step() -> None:
    env = _make_test_env()
    repo = env["repo"]
    # Pre-seed the exact expected commit & branch (as if a previous attempt crashed right after ref creation)
    expected_sha = repo.seed_commit(
        files={
            "app/pricing.py": env["patched_bytes"],
            "app/other.py": _OTHER_FILE_PY.encode("utf-8"),
        },
        branch=env["branch_name"],
        parent_sha=env["base_sha"],
        message="pre-existing expected commit",
    )
    commits_before = len(repo.commits)

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.PUBLISHED
    assert res.published_commit_sha == expected_sha
    assert res.pr_number == 1
    # Zero duplicate commits or refs created
    assert len(repo.commits) == commits_before
    assert len(repo.pulls) == 1
    post_commits = [m for m, p, _ in env["state"].request_log if m == "POST" and "/git/commits" in p]
    post_refs = [m for m, p, _ in env["state"].request_log if m == "POST" and "/git/refs" in p]
    assert post_commits == []
    assert post_refs == []


def test_timeout_after_ref_creation_reconciles_on_retry_without_duplicates() -> None:
    env = _make_test_env()
    # Inject a 504 timeout AFTER POST /git/refs succeeds on the server
    env["state"].add_fault(
        FaultRule(
            method="POST",
            path_contains="/git/refs",
            status_code=504,
            body={"message": "Gateway Timeout"},
            remaining=1,
            apply_after_mutation=True,
        )
    )

    with pytest.raises(GitHubTransientError):
        publish_github_publication(
            publication_id=env["pub_id"],
            session_factory=env["sf"],
            github_client=env["client"],
            cfg=env["cfg"],
            clock=_clock,
        )

    # Checkpoint preserved: commit_created=True, branch exists on GitHub, PR not yet created
    with env["sf"]() as db:
        pub = db.get(GitHubPublication, env["pub_id"])
        assert pub is not None
        assert pub.status == PublicationStatus.PUBLISHING
        assert pub.commit_created is True
        assert pub.branch_created is False
        assert pub.published_commit_sha is not None
        first_commit_sha = pub.published_commit_sha

    assert env["repo"].refs[f"heads/{env['branch_name']}"] == first_commit_sha
    commits_after_attempt_1 = len(env["repo"].commits)

    # Retry: reconciles existing ref & opens exactly 1 PR without creating duplicate commit or ref
    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.PUBLISHED
    assert res.published_commit_sha == first_commit_sha
    assert res.pr_number == 1
    assert len(env["repo"].commits) == commits_after_attempt_1
    assert len(env["repo"].pulls) == 1


def test_existing_pr_reused_without_creating_duplicate() -> None:
    env = _make_test_env()
    repo = env["repo"]
    expected_sha = repo.seed_commit(
        files={
            "app/pricing.py": env["patched_bytes"],
            "app/other.py": _OTHER_FILE_PY.encode("utf-8"),
        },
        branch=env["branch_name"],
        parent_sha=env["base_sha"],
        message="expected commit",
    )
    repo.pulls.append(
        {
            "id": 555001,
            "number": 42,
            "state": "open",
            "draft": True,
            "merged": False,
            "title": "[AEGIS] Pre-existing PR",
            "body": "existing",
            "html_url": f"https://github.example.test/{_OWNER}/{_REPO}/pull/42",
            "head": {"ref": env["branch_name"], "sha": expected_sha},
            "base": {"ref": "main", "sha": env["base_sha"]},
        }
    )

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.PUBLISHED
    assert res.pr_number == 42
    assert len(repo.pulls) == 1
    post_pulls = [m for m, p, _ in env["state"].request_log if m == "POST" and p.endswith("/pulls")]
    assert post_pulls == []


def test_timeout_after_pr_creation_reconciles_without_duplicate_pr() -> None:
    env = _make_test_env()
    env["state"].add_fault(
        FaultRule(
            method="POST",
            path_contains="/pulls",
            status_code=504,
            body={"message": "Gateway Timeout"},
            remaining=1,
            apply_after_mutation=True,
        )
    )

    with pytest.raises(GitHubTransientError):
        publish_github_publication(
            publication_id=env["pub_id"],
            session_factory=env["sf"],
            github_client=env["client"],
            cfg=env["cfg"],
            clock=_clock,
        )

    assert len(env["repo"].pulls) == 1
    # Retry reconciles existing branch + existing PR -> PUBLISHED, still exactly 1 PR
    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.PUBLISHED
    assert res.pr_number == 1
    assert len(env["repo"].pulls) == 1


def test_rate_limit_429_with_retry_after_sleeps_and_succeeds() -> None:
    env = _make_test_env()
    env["state"].add_fault(
        FaultRule(
            method="POST",
            path_contains="/git/blobs",
            status_code=429,
            headers={"Retry-After": "2"},
            body={"message": "API rate limit exceeded"},
            remaining=1,
        )
    )

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.PUBLISHED
    assert 2.0 in env["sleeps"]


def test_transient_5xx_retries_and_succeeds() -> None:
    env = _make_test_env()
    env["state"].add_fault(
        FaultRule(
            method="POST",
            path_contains="/git/trees",
            status_code=503,
            body={"message": "Service Unavailable"},
            remaining=2,
        )
    )

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.PUBLISHED
    tree_calls = [s for m, p, s in env["state"].request_log if m == "POST" and "/git/trees" in p]
    assert tree_calls == [503, 503, 201]


@pytest.mark.parametrize("status_code", [401, 403])
def test_permanent_401_and_403_errors_not_blindly_retried(status_code: int) -> None:
    env = _make_test_env()
    env["state"].add_fault(
        FaultRule(
            method="POST",
            path_contains="/git/blobs",
            status_code=status_code,
            body={"message": "Forbidden / Unauthorized"},
            remaining=5,
        )
    )

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.BLOCKED
    blob_calls = [s for m, p, s in env["state"].request_log if m == "POST" and "/git/blobs" in p]
    # Permanent 401/403 must be attempted exactly once (never blindly retried)
    assert blob_calls == [status_code]
    assert env["sleeps"] == []


def test_revoked_installation_blocks_publication() -> None:
    env = _make_test_env()
    env["state"].revoke_installation(_GH_INST_ID)

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.BLOCKED
    assert "REPOSITORY_UNAVAILABLE" in res.reason_codes
    assert len(env["repo"].pulls) == 0


def test_out_of_scope_file_modification_blocked_with_zero_writes() -> None:
    # Plan allows only app/other.py, but patch modifies app/pricing.py
    env = _make_test_env(plan_allowed_files=["app/other.py"])
    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.BLOCKED
    assert "CHANGED_FILES_OUTSIDE_PLAN_SCOPE" in res.reason_codes
    write_calls = [
        (m, p)
        for m, p, _ in env["state"].request_log
        if m == "POST" and "/access_tokens" not in p
    ]
    assert write_calls == []


def test_out_of_scope_diff_bypassing_metadata_blocked_at_diff_parse() -> None:
    # Even if ver.changed_files falsely claims only an allowed file, the diff parser enforces scope
    env = _make_test_env(plan_allowed_files=["app/other.py"])
    with env["sf"]() as db:
        ver = db.get(PatchVersion, env["ver_id"])
        assert ver is not None
        ver.changed_files = ["app/other.py"]
        db.commit()

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.BLOCKED
    assert "OUT_OF_SCOPE_FILE" in res.reason_codes
    write_calls = [
        (m, p)
        for m, p, _ in env["state"].request_log
        if m == "POST" and "/access_tokens" not in p
    ]
    assert write_calls == []


def test_symlink_target_rejected_with_zero_writes() -> None:
    env = _make_test_env()
    env["repo"].symlinks["app/pricing.py"] = "/etc/passwd"

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.BLOCKED
    assert "SYMLINK_REJECTED" in res.reason_codes
    write_calls = [
        (m, p)
        for m, p, _ in env["state"].request_log
        if m == "POST" and "/access_tokens" not in p
    ]
    assert write_calls == []


def test_binary_file_rejected_with_zero_writes() -> None:
    env = _make_test_env()
    # Replace blob in FakeRepoState with binary bytes (NUL + invalid UTF-8)
    base_tree_sha = env["repo"].commits[env["base_sha"]]["tree"]["sha"]
    blob_sha = env["repo"].trees[base_tree_sha]["app/pricing.py"]
    env["repo"].blobs[blob_sha] = b"\x00\xff\xfe\x89PNG\r\n"

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert res.final_status == PublicationStatus.BLOCKED
    assert "BINARY_FILE_REJECTED" in res.reason_codes
    write_calls = [
        (m, p)
        for m, p, _ in env["state"].request_log
        if m == "POST" and "/access_tokens" not in p
    ]
    assert write_calls == []


@pytest.mark.parametrize("revoke_at", ["before_git_writes", "after_commit_create"])
def test_authorization_revoked_during_publishing_stops_before_ref_and_pr(revoke_at: str) -> None:
    env = _make_test_env()

    def _revoke_hook(stage: str) -> None:
        if stage != revoke_at:
            return
        with env["sf"]() as rev_db:
            rev_db.add(
                GitHubPublicationAuthorization(
                    publication_id=env["pub_id"],
                    decision=AuthorizationDecision.REVOKED,
                    actor_user_id=env["admin_user_id"],
                    github_repo_id=_GH_REPO_ID,
                    base_commit_sha=env["base_sha"],
                    patch_version_id=env["ver_id"],
                    patch_sha256=env["diff_sha256"],
                    validation_run_id=env["vrun_id"],
                    report_sha256=env["report_sha"],
                    validation_outcome=env["outcome_val"],
                    dev_isolation_acknowledged=True,
                    reason="Emergency revocation mid-flight",
                    expires_at=_FIXED_NOW + timedelta(hours=1),
                    created_at=_FIXED_NOW,
                )
            )
            rev_db.commit()

    res = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
        on_checkpoint=_revoke_hook,
    )
    assert res.final_status == PublicationStatus.REVOKED
    assert "AUTHORIZATION_REVOKED" in res.reason_codes
    # Branch and PR must NEVER be created once revoked
    assert f"heads/{env['branch_name']}" not in env["repo"].refs
    assert len(env["repo"].pulls) == 0


def test_redelivery_of_published_publication_is_idempotent_noop() -> None:
    env = _make_test_env()
    first = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert first.final_status == PublicationStatus.PUBLISHED
    calls_after_first = len(env["state"].request_log)

    second = publish_github_publication(
        publication_id=env["pub_id"],
        session_factory=env["sf"],
        github_client=env["client"],
        cfg=env["cfg"],
        clock=_clock,
    )
    assert second.final_status == PublicationStatus.PUBLISHED
    assert second.skipped_already_terminal is True
    assert len(env["state"].request_log) == calls_after_first


def test_static_guard_publisher_and_github_pkg_have_no_force_merge_or_approve_calls() -> None:
    github_dir = Path(__file__).resolve().parents[2] / "app" / "github"
    py_files = sorted(github_dir.glob("*.py"))
    assert any(p.name == "publisher.py" for p in py_files)

    forbidden_substrings = (
        "/merge",
        "/reviews",  # POST to reviews would approve/submit review; GET is allowed only in list_pull_request_reviews
        "branch_protection",
        "/protection",
    )
    for py_file in py_files:
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                # No PATCH/PUT/DELETE HTTP calls anywhere in app/github/
                if node.func.attr == "_request" and node.args:
                    first_arg = node.args[0]
                    if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                        assert first_arg.value.upper() in ("GET", "POST"), (
                            f"Forbidden HTTP method {first_arg.value!r} in {py_file.name}"
                        )
                # No merge/approve/force-push helper names
                assert node.func.attr not in (
                    "merge_pull_request",
                    "approve_pull_request",
                    "update_ref",
                    "force_push",
                ), f"Forbidden call {node.func.attr} in {py_file.name}"
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                lower = node.value.lower()
                assert "/merge" not in lower, f"Forbidden '/merge' literal in {py_file.name}"
                assert "/protection" not in lower, f"Forbidden '/protection' literal in {py_file.name}"
                assert "branch_protection" not in lower, f"Forbidden 'branch_protection' literal in {py_file.name}"
                # No force=True JSON key anywhere
                assert node.value != "force", f"Forbidden 'force' key in {py_file.name}"
