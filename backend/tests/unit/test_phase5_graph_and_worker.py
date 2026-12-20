"""Phase 5 Milestone 6 tests: 12-node LangGraph workflow, exhaustive lifecycle state machine,
immutable versioning, Qdrant-degraded uncertainty, FakeProvider scenarios, and RabbitMQ worker handler.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
from typing import Any

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.code_intelligence.provider import LocalGitProvider
from app.database.base import Base
from app.detection.clock import FixedClock
from app.investigation.git_runner import RestrictedGitRunner
from app.messaging.remediation_topology import RemediationTopology
from app.models.detection import (
    DetectionRule,
    DetectorType,
    Incident,
    IncidentSeverity,
    IncidentStatus,
)
from app.models.investigation import (
    Investigation,
    InvestigationConfidence,
    InvestigationEvidence,
    InvestigationEvidenceType,
    InvestigationHypothesis,
    InvestigationStatus,
    Repository,
    RepositoryIndexStatus,
)
from app.models.remediation import (
    LifecycleActorType,
    PatchArtifact,
    PatchValidationResult,
    PatchVersion,
    ProposalLifecycleHistory,
    ProposalStatus,
    RegressionTestArtifact,
    RemediationPlan,
    RemediationProposal,
    RemediationToolAudit,
)
from app.models.user import User
from app.remediation.graph import run_remediation_proposal
from app.remediation.lifecycle import (
    ALLOWED_TRANSITIONS,
    DuplicateActiveProposalError,
    InvalidProposalTransitionError,
    create_proposal_record,
    prepare_regeneration,
    transition_proposal_status,
)
from app.remediation.llm_provider import FakeRemediationProvider
from app.remediation.source_reader import (
    BaseCommitSourceReader,
    compute_directory_sha256_manifest,
)
from app.workers.remediation_worker import handle_remediation_message

CLOCK = FixedClock(datetime(2026, 12, 19, 14, 0, 0, tzinfo=timezone.utc))


def _git(repo_dir: Path, args: list[str]) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "test@aegis.local",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "test@aegis.local",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        shell=False,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def _make_demo_fixture(tmp_path: Path) -> tuple[Path, str, BaseCommitSourceReader]:
    repo_dir = tmp_path / "demo-shop"
    (repo_dir / "app").mkdir(parents=True)
    _git(repo_dir, ["init", "-b", "main"])
    _git(repo_dir, ["config", "user.name", "Test Bot"])
    _git(repo_dir, ["config", "user.email", "test@aegis.local"])
    _git(repo_dir, ["config", "core.autocrlf", "false"])

    (repo_dir / "app" / "pricing.py").write_text(
        '"""Pricing helpers."""\n\n'
        "def calculate_order_discount(*, subtotal_cents: int, customer) -> int:\n"
        "    if subtotal_cents <= 0:\n"
        "        return 0\n"
        "    return (subtotal_cents * customer.discount_bps) // 10_000\n",
        encoding="utf-8",
    )
    (repo_dir / "app" / "main.py").write_text("def health():\n    return {'ok': True}\n", encoding="utf-8")
    _git(repo_dir, ["add", "."])
    _git(repo_dir, ["commit", "-m", "buggy pricing"])
    sha = _git(repo_dir, ["rev-parse", "HEAD"])

    provider = LocalGitProvider(repo_root=tmp_path)
    reader = BaseCommitSourceReader(git_runner=RestrictedGitRunner(provider=provider))
    return repo_dir, sha, reader


def _make_session_factory() -> sessionmaker[Session]:
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    return sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)


def _seed_investigation_and_proposal(
    sf: sessionmaker[Session],
    commit_sha: str,
) -> tuple[int, int, int, int, int]:
    with sf() as db:
        user = User(email="analyst@example.com", hashed_password="h", role="analyst", is_active=True)
        db.add(user)
        db.flush()

        rule = DetectionRule(
            rule_id="m6.rule",
            name="M6 Rule",
            detector_type=DetectorType.EXCEPTION_FREQUENCY,
            window_minutes=5,
            params={},
            recovery_params={},
        )
        db.add(rule)
        db.flush()

        inc = Incident(
            incident_key="a" * 64,
            rule_id=rule.rule_id,
            primary_service="demo-shop",
            title="Null ref in discount",
            description="AttributeError",
            detection_source="exception_frequency",
            status=IncidentStatus.DETECTED,
            severity=IncidentSeverity.SEV_2,
            is_test=True,
        )
        db.add(inc)
        db.flush()

        repo = Repository(
            name="demo-shop",
            indexed_commit=commit_sha,
            index_status=RepositoryIndexStatus.READY,
        )
        db.add(repo)
        db.flush()

        inv = Investigation(
            incident_id=inc.id,
            repository_id=repo.id,
            status=InvestigationStatus.COMPLETED,
            confidence=InvestigationConfidence.HIGH,
            triggered_by=user.id,
            is_test=True,
        )
        db.add(inv)
        db.flush()

        hyp = InvestigationHypothesis(
            investigation_id=inv.id,
            rank=1,
            title="Missing None guard in calculate_order_discount",
            summary="customer can be None when order has no profile.",
            confidence=InvestigationConfidence.HIGH,
            confidence_score=0.9,
            code_references=[
                {
                    "file_path": "app/pricing.py",
                    "symbol_name": "calculate_order_discount",
                    "start_line": 3,
                    "end_line": 6,
                    "commit_hash": commit_sha,
                }
            ],
            recommended_actions=["Add customer is None guard."],
            recommended_tests=["Test calculate_order_discount with customer=None."],
        )
        db.add(hyp)
        db.flush()

        db.add(
            InvestigationEvidence(
                investigation_id=inv.id,
                evidence_id="ev-src-1",
                evidence_type=InvestigationEvidenceType.SOURCE_CODE,
                source_reference="app/pricing.py:3-6",
                repository_id=repo.id,
                file_path="app/pricing.py",
                start_line=3,
                end_line=6,
                relevance_score=0.95,
                provenance_hash="b" * 64,
                explanation="calculate_order_discount dereferences customer.discount_bps",
                evidence_metadata={"commit_hash": commit_sha},
            )
        )

        prop = create_proposal_record(
            db,
            incident_id=inc.id,
            investigation_id=inv.id,
            hypothesis_id=hyp.id,
            repository_id=repo.id,
            base_commit_hash=commit_sha,
            requested_by=user.id,
            is_test=True,
        )
        db.commit()
        return user.id, inc.id, inv.id, hyp.id, prop.id


def test_lifecycle_exhaustive_allowed_and_forbidden_transitions() -> None:
    """Every allowed transition succeeds and every disallowed (from, to) pair is rejected."""
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, "c" * 40)

    all_statuses = list(ProposalStatus)
    for from_status in all_statuses:
        allowed = ALLOWED_TRANSITIONS.get(from_status, frozenset())
        for to_status in all_statuses:
            with sf() as db:
                prop = db.get(RemediationProposal, prop_id)
                assert prop is not None
                prop.status = from_status
                db.flush()
                if to_status == from_status or to_status in allowed:
                    hist = transition_proposal_status(
                        db,
                        prop,
                        to_status,
                        actor_type=LifecycleActorType.SYSTEM,
                        trigger="exhaustive_test",
                        clock=CLOCK,
                    )
                    assert hist.to_status == to_status
                    assert prop.status == to_status
                else:
                    with pytest.raises(InvalidProposalTransitionError):
                        transition_proposal_status(
                            db,
                            prop,
                            to_status,
                            actor_type=LifecycleActorType.SYSTEM,
                            trigger="exhaustive_test",
                            clock=CLOCK,
                        )
                db.rollback()


def test_graph_happy_path_persists_all_artifacts_audits_and_keeps_repo_identical(tmp_path: Path) -> None:
    repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    before_manifest = compute_directory_sha256_manifest(repo_dir)
    sf = _make_session_factory()
    _uid, inc_id, inv_id, _hyp_id, prop_id = _seed_investigation_and_proposal(sf, sha)

    provider = FakeRemediationProvider(mode="valid_null_ref")
    state = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=provider,
        llm_enabled=True,
        source_reader=reader,
        clock=CLOCK,
    )
    assert state["final_status"] == ProposalStatus.REVIEW_REQUIRED.value
    assert provider.calls == 1

    with sf() as db:
        prop = db.get(RemediationProposal, prop_id)
        assert prop is not None
        assert prop.status == ProposalStatus.REVIEW_REQUIRED
        assert prop.current_version_number == 1
        assert prop.risk_level is not None

        versions = list(db.scalars(select(PatchVersion).where(PatchVersion.proposal_id == prop_id)))
        assert len(versions) == 1
        assert versions[0].validation_passed is True
        assert "--- a/app/pricing.py" in versions[0].unified_diff

        artifacts = list(db.scalars(select(PatchArtifact).where(PatchArtifact.proposal_id == prop_id)))
        assert len(artifacts) == 2

        tests = list(db.scalars(select(RegressionTestArtifact).where(RegressionTestArtifact.proposal_id == prop_id)))
        assert len(tests) == 1
        assert tests[0].structural_valid is True
        assert tests[0].requires_phase6_verification is True

        val_rows = list(db.scalars(select(PatchValidationResult).where(PatchValidationResult.proposal_id == prop_id)))
        assert len(val_rows) == 9
        assert all(v.passed for v in val_rows)

        audits = list(db.scalars(select(RemediationToolAudit).where(RemediationToolAudit.proposal_id == prop_id)))
        assert len(audits) == 12

        inc = db.get(Incident, inc_id)
        inv = db.get(Investigation, inv_id)
        assert inc is not None and inc.status == IncidentStatus.DETECTED
        assert inv is not None and inv.status == InvestigationStatus.COMPLETED

    assert compute_directory_sha256_manifest(repo_dir) == before_manifest


def test_graph_qdrant_degraded_records_uncertainty(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)

    class _DownRetriever:
        def search(self, **kwargs: Any) -> list[Any]:
            raise ConnectionError("Qdrant unreachable")

    state = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=FakeRemediationProvider(mode="valid_null_ref"),
        llm_enabled=True,
        source_reader=reader,
        retriever=_DownRetriever(),  # type: ignore[arg-type]
        clock=CLOCK,
    )
    assert state["final_status"] == ProposalStatus.REVIEW_REQUIRED.value
    with sf() as db:
        ver = db.scalar(select(PatchVersion).where(PatchVersion.proposal_id == prop_id))
        assert ver is not None
        assert any("Qdrant degraded" in u for u in ver.uncertainties)


def test_graph_llm_disabled_fails_with_llm_unavailable(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)
    st = run_remediation_proposal(
        proposal_id=prop_id, session_factory=sf, provider=None, llm_enabled=False, source_reader=reader, clock=CLOCK
    )
    assert st["final_status"] == ProposalStatus.FAILED.value
    assert st["error_class"] == "LLM_UNAVAILABLE"
    with sf() as db:
        assert list(db.scalars(select(PatchVersion).where(PatchVersion.proposal_id == prop_id))) == []


def test_graph_provider_timeout_fails_after_retry_budget(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)
    prov = FakeRemediationProvider(mode="timeout")
    st = run_remediation_proposal(
        proposal_id=prop_id, session_factory=sf, provider=prov, llm_enabled=True, source_reader=reader, max_llm_calls=2, clock=CLOCK
    )
    assert st["final_status"] == ProposalStatus.FAILED.value
    assert st["error_class"] == "LLMTimeoutError"
    assert prov.calls == 2


def test_graph_malformed_provider_output_fails_safely(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)
    st = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=FakeRemediationProvider(mode="malformed_json"),
        llm_enabled=True,
        source_reader=reader,
        clock=CLOCK,
    )
    assert st["final_status"] == ProposalStatus.FAILED.value
    assert st["error_class"] == "LLMInvalidOutputError"


def test_graph_provider_retry_then_success(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)
    prov = FakeRemediationProvider(mode="valid_null_ref", fail_times_before_success=1)
    st = run_remediation_proposal(
        proposal_id=prop_id, session_factory=sf, provider=prov, llm_enabled=True, source_reader=reader, max_llm_calls=2, clock=CLOCK
    )
    assert st["final_status"] == ProposalStatus.REVIEW_REQUIRED.value
    assert prov.calls == 2


def test_graph_duplicate_active_proposal_rejected(tmp_path: Path) -> None:
    _repo_dir, sha, _reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    uid, inc_id, inv_id, hyp_id, _prop_id = _seed_investigation_and_proposal(sf, sha)
    with sf() as db:
        with pytest.raises(DuplicateActiveProposalError):
            create_proposal_record(
                db,
                incident_id=inc_id,
                investigation_id=inv_id,
                hypothesis_id=hyp_id,
                repository_id=1,
                base_commit_hash=sha,
                requested_by=uid,
            )


def test_graph_cancellation_mid_run_stops_before_llm(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)
    prov = FakeRemediationProvider(mode="valid_null_ref")

    def _cancel_before_gen(node_name: str) -> None:
        if node_name == "generate_edits":
            with sf() as db:
                p = db.get(RemediationProposal, prop_id)
                assert p is not None
                p.cancel_requested = True
                db.commit()

    st = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=prov,
        llm_enabled=True,
        source_reader=reader,
        on_before_node=_cancel_before_gen,
        clock=CLOCK,
    )
    assert st["final_status"] == ProposalStatus.CANCELLED.value
    assert prov.calls == 0


def test_graph_step_budget_exceeded_fails_safely(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)
    st = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=FakeRemediationProvider(mode="valid_null_ref"),
        llm_enabled=True,
        source_reader=reader,
        max_graph_steps=3,
        clock=CLOCK,
    )
    assert st["final_status"] == ProposalStatus.FAILED.value
    assert st["error_class"] == "StepBudgetExceeded"


def test_graph_worker_restart_resumes_and_redelivery_is_noop(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)

    def _crash_after_plan(node_name: str) -> None:
        if node_name == "generate_edits":
            raise RuntimeError("simulated worker crash")

    with pytest.raises(RuntimeError, match="simulated worker crash"):
        run_remediation_proposal(
            proposal_id=prop_id,
            session_factory=sf,
            provider=FakeRemediationProvider(mode="valid_null_ref"),
            llm_enabled=True,
            source_reader=reader,
            on_before_node=_crash_after_plan,
            clock=CLOCK,
        )

    with sf() as db:
        assert len(list(db.scalars(select(RemediationPlan).where(RemediationPlan.proposal_id == prop_id)))) == 1

    st_resumed = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=FakeRemediationProvider(mode="valid_null_ref"),
        llm_enabled=True,
        source_reader=reader,
        clock=CLOCK,
    )
    assert st_resumed["final_status"] == ProposalStatus.REVIEW_REQUIRED.value

    prov_noop = FakeRemediationProvider(mode="valid_null_ref")
    st_noop = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=prov_noop,
        llm_enabled=True,
        source_reader=reader,
        clock=CLOCK,
    )
    assert st_noop["halt_reason"] == "already_terminal_or_ready"
    assert prov_noop.calls == 0


def test_graph_regenerate_creates_v2_supersedes_v1_and_keeps_v1_byte_identical(tmp_path: Path) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    uid, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)

    run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=FakeRemediationProvider(mode="valid_null_ref"),
        llm_enabled=True,
        source_reader=reader,
        clock=CLOCK,
    )
    with sf() as db:
        v1_before = db.scalar(
            select(PatchVersion).where(PatchVersion.proposal_id == prop_id, PatchVersion.version_number == 1)
        )
        assert v1_before is not None
        v1_snapshot = (v1_before.unified_diff, v1_before.diff_sha256, v1_before.version_sha256)
        p = db.get(RemediationProposal, prop_id)
        assert p is not None
        next_ver = prepare_regeneration(db, p, actor_user_id=uid, reason="Try again", clock=CLOCK)
        assert next_ver == 2
        db.commit()

    st_v2 = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=FakeRemediationProvider(mode="valid_null_ref"),
        llm_enabled=True,
        source_reader=reader,
        clock=CLOCK,
    )
    assert st_v2["final_status"] == ProposalStatus.REVIEW_REQUIRED.value
    with sf() as db:
        versions = list(
            db.scalars(
                select(PatchVersion)
                .where(PatchVersion.proposal_id == prop_id)
                .order_by(PatchVersion.version_number.asc())
            )
        )
        assert [v.version_number for v in versions] == [1, 2]
        assert (versions[0].unified_diff, versions[0].diff_sha256, versions[0].version_sha256) == v1_snapshot
        hist_statuses = [
            h.to_status
            for h in db.scalars(
                select(ProposalLifecycleHistory)
                .where(ProposalLifecycleHistory.proposal_id == prop_id)
                .order_by(ProposalLifecycleHistory.id.asc())
            )
        ]
        assert ProposalStatus.SUPERSEDED in hist_statuses


@pytest.mark.parametrize(
    "hostile_mode",
    ["hostile_secret_insertion", "hostile_scope_creep", "hostile_prompt_injection", "hostile_invalid_test"],
)
def test_graph_rejects_hostile_provider_outputs(tmp_path: Path, hostile_mode: str) -> None:
    _repo_dir, sha, reader = _make_demo_fixture(tmp_path)
    sf = _make_session_factory()
    _, _, _, _, prop_id = _seed_investigation_and_proposal(sf, sha)

    state = run_remediation_proposal(
        proposal_id=prop_id,
        session_factory=sf,
        provider=FakeRemediationProvider(mode=hostile_mode),
        llm_enabled=True,
        source_reader=reader,
        clock=CLOCK,
    )
    assert state["final_status"] == ProposalStatus.REJECTED.value
    with sf() as db:
        val_rows = list(db.scalars(select(PatchValidationResult).where(PatchValidationResult.proposal_id == prop_id)))
        assert len(val_rows) == 9
        assert any(not v.passed for v in val_rows)


@pytest.mark.anyio
async def test_worker_handler_ack_retry_and_dlq() -> None:
    class _FakeMsg:
        def __init__(self, body: bytes, headers: dict[str, Any] | None = None) -> None:
            self.body = body
            self.headers = headers or {}
            self.correlation_id = "corr-1"
            self.acked = False

        async def ack(self) -> None:
            self.acked = True

    class _FakeTransport:
        def __init__(self) -> None:
            self.topology = RemediationTopology(retry_tiers_seconds=(5, 30))
            self.retries: list[dict[str, Any]] = []
            self.dlqs: list[dict[str, Any]] = []

        async def publish_retry(self, **kwargs: Any) -> None:
            self.retries.append(kwargs)

        async def publish_dead_letter(self, **kwargs: Any) -> None:
            self.dlqs.append(kwargs)

    transport = _FakeTransport()

    bad_msg = _FakeMsg(b"{not-json")
    assert await handle_remediation_message(bad_msg, transport=transport) == "dlq"  # type: ignore[arg-type]
    assert bad_msg.acked is True and len(transport.dlqs) == 1

    def _broken_sf():
        raise RuntimeError("db down")

    retry_msg = _FakeMsg(json.dumps({"proposal_id": 999}).encode(), headers={"x-retry-count": 0})
    assert await handle_remediation_message(retry_msg, transport=transport, session_factory=_broken_sf) == "retried"  # type: ignore[arg-type]
    assert retry_msg.acked is True and transport.retries[0]["tier_seconds"] == 5

    dlq_msg = _FakeMsg(json.dumps({"proposal_id": 999}).encode(), headers={"x-retry-count": 2})
    assert await handle_remediation_message(dlq_msg, transport=transport, session_factory=_broken_sf) == "dlq"  # type: ignore[arg-type]
    assert dlq_msg.acked is True and len(transport.dlqs) == 2
