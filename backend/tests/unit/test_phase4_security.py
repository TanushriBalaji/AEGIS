"""Milestone 9 security proof tests: zero tools, read-only git, secret exclusion, fake-secret leak proof."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.code_intelligence.provider import LocalGitProvider, RepositorySecurityError
from app.core.config import Settings
from app.core.security import create_access_token, hash_password
from app.detection.clock import FixedClock
from app.investigation.context_builder import IncidentContextBuilder
from app.investigation.evidence import EvidenceBuilder
from app.investigation.git_runner import ALLOWLISTED_SUBCOMMANDS, RestrictedGitRunner
from app.investigation.graph import run_investigation
from app.investigation.llm.fake_provider import FakeProvider, ScriptedResponse
from app.investigation.llm.openai_provider import OpenAIProvider
from app.investigation.llm.provider import (
    HypothesisDraft,
    LLMRequest,
    StructuredInvestigationOutput,
)
from app.investigation.prompts import build_investigation_prompt
from app.models.detection import (
    DetectionRule,
    DetectorType,
    Incident,
    IncidentEvent,
    IncidentSeverity,
    IncidentStatus,
)
from app.models.investigation import (
    Investigation,
    InvestigationEvidence,
    InvestigationEvidenceType,
    InvestigationStatus,
)
from app.models.telemetry_event import TelemetryEvent
from app.models.user import User

FAKE_SECRET_CANARY = "sk-" + "proj-FAKESECRETPROOF999999999999999999999"


def test_security_model_path_has_zero_callable_tools() -> None:
    """D1: LLMRequest and OpenAIProvider expose zero tool/function-calling mechanisms."""
    req_fields = set(LLMRequest.__dataclass_fields__.keys())
    for forbidden in ("tools", "functions", "tool_choice", "function_call"):
        assert forbidden not in req_fields

    src = inspect.getsource(OpenAIProvider.generate_structured)
    assert "tools=" not in src
    assert "functions=" not in src
    assert "tool_choice=" not in src


def test_security_git_runner_has_no_write_operations() -> None:
    """D5: RestrictedGitRunner allows strictly read-only subcommands and exposes no write methods."""
    expected_readonly = frozenset({"rev-parse", "log", "show", "diff", "cat-file", "ls-tree", "blame"})
    assert ALLOWLISTED_SUBCOMMANDS == expected_readonly
    for write_cmd in ("commit", "push", "pull", "fetch", "checkout", "reset", "clean", "branch", "merge", "rebase", "add", "rm", "apply", "config"):
        assert write_cmd not in ALLOWLISTED_SUBCOMMANDS
    src = inspect.getsource(RestrictedGitRunner)
    assert "shell=False" in src
    assert "core.hooksPath" in src


def test_security_path_traversal_symlink_escape_and_secret_file_exclusion(tmp_path: Path) -> None:
    """D6: Reject traversal, symlink escape, and skip files containing secrets."""
    outside = tmp_path / "outside.txt"
    outside.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")

    root = tmp_path / "repos"
    repo = root / "sec-repo"
    repo.mkdir(parents=True)
    import subprocess
    git_env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Sec Test",
        "GIT_AUTHOR_EMAIL": "sec@aegis.local",
        "GIT_COMMITTER_NAME": "Sec Test",
        "GIT_COMMITTER_EMAIL": "sec@aegis.local",
    }
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], env=git_env, check=True, capture_output=True)
    (repo / "clean.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "clean.py"], env=git_env, check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], env=git_env, check=True, capture_output=True)
    (repo / "leaked.py").write_text(f'API_KEY = "{FAKE_SECRET_CANARY}"\n', encoding="utf-8")
    (repo / ".env").write_text(f"OPENAI_API_KEY={FAKE_SECRET_CANARY}\n", encoding="utf-8")

    sym = repo / "escape_link.py"
    try:
        os.symlink(outside, sym)
    except OSError:
        pass

    provider = LocalGitProvider(repo_root=root)
    with pytest.raises(RepositorySecurityError):
        provider.resolve_repo_path("../outside")
    with pytest.raises(RepositorySecurityError):
        provider.resolve_repo_path("/etc/passwd")

    scan = provider.scan_files("sec-repo")
    rel_paths = {f.rel_path for f in scan.files}
    assert "clean.py" in rel_paths
    assert "leaked.py" not in rel_paths
    assert ".env" not in rel_paths
    assert "escape_link.py" not in rel_paths
    assert scan.skipped_counts.get("detected_secret", 0) >= 1
    assert scan.skipped_counts.get("symlink", 0) >= 1
    assert scan.skipped_counts.get("env_file", 0) >= 1


def test_security_openai_api_key_never_in_settings_repr() -> None:
    """Rule 2: OPENAI_API_KEY must be repr=False so it never appears in Settings repr/logs."""
    cfg = Settings(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_secret_key="x" * 40,
        rabbitmq_url="amqp://u:p@localhost:5672/v",
        rabbitmq_user="u",
        rabbitmq_password="p",
        rabbitmq_vhost="v",
        openai_api_key=FAKE_SECRET_CANARY,
    )
    assert FAKE_SECRET_CANARY not in repr(cfg)
    assert FAKE_SECRET_CANARY not in str(cfg)


def test_security_fake_secret_never_leaks_across_prompts_logs_evidence_report_or_api(
    client: TestClient,
    db_session: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Fake-secret end-to-end leak proof across prompts-as-logged, evidence, report, API, and app logs."""
    caplog.set_level(logging.DEBUG)
    now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
    user = User(
        email="secproof@aegis.test",
        hashed_password=hash_password("StrongPass!12345"),
        role="analyst",
        is_active=True,
    )
    db_session.add(user)
    rule_id = f"test.secproof.{uuid4().hex[:6]}"
    db_session.add(
        DetectionRule(
            rule_id=rule_id,
            name="Sec Proof Rule",
            detector_type=DetectorType.EXCEPTION_FREQUENCY,
            window_minutes=5,
            params={},
            severity_mapping={},
            recovery_params={},
        )
    )
    inc = Incident(
        incident_key=hashlib.sha256(f"sec-{uuid4().hex}".encode()).hexdigest(),
        rule_id=rule_id,
        primary_service="sec-svc",
        title="Failure during checkout",
        description="Error observed",
        detection_source="test",
        affected_services=["sec-svc"],
        status=IncidentStatus.DETECTED,
        severity=IncidentSeverity.SEV_2,
        is_test=True,
        detected_at=now,
        first_seen_at=now - timedelta(minutes=2),
        last_seen_at=now,
    )
    db_session.add(inc)
    db_session.flush()

    ev = TelemetryEvent(
        event_id=uuid4(),
        timestamp=now,
        service_name="sec-svc",
        environment="test",
        severity="ERROR",
        # Suppose a raw secret somehow entered an unredacted message
        message=f"Auth failure using token {FAKE_SECRET_CANARY}",
        event_type="log",
        fingerprint="a" * 64,
    )
    db_session.add(ev)
    db_session.flush()
    db_session.add(IncidentEvent(incident_id=inc.id, event_id=ev.event_id))

    inv = Investigation(
        incident_id=inc.id,
        status=InvestigationStatus.QUEUED,
        triggered_by=user.id,
        is_test=True,
    )
    db_session.add(inv)
    db_session.commit()
    db_session.refresh(inv)

    # 1. Verify prompt builder redacts the fake secret before sending to any LLM.
    ctx = IncidentContextBuilder(clock=FixedClock(now)).build(db_session, inc.id)
    eb = EvidenceBuilder(max_items=10)
    eb.add(
        evidence_type=InvestigationEvidenceType.LOG,
        source_reference=f"telemetry_event:{ev.event_id}",
        explanation="Log entry",
        excerpt=ev.message,
    )
    built = build_investigation_prompt(context=ctx, evidence_set=eb.build())
    assert FAKE_SECRET_CANARY not in built.request.user_prompt
    assert FAKE_SECRET_CANARY not in built.request.system_prompt
    assert "[REDACTED_OPENAI_KEY]" in built.request.user_prompt

    # 2. Run investigation with FakeProvider and inspect persisted DB rows + API responses + logs.
    captured_prompt_seen_by_model: list[str] = []

    def _capture_responder(req: LLMRequest) -> ScriptedResponse:
        captured_prompt_seen_by_model.append(req.user_prompt)
        return ScriptedResponse(
            output=StructuredInvestigationOutput(
                observed_facts=["Error observed in sec-svc"],
                hypotheses=[
                    HypothesisDraft(
                        title="Authentication token error in sec-svc",
                        summary="Service logged an authentication failure.",
                        supporting_evidence_ids=["EVID-001"],
                        model_self_certainty="LOW",
                    )
                ],
                unknowns=[],
                missing_evidence=[],
            )
        )

    run_investigation(
        db_session,
        inv.id,
        clock=FixedClock(now),
        llm_provider=FakeProvider(_capture_responder),
        llm_enabled=True,
    )

    # Model never received the raw secret!
    assert len(captured_prompt_seen_by_model) == 1
    assert FAKE_SECRET_CANARY not in captured_prompt_seen_by_model[0]

    # Check API responses (/investigations/{id}, /evidence, /report, /handoff)
    hdrs = {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}
    for ep in (
        f"/api/v1/investigations/{inv.id}",
        f"/api/v1/investigations/{inv.id}/evidence",
        f"/api/v1/investigations/{inv.id}/report",
        f"/api/v1/investigations/{inv.id}/handoff",
    ):
        resp = client.get(ep, headers=hdrs)
        assert resp.status_code == 200
        assert FAKE_SECRET_CANARY not in resp.text

    # Check persisted Investigation.report & summary
    db_session.refresh(inv)
    assert FAKE_SECRET_CANARY not in json.dumps(inv.report)
    assert FAKE_SECRET_CANARY not in (inv.summary or "")

    # Check all captured application logs
    for rec in caplog.records:
        assert FAKE_SECRET_CANARY not in rec.getMessage()
