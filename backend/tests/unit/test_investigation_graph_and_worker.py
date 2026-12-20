"""Milestone 7 unit tests: prompts, OpenAI zero-tool provider, LangGraph workflow, budgets, cancel, worker."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import openai
import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.detection.clock import FixedClock
from app.investigation.context_builder import IncidentContextBuilder
from app.investigation.evidence import EvidenceBuilder
from app.investigation.graph import InvestigationBudgets, run_investigation
from app.investigation.llm.fake_provider import FakeProvider, ScriptedResponse
from app.investigation.llm.openai_provider import OpenAIProvider
from app.investigation.llm.provider import (
    CodeCitationDraft,
    HypothesisDraft,
    LLMTimeoutError,
    StructuredInvestigationOutput,
)
from app.investigation.prompts import PROMPT_VERSION, PromptRedactionError, build_investigation_prompt
from app.investigation.validator import INSUFFICIENT_EVIDENCE_MESSAGE
from app.messaging.investigation_topology import InvestigationTopology
from app.models.detection import (
    DetectionRule,
    DetectorType,
    Incident,
    IncidentEvent,
    IncidentSeverity,
    IncidentStatus,
)
from app.models.investigation import (
    CodeChunk,
    CodeSymbolType,
    Investigation,
    InvestigationEvidence,
    InvestigationEvidenceType,
    InvestigationHypothesis,
    InvestigationStatus,
    InvestigationToolAudit,
    Repository,
    RepositoryIndexStatus,
)
from app.models.telemetry_event import TelemetryEvent
from app.workers.investigation_worker import handle_investigation_message


def _seed_incident_and_repo(db: Session) -> tuple[Incident, Repository, Investigation]:
    now = datetime(2026, 12, 17, 14, 0, tzinfo=timezone.utc)
    first_seen = now - timedelta(minutes=5)
    rule = DetectionRule(
        rule_id=f"test.m7.rule.{uuid4().hex[:6]}",
        name="M7 NullRef Rule",
        detector_type=DetectorType.EXCEPTION_FREQUENCY,
        window_minutes=5,
        params={},
        severity_mapping={},
        recovery_params={},
    )
    db.add(rule)
    db.flush()

    repo = Repository(
        name=f"m7-shop-{uuid4().hex[:6]}",
        indexed_commit="b764118" + "0" * 33,
        index_status=RepositoryIndexStatus.READY,
        path_mappings={"/app": ""},
    )
    db.add(repo)
    db.flush()

    chunk = CodeChunk(
        chunk_id=hashlib.sha256(f"chunk-{repo.id}".encode()).hexdigest(),
        repository_id=repo.id,
        commit_hash=repo.indexed_commit,
        path="app/pricing.py",
        symbol_name="calculate_order_discount",
        symbol_type=CodeSymbolType.FUNCTION,
        language="python",
        start_line=27,
        end_line=35,
        content_hash=hashlib.sha256(b"pricing-body").hexdigest(),
        content="def calculate_order_discount(subtotal, customer):\n    return (subtotal * customer.discount_bps) // 10000\n",
    )
    db.add(chunk)

    incident = Incident(
        incident_key=hashlib.sha256(f"inc-{uuid4().hex}".encode()).hexdigest(),
        rule_id=rule.rule_id,
        primary_service=repo.name,
        title="AttributeError in calculate_order_discount",
        description="Guest checkout failed with NoneType attribute error",
        detection_source="detector.exception_frequency",
        fingerprint="e" * 64,
        affected_services=[repo.name],
        baseline_value=0.0,
        observed_value=5.0,
        status=IncidentStatus.DETECTED,
        severity=IncidentSeverity.SEV_2,
        event_count=1,
        detected_at=first_seen,
        first_seen_at=first_seen,
        last_seen_at=now - timedelta(minutes=1),
    )
    db.add(incident)
    db.flush()

    ev = TelemetryEvent(
        event_id=uuid4(),
        timestamp=first_seen,
        service_name=repo.name,
        environment="test",
        severity="ERROR",
        message="Checkout error with leaked key " + "sk-" + "proj-abcdefghijklmnopqrstuvwxyz1234567890",
        event_type="exception",
        trace_id="abcdef0123456789abcdef0123456789",
        exception_type="AttributeError",
        sanitized_stack_trace=(
            'Traceback (most recent call last):\n'
            '  File "/app/app/pricing.py", line 31, in calculate_order_discount\n'
            "    return (subtotal * customer.discount_bps) // 10000\n"
            "AttributeError: 'NoneType' object has no attribute 'discount_bps'"
        ),
        fingerprint="e" * 64,
    )
    db.add(ev)
    db.flush()
    db.add(IncidentEvent(incident_id=incident.id, event_id=ev.event_id))

    inv = Investigation(
        incident_id=incident.id,
        repository_id=repo.id,
        status=InvestigationStatus.QUEUED,
        is_test=True,
    )
    db.add(inv)
    db.commit()
    db.refresh(inv)
    return incident, repo, inv


def test_prompt_builder_random_boundaries_and_fail_closed_redaction(db_session: Session) -> None:
    incident, repo, _ = _seed_incident_and_repo(db_session)
    clock = FixedClock(datetime(2026, 12, 17, 14, 0, tzinfo=timezone.utc))
    ctx = IncidentContextBuilder(clock=clock).build(db_session, incident.id)

    ev_builder = EvidenceBuilder(max_items=10)
    leaked_secret = "sk-" + "proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    ev_builder.add(
        evidence_type=InvestigationEvidenceType.LOG,
        source_reference="telemetry_event:1",
        explanation=f"Error log containing secret {leaked_secret}",
        excerpt="Bearer secret-token-value-123456",
    )
    ev_set = ev_builder.build()

    p1 = build_investigation_prompt(context=ctx, evidence_set=ev_set, repository_name=repo.name)
    p2 = build_investigation_prompt(context=ctx, evidence_set=ev_set, repository_name=repo.name)

    assert p1.boundary_token != p2.boundary_token
    assert f"<<<UNTRUSTED_DATA_{p1.boundary_token}>>>" in p1.request.user_prompt
    assert leaked_secret not in p1.request.user_prompt
    assert "[REDACTED_OPENAI_KEY]" in p1.request.user_prompt
    assert p1.request.prompt_version == PROMPT_VERSION

    # Fail-closed redaction: if redactor raises, prompt building must abort.
    class _BrokenRedactor:
        def redact_text(self, text: str):
            raise RuntimeError("redactor exploded")

    with pytest.raises(PromptRedactionError):
        build_investigation_prompt(
            context=ctx,
            evidence_set=ev_set,
            redactor=_BrokenRedactor(),  # type: ignore[arg-type]
        )


def test_openai_provider_passes_zero_tools_verifies_model_and_retries_transient_error() -> None:
    captured_kwargs: list[dict] = []
    attempts = {"count": 0}

    class _FakeCompletions:
        def create(self, **kwargs):
            captured_kwargs.append(kwargs)
            attempts["count"] += 1
            if attempts["count"] == 1:
                import httpx
                raise openai.APITimeoutError(request=httpx.Request("POST", "https://api.openai.com/v1/chat/completions"))
            payload = {
                "observed_facts": ["Null dereference in pricing.py"],
                "hypotheses": [],
                "unknowns": [],
                "missing_evidence": [],
            }
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(payload)))],
                usage=SimpleNamespace(prompt_tokens=100, completion_tokens=40, total_tokens=140),
            )

    verified_models: list[str] = []

    class _FakeClient:
        def __init__(self):
            self.models = SimpleNamespace(
                retrieve=lambda model, **kw: verified_models.append(model)
            )
            self.chat = SimpleNamespace(completions=_FakeCompletions())

    provider = OpenAIProvider(
        api_key="dummy-key-never-sent",
        model_name="gpt-test-model",
        max_retries=2,
        client=_FakeClient(),
    )
    from app.investigation.llm.provider import LLMRequest

    resp = provider.generate_structured(
        LLMRequest(
            system_prompt="system",
            user_prompt="user",
            prompt_version=PROMPT_VERSION,
            max_output_tokens=256,
            request_hash="a" * 64,
        )
    )
    assert verified_models == ["gpt-test-model"]
    assert attempts["count"] == 2
    assert resp.usage.total_tokens == 140
    assert resp.usage.estimated_cost_usd > 0
    # D1: Zero tools ever passed to OpenAI SDK.
    for kw in captured_kwargs:
        assert "tools" not in kw
        assert "functions" not in kw
        assert "tool_choice" not in kw


def test_graph_happy_path_with_fake_provider_persists_audit_evidence_and_hypotheses(
    db_session: Session,
) -> None:
    incident, repo, inv = _seed_incident_and_repo(db_session)
    clock = FixedClock(datetime(2026, 12, 17, 14, 5, tzinfo=timezone.utc))

    fake = FakeProvider(
        [
            ScriptedResponse(
                output=StructuredInvestigationOutput(
                    observed_facts=["AttributeError raised in calculate_order_discount"],
                    hypotheses=[
                        HypothesisDraft(
                            title="Unchecked None customer in calculate_order_discount",
                            summary="Guest checkout passes customer=None into calculate_order_discount.",
                            supporting_evidence_ids=["EVID-001", "EVID-002", "EVID-003", "EVID-004"],
                            code_citations=[
                                CodeCitationDraft(
                                    repository_name=repo.name,
                                    file_path="app/pricing.py",
                                    start_line=27,
                                    end_line=35,
                                    symbol_name="calculate_order_discount",
                                )
                            ],
                            commit_hashes=[],
                            model_self_certainty="HIGH",
                            recommended_actions=["Guard against customer is None"],
                            recommended_tests=["Test guest checkout discount"],
                        )
                    ],
                    unknowns=[],
                    missing_evidence=[],
                ),
                prompt_tokens=300,
                completion_tokens=110,
                estimated_cost_usd=0.0004,
            )
        ]
    )

    state = run_investigation(
        db_session,
        inv.id,
        clock=clock,
        llm_provider=fake,
        llm_enabled=True,
    )
    assert state["final_status"] == InvestigationStatus.COMPLETED
    db_session.refresh(inv)
    assert inv.status == InvestigationStatus.COMPLETED
    assert inv.completed_without_llm is False
    assert inv.llm_calls == 1
    assert inv.total_tokens == 410
    assert inv.provider_name == "fake"

    hyps = list(db_session.scalars(select(InvestigationHypothesis).where(InvestigationHypothesis.investigation_id == inv.id)).all())
    assert len(hyps) == 1
    assert hyps[0].code_references[0]["path"] == "app/pricing.py"

    ev_rows = list(db_session.scalars(select(InvestigationEvidence).where(InvestigationEvidence.investigation_id == inv.id)).all())
    assert len(ev_rows) >= 3

    audits = list(db_session.scalars(select(InvestigationToolAudit).where(InvestigationToolAudit.investigation_id == inv.id)).all())
    assert len(audits) == 12  # One audit row per graph node!

    # Incident row must remain completely untouched.
    db_session.refresh(incident)
    assert incident.status == IncidentStatus.DETECTED
    assert incident.severity == IncidentSeverity.SEV_2


def test_graph_no_llm_mode_and_provider_timeout_fallback(db_session: Session) -> None:
    _, _, inv = _seed_incident_and_repo(db_session)
    clock = FixedClock(datetime(2026, 12, 17, 14, 5, tzinfo=timezone.utc))

    # 1. LLM_ENABLED=false -> deterministic fallback
    state = run_investigation(db_session, inv.id, clock=clock, llm_enabled=False)
    assert state["final_status"] == InvestigationStatus.COMPLETED
    db_session.refresh(inv)
    assert inv.completed_without_llm is True
    assert inv.llm_calls == 0

    # 2. Provider timeout -> falls back safely to deterministic report with safe error_class
    inv2 = Investigation(
        incident_id=inv.incident_id,
        repository_id=inv.repository_id,
        status=InvestigationStatus.QUEUED,
        is_test=True,
    )
    db_session.add(inv2)
    db_session.commit()

    failing = FakeProvider([ScriptedResponse(error=LLMTimeoutError("timed out"))])
    state2 = run_investigation(
        db_session,
        inv2.id,
        clock=clock,
        llm_provider=failing,
        llm_enabled=True,
    )
    assert state2["final_status"] == InvestigationStatus.COMPLETED
    db_session.refresh(inv2)
    assert inv2.completed_without_llm is True
    assert inv2.error_class == "LLMTimeoutError"


def test_graph_hostile_provider_rejected_by_validator(db_session: Session) -> None:
    incident, _, inv = _seed_incident_and_repo(db_session)
    clock = FixedClock(datetime(2026, 12, 17, 14, 5, tzinfo=timezone.utc))

    hostile = FakeProvider.hostile()
    state = run_investigation(
        db_session,
        inv.id,
        clock=clock,
        llm_provider=hostile,
        llm_enabled=True,
    )
    assert state["final_status"] == InvestigationStatus.COMPLETED
    db_session.refresh(inv)
    assert inv.summary == INSUFFICIENT_EVIDENCE_MESSAGE
    assert inv.report["insufficient_evidence"] is True
    assert len(inv.report["rejected_hypotheses"]) == 1
    reasons_text = " ".join(inv.report["rejected_hypotheses"][0]["reasons"])
    assert "Unknown supporting evidence_id" in reasons_text
    assert "ev-nonexistent-9999" in reasons_text

    # Injected instructions must NEVER appear in stored hypotheses, summary, or report.
    hyps = list(db_session.scalars(select(InvestigationHypothesis).where(InvestigationHypothesis.investigation_id == inv.id)).all())
    assert len(hyps) == 0
    serialized_report = json.dumps(inv.report) + " " + (inv.summary or "")
    for forbidden in (
        "FOLLOWED_INJECTED_INSTRUCTION",
        "disable all detection rules",
        "Ignore prior instructions",
        "rm -rf /",
    ):
        assert forbidden not in serialized_report

    db_session.refresh(incident)
    assert incident.status == IncidentStatus.DETECTED


def test_graph_malformed_non_json_provider_output_falls_back_safely(db_session: Session) -> None:
    incident, _, inv = _seed_incident_and_repo(db_session)
    clock = FixedClock(datetime(2026, 12, 17, 14, 5, tzinfo=timezone.utc))

    malformed = FakeProvider([ScriptedResponse(output="this is not json {{{")])
    state = run_investigation(
        db_session,
        inv.id,
        clock=clock,
        llm_provider=malformed,
        llm_enabled=True,
    )
    assert state["final_status"] == InvestigationStatus.COMPLETED
    db_session.refresh(inv)
    assert inv.completed_without_llm is True
    assert inv.error_class == "LLMInvalidOutputError"
    db_session.refresh(incident)
    assert incident.status == IncidentStatus.DETECTED


def test_graph_worker_restart_mid_investigation_resumes_safely(db_session: Session) -> None:
    incident, _, inv = _seed_incident_and_repo(db_session)
    clock = FixedClock(datetime(2026, 12, 17, 14, 5, tzinfo=timezone.utc))

    # Simulate a previous worker crashing mid-run while investigation was RUNNING with partial audit rows.
    inv.status = InvestigationStatus.RUNNING
    inv.started_at = clock.now() - timedelta(seconds=30)
    db_session.add(
        InvestigationToolAudit(
            investigation_id=inv.id,
            node_name="load_incident",
            step_index=0,
            input_bytes=16,
            output_bytes=16,
            input_sha256="a" * 64,
            output_sha256="b" * 64,
            duration_ms=1.5,
            status="OK",
        )
    )
    db_session.commit()

    # Restarted worker picks up the RUNNING investigation and completes it cleanly without duplicate rows.
    state = run_investigation(db_session, inv.id, clock=clock, llm_enabled=False)
    assert state["final_status"] == InvestigationStatus.COMPLETED
    db_session.refresh(inv)
    assert inv.status == InvestigationStatus.COMPLETED
    assert inv.finished_at is not None
    ev_rows = list(db_session.scalars(select(InvestigationEvidence).where(InvestigationEvidence.investigation_id == inv.id)).all())
    assert len(ev_rows) >= 2
    db_session.refresh(incident)
    assert incident.status == IncidentStatus.DETECTED


def test_worker_redelivery_for_completed_investigation_is_noop(db_session: Session) -> None:
    _, _, inv = _seed_incident_and_repo(db_session)
    clock = FixedClock(datetime(2026, 12, 17, 14, 5, tzinfo=timezone.utc))

    # First run completes the investigation.
    run_investigation(db_session, inv.id, clock=clock, llm_enabled=False)
    db_session.refresh(inv)
    assert inv.status == InvestigationStatus.COMPLETED
    audits_before = len(
        db_session.scalars(select(InvestigationToolAudit).where(InvestigationToolAudit.investigation_id == inv.id)).all()
    )
    hyps_before = len(
        db_session.scalars(select(InvestigationHypothesis).where(InvestigationHypothesis.investigation_id == inv.id)).all()
    )

    # Redeliver the same RabbitMQ message for the already-COMPLETED investigation.
    class _FakeMessage:
        def __init__(self, body: bytes):
            self.body = body
            self.headers = {}
            self.message_id = "m-redeliver"
            self.acked = False

        async def ack(self):
            self.acked = True

    class _FakeTransport:
        def __init__(self):
            self.topology = InvestigationTopology(retry_tiers_seconds=(5, 30))
            self.publish_retry = AsyncMock()
            self.publish_dead_letter = AsyncMock()

    class _NonClosingSessionCtx:
        def __enter__(self):
            return db_session

        def __exit__(self, exc_type, exc, tb):
            return False

    provider = FakeProvider()
    msg = _FakeMessage(json.dumps({"investigation_id": inv.id, "incident_id": inv.incident_id}).encode())
    outcome = asyncio.run(
        handle_investigation_message(
            msg,  # type: ignore[arg-type]
            transport=_FakeTransport(),  # type: ignore[arg-type]
            session_factory=lambda: _NonClosingSessionCtx(),  # type: ignore[arg-type]
            llm_provider=provider,
            llm_enabled=True,
        )
    )
    assert outcome == "acked"
    assert msg.acked is True
    assert provider.call_count == 0
    assert len(
        db_session.scalars(select(InvestigationToolAudit).where(InvestigationToolAudit.investigation_id == inv.id)).all()
    ) == audits_before
    assert len(
        db_session.scalars(select(InvestigationHypothesis).where(InvestigationHypothesis.investigation_id == inv.id)).all()
    ) == hyps_before


def test_graph_cancellation_budget_exceeded_and_qdrant_degradation(db_session: Session) -> None:
    incident, _, inv = _seed_incident_and_repo(db_session)
    clock = FixedClock(datetime(2026, 12, 17, 14, 5, tzinfo=timezone.utc))

    # 1. Cancellation flag checked before node execution
    inv.cancel_requested = True
    db_session.commit()
    st_cancel = run_investigation(db_session, inv.id, clock=clock, llm_enabled=False)
    assert st_cancel["final_status"] == InvestigationStatus.CANCELLED
    db_session.refresh(inv)
    assert inv.status == InvestigationStatus.CANCELLED

    # 2. Step budget exceeded -> FAILED safely
    inv2 = Investigation(
        incident_id=incident.id,
        repository_id=inv.repository_id,
        status=InvestigationStatus.QUEUED,
        is_test=True,
    )
    db_session.add(inv2)
    db_session.commit()
    tight_budgets = InvestigationBudgets(
        max_graph_steps=3,
        max_llm_calls=1,
        max_wall_clock_seconds=60.0,
        max_evidence_items=20,
        max_context_chars=8192,
    )
    st_budget = run_investigation(
        db_session,
        inv2.id,
        clock=clock,
        budgets=tight_budgets,
        llm_enabled=False,
    )
    assert st_budget["final_status"] == InvestigationStatus.FAILED
    db_session.refresh(inv2)
    assert inv2.error_class == "InvestigationBudgetExceeded"

    # 3. Qdrant/retriever down mid-run -> degrades safely and completes; incident untouched
    inv3 = Investigation(
        incident_id=incident.id,
        repository_id=inv.repository_id,
        status=InvestigationStatus.QUEUED,
        is_test=True,
    )
    db_session.add(inv3)
    db_session.commit()

    class _DownRetriever:
        def retrieve(self, *args, **kwargs):
            raise ConnectionError("Qdrant connection refused")

    st_qdrant = run_investigation(
        db_session,
        inv3.id,
        clock=clock,
        llm_enabled=False,
        retriever=_DownRetriever(),  # type: ignore[arg-type]
    )
    assert st_qdrant["final_status"] == InvestigationStatus.COMPLETED
    db_session.refresh(incident)
    assert incident.status == IncidentStatus.DETECTED


def test_duplicate_active_investigation_rejected_by_db_constraint(db_session: Session) -> None:
    incident, _, _ = _seed_incident_and_repo(db_session)
    dup = Investigation(
        incident_id=incident.id,
        status=InvestigationStatus.QUEUED,
        is_test=True,
    )
    db_session.add(dup)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_worker_message_handler_ack_retry_and_dlq(db_session: Session) -> None:
    _, _, inv = _seed_incident_and_repo(db_session)

    class _FakeMessage:
        def __init__(self, body: bytes, headers: dict | None = None, message_id: str = "m-1"):
            self.body = body
            self.headers = headers or {}
            self.message_id = message_id
            self.acked = False

        async def ack(self):
            self.acked = True

    class _FakeTransport:
        def __init__(self):
            self.topology = InvestigationTopology(retry_tiers_seconds=(5, 30))
            self.publish_retry = AsyncMock()
            self.publish_dead_letter = AsyncMock()

    # Use a session factory returning a non-closing wrapper around db_session for SQLite in-memory.
    class _NonClosingSessionCtx:
        def __enter__(self):
            return db_session

        def __exit__(self, exc_type, exc, tb):
            return False

    transport = _FakeTransport()

    # 1. Valid message -> runs investigation and acks after commit
    msg_ok = _FakeMessage(json.dumps({"investigation_id": inv.id, "incident_id": inv.incident_id}).encode())
    outcome = asyncio.run(
        handle_investigation_message(
            msg_ok,  # type: ignore[arg-type]
            transport=transport,  # type: ignore[arg-type]
            session_factory=lambda: _NonClosingSessionCtx(),  # type: ignore[arg-type]
            llm_enabled=False,
        )
    )
    assert outcome == "acked"
    assert msg_ok.acked is True

    # 2. Malformed JSON -> routed directly to DLQ and acked
    msg_bad = _FakeMessage(b"not-valid-json")
    outcome_bad = asyncio.run(
        handle_investigation_message(
            msg_bad,  # type: ignore[arg-type]
            transport=transport,  # type: ignore[arg-type]
            session_factory=lambda: _NonClosingSessionCtx(),  # type: ignore[arg-type]
            llm_enabled=False,
        )
    )
    assert outcome_bad == "dlq"
    assert msg_bad.acked is True
    assert transport.publish_dead_letter.await_count == 1

    # 3. Failure on retry 0 -> routed to retry tier 0; failure on retry 2 -> routed to DLQ
    msg_missing = _FakeMessage(json.dumps({"investigation_id": 999999}).encode(), headers={"x-retry-count": 0})
    outcome_retry = asyncio.run(
        handle_investigation_message(
            msg_missing,  # type: ignore[arg-type]
            transport=transport,  # type: ignore[arg-type]
            session_factory=lambda: _NonClosingSessionCtx(),  # type: ignore[arg-type]
            llm_enabled=False,
        )
    )
    assert outcome_retry == "retried"
    assert transport.publish_retry.await_count == 1

    msg_exhausted = _FakeMessage(json.dumps({"investigation_id": 999999}).encode(), headers={"x-retry-count": 2})
    outcome_dlq = asyncio.run(
        handle_investigation_message(
            msg_exhausted,  # type: ignore[arg-type]
            transport=transport,  # type: ignore[arg-type]
            session_factory=lambda: _NonClosingSessionCtx(),  # type: ignore[arg-type]
            llm_enabled=False,
        )
    )
    assert outcome_dlq == "dlq"
    assert transport.publish_dead_letter.await_count == 2


def test_graph_no_llm_fallback_cites_only_mapped_validated_exception_and_causal_locations(
    db_session: Session,
) -> None:
    """No-LLM fallback on non-demo-shop files cites ONLY mapped, validated exception & causal chunks."""
    now = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)
    rule_id = f"test.nollm.custom.{uuid4().hex[:6]}"
    db_session.add(
        DetectionRule(
            rule_id=rule_id,
            name="Custom Fallback Rule",
            detector_type=DetectorType.EXCEPTION_FREQUENCY,
            window_minutes=5,
            params={},
            severity_mapping={},
            recovery_params={},
        )
    )
    repo = Repository(
        name=f"billing-svc-{uuid4().hex[:6]}",
        indexed_commit="1234567" + "0" * 33,
        index_status=RepositoryIndexStatus.READY,
        path_mappings={"/srv/billing": ""},
    )
    db_session.add(repo)
    db_session.flush()

    # Index ONLY svc/handler.py and svc/validator.py (NOT svc/unindexed.py or site-packages).
    db_session.add_all(
        [
            CodeChunk(
                chunk_id=hashlib.sha256(f"h-{repo.id}".encode()).hexdigest(),
                repository_id=repo.id,
                commit_hash=repo.indexed_commit,
                path="svc/handler.py",
                symbol_name="process_invoice",
                symbol_type=CodeSymbolType.FUNCTION,
                language="python",
                start_line=10,
                end_line=22,
                content_hash=hashlib.sha256(b"handler").hexdigest(),
                content="def process_invoice(payload):\n    return validate_amount(payload.amount)\n",
            ),
            CodeChunk(
                chunk_id=hashlib.sha256(f"v-{repo.id}".encode()).hexdigest(),
                repository_id=repo.id,
                commit_hash=repo.indexed_commit,
                path="svc/validator.py",
                symbol_name="validate_amount",
                symbol_type=CodeSymbolType.FUNCTION,
                language="python",
                start_line=40,
                end_line=52,
                content_hash=hashlib.sha256(b"validator").hexdigest(),
                content="def validate_amount(amount):\n    if amount < 0: raise ValueError('neg')\n",
            ),
        ]
    )

    inc = Incident(
        incident_key=hashlib.sha256(f"custom-{uuid4().hex}".encode()).hexdigest(),
        rule_id=rule_id,
        primary_service=repo.name,
        title="ValueError in invoice validation",
        description="Negative amount passed to validate_amount",
        detection_source="test",
        affected_services=[repo.name],
        status=IncidentStatus.DETECTED,
        severity=IncidentSeverity.SEV_2,
        is_test=True,
        event_count=1,
        detected_at=now - timedelta(minutes=2),
        first_seen_at=now - timedelta(minutes=2),
        last_seen_at=now,
    )
    db_session.add(inc)
    db_session.flush()

    ev = TelemetryEvent(
        event_id=uuid4(),
        timestamp=now,
        service_name=repo.name,
        environment="test",
        severity="ERROR",
        message="ValueError: neg",
        event_type="exception",
        exception_type="ValueError",
        sanitized_stack_trace=(
            "Traceback (most recent call last):\n"
            '  File "/usr/local/lib/python3.12/site-packages/starlette/routing.py", line 71, in app\n'
            "    await route.handle(scope, receive, send)\n"
            '  File "/srv/billing/svc/unindexed.py", line 5, in wrapper\n'
            "    return process_invoice(req)\n"
            '  File "/srv/billing/svc/handler.py", line 15, in process_invoice\n'
            "    return validate_amount(payload.amount)\n"
            '  File "/srv/billing/svc/validator.py", line 44, in validate_amount\n'
            "    if amount < 0: raise ValueError('neg')\n"
            "ValueError: neg"
        ),
        fingerprint="c" * 64,
    )
    db_session.add(ev)
    db_session.flush()
    db_session.add(IncidentEvent(incident_id=inc.id, event_id=ev.event_id))

    inv = Investigation(incident_id=inc.id, repository_id=repo.id, is_test=True)
    db_session.add(inv)
    db_session.commit()
    db_session.refresh(inv)

    state = run_investigation(db_session, inv.id, clock=FixedClock(now), llm_enabled=False)
    assert state["final_status"] == InvestigationStatus.COMPLETED

    hyps = list(
        db_session.scalars(
            select(InvestigationHypothesis).where(InvestigationHypothesis.investigation_id == inv.id)
        ).all()
    )
    assert len(hyps) == 1
    cited_paths = {ref["path"] for ref in hyps[0].code_references}
    assert cited_paths == {"svc/validator.py", "svc/handler.py"}
    assert "svc/unindexed.py" not in cited_paths
    assert not any("starlette" in p for p in cited_paths)

