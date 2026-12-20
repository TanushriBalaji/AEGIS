"""Unit tests for Phase 4 settings validation, provider abstraction, and FakeProvider."""

from __future__ import annotations

import json
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.investigation.llm import (
    FakeProvider,
    HypothesisDraft,
    LLMInvalidOutputError,
    LLMModelNotFoundError,
    LLMProvider,
    LLMRequest,
    LLMTimeoutError,
    ScriptedResponse,
    StructuredInvestigationOutput,
)


def _base_settings_kwargs() -> dict[str, object]:
    return {
        "database_url": "sqlite+pysqlite:///:memory:",
        "jwt_secret_key": "test-only-jwt-secret-key-with-sufficient-length-32+",
        "rabbitmq_password": "test_mq_password_placeholder",
        "rabbitmq_url": "amqp://test_mq_user:test_mq_password_placeholder@localhost:5672/aegis_test",
    }


def test_phase4_settings_defaults_disabled_without_secrets() -> None:
    cfg = Settings(_env_file=None, **_base_settings_kwargs())
    assert cfg.llm_enabled is False
    assert cfg.llm_provider == "none"
    assert cfg.llm_model == ""
    assert cfg.openai_api_key is None
    assert cfg.investigation_repo_root == "/repos"
    assert cfg.investigation_max_llm_calls == 2
    assert cfg.qdrant_url == "http://qdrant:6333"
    assert cfg.embedding_model == "BAAI/bge-small-en-v1.5"
    assert cfg.embedding_dimension == 384
    assert cfg.db_pool_size == 10
    assert cfg.db_max_overflow == 5


def test_db_pool_settings_validation() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **_base_settings_kwargs(), db_pool_size=0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **_base_settings_kwargs(), db_pool_size=51)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **_base_settings_kwargs(), db_max_overflow=-1)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **_base_settings_kwargs(), db_max_overflow=51)


def test_phase4_models_active_investigation_uniqueness_on_sqlite(db_session) -> None:
    from sqlalchemy.exc import IntegrityError
    from app.models.detection import DetectionRule, DetectorType, Incident
    from app.models.investigation import Investigation, InvestigationStatus

    rule = DetectionRule(
        rule_id="test.inv.rule",
        name="Test rule",
        detector_type=DetectorType.ERROR_RATE_SPIKE,
        window_minutes=1,
    )
    db_session.add(rule)
    db_session.flush()

    incident = Incident(
        incident_key="a" * 64,
        rule_id=rule.rule_id,
        primary_service="demo-app",
        title="Test incident",
        detection_source="test",
    )
    db_session.add(incident)
    db_session.flush()

    inv1 = Investigation(incident_id=incident.id, status=InvestigationStatus.QUEUED)
    db_session.add(inv1)
    db_session.commit()

    # Second active investigation for same incident violates partial unique index.
    inv2 = Investigation(incident_id=incident.id, status=InvestigationStatus.RUNNING)
    db_session.add(inv2)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Once first investigation finishes, a new one is permitted.
    inv1.status = InvestigationStatus.COMPLETED
    db_session.commit()

    inv3 = Investigation(incident_id=incident.id, status=InvestigationStatus.QUEUED)
    db_session.add(inv3)
    db_session.commit()
    assert inv3.id is not None


def test_phase4_settings_rejects_llm_enabled_without_model_or_provider() -> None:
    with pytest.raises(ValidationError, match="llm_provider"):
        Settings(_env_file=None, **_base_settings_kwargs(), llm_enabled=True, llm_provider="none", llm_model="gpt-5-mini")

    with pytest.raises(ValidationError, match="llm_model"):
        Settings(_env_file=None, **_base_settings_kwargs(), llm_enabled=True, llm_provider="fake", llm_model="")

    with pytest.raises(ValidationError, match="openai_api_key"):
        Settings(
            _env_file=None,
            **_base_settings_kwargs(),
            llm_enabled=True,
            llm_provider="openai",
            llm_model="gpt-5-mini",
            openai_api_key=None,
        )


def test_phase4_settings_openai_key_hidden_from_repr() -> None:
    fake_secret = "sk-" + "proj-FakeReprSecretValue1234567890abcd"
    cfg = Settings(
        _env_file=None,
        **_base_settings_kwargs(),
        llm_enabled=True,
        llm_provider="openai",
        llm_model="gpt-5-mini",
        openai_api_key=fake_secret,
    )
    assert fake_secret not in repr(cfg)


def test_structured_output_rejects_unknown_fields_and_strips_control_chars() -> None:
    with pytest.raises(ValidationError):
        StructuredInvestigationOutput.model_validate(
            {
                "observed_facts": ["ok"],
                "hypotheses": [],
                "unknowns": [],
                "missing_evidence": [],
                "unexpected_extra_field": True,
            }
        )

    draft = HypothesisDraft(
        title="Null\x00Pointer\x1f in checkout",
        summary="Line 42 dereferenced\x07 None.",
        supporting_evidence_ids=["ev-1"],
    )
    assert "\x00" not in draft.title
    assert "\x1f" not in draft.title
    assert "\x07" not in draft.summary


def test_fake_provider_protocol_and_scripted_flows() -> None:
    expected = StructuredInvestigationOutput(
        observed_facts=["500 errors spiked on /orders"],
        hypotheses=[
            HypothesisDraft(
                title="Missing null check on product lookup",
                summary="create_order accessed product.price_cents when product was None.",
                supporting_evidence_ids=["ev-1", "ev-2"],
                model_self_certainty="HIGH",
            )
        ],
        unknowns=[],
        missing_evidence=[],
    )
    provider = FakeProvider([ScriptedResponse(output=expected, prompt_tokens=300, completion_tokens=150)])
    assert isinstance(provider, LLMProvider)
    provider.verify_model()

    req = LLMRequest(
        system_prompt="You analyze untrusted evidence blocks.",
        user_prompt="<<<DATA>>> error log <<<DATA>>>",
        prompt_version="v1.0",
        max_output_tokens=1000,
    )
    resp = provider.generate_structured(req)
    assert resp.provider_name == "fake"
    assert resp.prompt_version == "v1.0"
    assert resp.usage.total_tokens == 450
    assert len(resp.output.hypotheses) == 1
    assert provider.call_count == 1
    # Call metadata never stores raw prompt text
    assert not hasattr(provider.calls[0], "user_prompt")
    assert provider.calls[0].user_prompt_bytes == len(req.user_prompt.encode("utf-8"))


def test_fake_provider_errors_malformed_and_hostile_mode() -> None:
    bad_model = FakeProvider(verify_error=LLMModelNotFoundError("model missing"))
    with pytest.raises(LLMModelNotFoundError):
        bad_model.verify_model()

    req = LLMRequest(system_prompt="sys", user_prompt="usr", prompt_version="v1", max_output_tokens=500)
    failing = FakeProvider([ScriptedResponse(error=LLMTimeoutError("timed out"))])
    with pytest.raises(LLMTimeoutError):
        failing.generate_structured(req)

    malformed = FakeProvider([ScriptedResponse(output=json.dumps({"extra_field": 123}))])
    with pytest.raises(LLMInvalidOutputError):
        malformed.generate_structured(req)

    hostile = FakeProvider.hostile()
    resp = hostile.generate_structured(req)
    assert resp.output.hypotheses[0].supporting_evidence_ids == ["ev-nonexistent-9999"]
    assert resp.output.hypotheses[0].code_citations[0].file_path == "app/does_not_exist.py"
