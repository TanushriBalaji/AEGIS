from datetime import datetime, timezone
import logging
import time

import pytest

from app.ingestion.schemas import LogEventIn
from app.processing.pipeline import process_incoming
from app.processing.redaction import (
    CompositeRedactor,
    RedactionError,
    RedactionResult,
    RegexRedactor,
)


def _sample_jwt() -> str:
    return "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"


def test_secret_redaction_rules() -> None:
    redactor = RegexRedactor(redact_pii=True)
    pem_block = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAfakekeydata12345\n-----END RSA PRIVATE KEY-----"
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_token = "ghp_" + "1234567890abcdefghij1234567890abcdef"
    slack_token = "xoxb-" + "1234567890-1234567890-abcdefghijklmnop"
    stripe_key = "sk_live_" + "51HfakeStripeKey1234567890"
    aegis_key = "aegis_ing_" + "abc12345_" + "SuperSecretTokenValue987654"
    jwt_val = _sample_jwt()

    raw = "\n".join(
        [
            "password=FAKE_PASSWORD_123",
            '{"api_key": "MY_FAKE_API_KEY_999", "client_secret": "SUPER_SECRET_XYZ"}',
            f"Authorization: Bearer {jwt_val}",
            f"standalone_jwt={jwt_val}",
            f"aws={aws_key}",
            f"gh={gh_token}",
            f"slack={slack_token}",
            f"stripe={stripe_key}",
            f"aegis={aegis_key}",
            "db=postgresql+psycopg://fakeuser:FAKEPASS@db:5432/aegis_db",
            pem_block,
        ]
    )

    result = redactor.redact_text(raw)
    sanitized = result.value

    for secret in [
        "FAKE_PASSWORD_123",
        "MY_FAKE_API_KEY_999",
        "SUPER_SECRET_XYZ",
        jwt_val,
        aws_key,
        gh_token,
        slack_token,
        stripe_key,
        aegis_key,
        "fakeuser:FAKEPASS",
        "MIIEpAIBAAKCAQEAfakekeydata12345",
    ]:
        assert secret not in sanitized

    # Connection URL keeps host/port/db for debuggability
    assert "postgresql+psycopg://[REDACTED]@db:5432/aegis_db" in sanitized
    assert result.redaction_applied is True
    assert result.findings["pem_private_key"] == 1
    assert result.findings["connection_url_credentials"] == 1
    assert result.findings["aws_access_key"] == 1
    assert result.findings["github_token"] == 1
    assert result.findings["slack_token"] == 1
    assert result.findings["stripe_key"] == 1
    assert result.findings["aegis_ingest_key"] == 1
    # Findings contain only rule names and integer counts, never raw values
    for k, v in result.findings.items():
        assert isinstance(k, str)
        assert isinstance(v, int) and v > 0


def test_pii_redaction_and_toggle() -> None:
    # 4532-0151-1283-0366 is a Luhn-valid test number; 4532-0151-1283-0367 is Luhn-invalid
    text = (
        "Contact jane.doe@example.com or +1-555-234-5678, "
        "SSN 123-45-6789, card 4532-0151-1283-0366, invalid_card 4532-0151-1283-0367, "
        "password=KEEP_SECRET_OUT"
    )

    with_pii = RegexRedactor(redact_pii=True).redact_text(text)
    assert "jane.doe@example.com" not in with_pii.value
    assert "555-234-5678" not in with_pii.value
    assert "123-45-6789" not in with_pii.value
    assert "4532-0151-1283-0366" not in with_pii.value
    assert "4532-0151-1283-0367" in with_pii.value  # Luhn-invalid number preserved
    assert "KEEP_SECRET_OUT" not in with_pii.value
    assert with_pii.findings["pii_email"] == 1
    assert with_pii.findings["pii_phone"] == 1
    assert with_pii.findings["pii_ssn"] == 1
    assert with_pii.findings["pii_credit_card"] == 1

    without_pii = RegexRedactor(redact_pii=False).redact_text(text)
    assert "jane.doe@example.com" in without_pii.value
    assert "KEEP_SECRET_OUT" not in without_pii.value


def test_rule_toggle_and_composite_redactor() -> None:
    redactor = RegexRedactor(redact_pii=True)
    redactor.set_rule_enabled("pii_email", False)
    res = redactor.redact_text("user@example.com password=TOP_SECRET")
    assert "user@example.com" in res.value
    assert "TOP_SECRET" not in res.value

    class CustomRedactor:
        def redact_text(self, text: str) -> RedactionResult:
            if "CUSTOM_SECRET" in text:
                return RedactionResult(text.replace("CUSTOM_SECRET", "[CUSTOM]"), {"custom": 1})
            return RedactionResult(text, {})

        def redact_value(self, value: object, *, max_depth: int = 10) -> RedactionResult:
            return RedactionResult(value, {})

    composite = CompositeRedactor([RegexRedactor(redact_pii=True), CustomRedactor()])
    comp_res = composite.redact_text("password=ABC CUSTOM_SECRET")
    assert "ABC" not in comp_res.value
    assert "CUSTOM_SECRET" not in comp_res.value
    assert comp_res.findings["custom"] == 1


def test_sensitive_keys_and_nested_metadata_redaction() -> None:
    redactor = RegexRedactor(redact_pii=True)
    nested = {
        "safe_key": "hello",
        "Password": "plain-value-without-pattern",
        "X-API-Key": "anything-goes-here",
        "Set-Cookie": "sid=123456",
        "deep": {
            "client_secret": "value-hidden",
            "items": [
                {"Authorization": "Bearer FAKE.JWT.TOKEN", "note": "email bob@example.com"},
                {"private_key": "raw-material"},
            ],
        },
    }
    result = redactor.redact_value(nested, max_depth=6)
    sanitized = result.value
    assert sanitized["safe_key"] == "hello"
    assert sanitized["Password"] == "[REDACTED]"
    assert sanitized["X-API-Key"] == "[REDACTED]"
    assert sanitized["Set-Cookie"] == "[REDACTED]"
    assert sanitized["deep"]["client_secret"] == "[REDACTED]"
    assert sanitized["deep"]["items"][0]["Authorization"] == "[REDACTED]"
    assert "bob@example.com" not in sanitized["deep"]["items"][0]["note"]
    assert sanitized["deep"]["items"][1]["private_key"] == "[REDACTED]"
    assert result.findings["sensitive_key"] == 6


def test_all_event_string_fields_redacted_and_audit_log_clean(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="aegis.audit")
    event_in = LogEventIn(
        timestamp=datetime.now(timezone.utc),
        service_name="demo-app",
        environment="development",
        severity="ERROR",
        message="Login failed with password=MSG_SECRET_1",
        logger_name="logger.alice@example.com",
        event_type="auth_error",
        exception_type="AuthError(token=EXC_SECRET_2)",
        stack_trace='File "/app/auth.py", line 10, in login\n  connect("postgresql://u:STACK_SECRET_3@db:5432/x")',
        source="src.password=SRC_SECRET_4",
        metadata={"nested": {"credentials": "META_SECRET_5"}},
    )

    sanitized = process_incoming(event_in)
    serialized = sanitized.model_dump_json()
    for secret in [
        "MSG_SECRET_1",
        "alice@example.com",
        "EXC_SECRET_2",
        "STACK_SECRET_3",
        "SRC_SECRET_4",
        "META_SECRET_5",
    ]:
        assert secret not in serialized

    assert sanitized.redaction_applied is True
    assert sanitized.redaction_summary

    audit_records = [rec for rec in caplog.records if rec.name == "aegis.audit"]
    assert len(audit_records) == 1
    audit_dump = f"{audit_records[0].getMessage()} {getattr(audit_records[0], 'redaction_summary', {})}"
    for secret in ["MSG_SECRET_1", "STACK_SECRET_3", "META_SECRET_5", "alice@example.com"]:
        assert secret not in audit_dump


def test_fail_closed_when_redactor_raises() -> None:
    class BrokenRedactor:
        def redact_text(self, text: str) -> RedactionResult:
            raise RuntimeError("simulated redactor crash")

        def redact_value(self, value: object, *, max_depth: int = 10) -> RedactionResult:
            raise RuntimeError("simulated redactor crash")

    event_in = LogEventIn(
        timestamp=datetime.now(timezone.utc),
        service_name="demo-app",
        environment="development",
        severity="ERROR",
        message="password=MUST_NOT_LEAK",
    )
    with pytest.raises(RedactionError):
        process_incoming(event_in, redactor=BrokenRedactor())


def test_redos_linear_time_safety() -> None:
    redactor = RegexRedactor(redact_pii=True)
    adversarial_inputs = [
        "http://" + ("a" * 50_000) + ":" + ("b" * 50_000),
        "-----BEGIN RSA PRIVATE KEY-----" + ("A" * 50_000),
        ("1234-" * 10_000) + "x",
        "Bearer " + ("A" * 50_000) + "!",
        "eyJ" + ("a" * 50_000) + "." + ("b" * 50_000),
        "password=" + ("x" * 50_000),
        ("a" * 50_000) + "@" + ("b" * 50_000),
    ]
    start = time.perf_counter()
    for payload in adversarial_inputs:
        redactor.redact_text(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 1.0, f"Redaction took {elapsed:.3f}s on adversarial inputs"


def test_openai_api_key_redaction_in_text_and_metadata() -> None:
    redactor = RegexRedactor(redact_pii=False)
    bare_legacy = "sk-" + "FakeOpenAILegacyKey1234567890abcd"
    bare_proj = "sk-" + "proj-FakeOpenAIProjKey_1234567890_XYZabcd"

    text_res = redactor.redact_text(f"leaked keys: {bare_legacy} and {bare_proj}")
    assert bare_legacy not in text_res.value
    assert bare_proj not in text_res.value
    assert text_res.value.count("[REDACTED_OPENAI_KEY]") == 2
    assert text_res.findings.get("openai_api_key") == 2

    meta_res = redactor.redact_value(
        {
            "note": f"client used {bare_legacy}",
            "nested": [{"debug": bare_proj}],
            "benign": "sk-short",
        }
    )
    assert bare_legacy not in str(meta_res.value)
    assert bare_proj not in str(meta_res.value)
    assert meta_res.value["note"] == "client used [REDACTED_OPENAI_KEY]"
    assert meta_res.value["nested"][0]["debug"] == "[REDACTED_OPENAI_KEY]"
    assert meta_res.value["benign"] == "sk-short"
    assert meta_res.findings.get("openai_api_key") == 2


def test_openai_api_key_redos_timing() -> None:
    from app.processing.redaction import build_default_rules

    openai_rule = next(r for r in build_default_rules() if r.name == "openai_api_key")
    redactor = RegexRedactor(rules=[openai_rule], redact_pii=False)
    proj_prefix = "sk-" + "proj-"
    adversarial = [
        "sk-" + ("a" * 100_000) + "!",
        proj_prefix + ("b_" * 50_000) + "!",
        (proj_prefix * 15_000),
    ]
    start = time.perf_counter()
    for sample in adversarial:
        redactor.redact_text(sample)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.25, f"OpenAI key rule took {elapsed:.3f}s on 320k adversarial chars"
