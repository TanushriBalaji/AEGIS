import io
import json
import logging
import logging.config
from pathlib import Path
import time

import pytest
from uvicorn.logging import AccessFormatter, DefaultFormatter

from app.core.logging import (
    JsonLogFormatter,
    SecretHygieneFilter,
    configure_logging,
    redact_query_string_params,
    sanitize_log_value,
    scrub_log_text,
)

_FAKE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.signaturepart999"
_FAKE_INGEST_KEY = "aegis_ing_prefix12_secretmaterial1234567890"
_FAKE_BEARER = "Bearer SuperSecretBearerToken12345"
_FAKE_OPAQUE = "FAKE_OPAQUE_123"


def _make_record(msg: str = "audit event", args: tuple | dict | None = (), **extras: object) -> logging.LogRecord:
    record = logging.LogRecord(
        name="aegis.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=args,
        exc_info=None,
    )
    for k, v in extras.items():
        setattr(record, k, v)
    return record


def test_sanitize_log_value_handles_nested_structures_and_primitives() -> None:
    raw = {
        "service": "orders-api",
        "attempt": 3,
        "latency_ms": 12.5,
        "ok": True,
        "optional": None,
        "token_type": "bearer",
        "nested": {
            "Authorization": _FAKE_BEARER,
            "api_key": "raw-api-key-val",
            "password": "my-secret-password",
            "deep": {
                "client_secret": "deep-client-secret",
                "x-api-key": "deep-x-api-key",
                "auth_token": "deep-auth-token",
                "safe_count": 42,
            },
        },
        "items": [
            f"jwt={_FAKE_JWT}",
            f"key={_FAKE_INGEST_KEY}",
            _FAKE_BEARER,
            "safe-list-item",
        ],
        "tuple_payload": (
            {"secret": "tuple-secret", "label": "kept"},
            f"wrapped {_FAKE_JWT}",
        ),
    }

    sanitized = sanitize_log_value(raw)

    assert sanitized["service"] == "orders-api"
    assert sanitized["attempt"] == 3
    assert sanitized["latency_ms"] == 12.5
    assert sanitized["ok"] is True
    assert sanitized["optional"] is None
    assert sanitized["token_type"] == "bearer"

    assert sanitized["nested"]["Authorization"] == "[REDACTED]"
    assert sanitized["nested"]["api_key"] == "[REDACTED]"
    assert sanitized["nested"]["password"] == "[REDACTED]"
    assert sanitized["nested"]["deep"]["client_secret"] == "[REDACTED]"
    assert sanitized["nested"]["deep"]["x-api-key"] == "[REDACTED]"
    assert sanitized["nested"]["deep"]["auth_token"] == "[REDACTED]"
    assert sanitized["nested"]["deep"]["safe_count"] == 42

    assert sanitized["items"][0] == "jwt=[REDACTED_JWT]"
    assert sanitized["items"][1] == "key=[REDACTED_AEGIS_KEY]"
    assert sanitized["items"][2] == "Bearer [REDACTED]"
    assert sanitized["items"][3] == "safe-list-item"

    assert isinstance(sanitized["tuple_payload"], tuple)
    assert sanitized["tuple_payload"][0] == {"secret": "[REDACTED]", "label": "kept"}
    assert sanitized["tuple_payload"][1] == "wrapped [REDACTED_JWT]"


def test_secret_hygiene_filter_sanitizes_args_and_nested_extras() -> None:
    hygiene_filter = SecretHygieneFilter()
    record = _make_record(
        msg="request summary %s count=%d",
        args=(
            {"password": "arg-password", "note": f"hdr {_FAKE_BEARER}"},
            7,
        ),
        context={
            "headers": {"Authorization": _FAKE_BEARER, "X-Request-Id": "req-99"},
            "tokens": ["secret-token-item"],
            "notes": [_FAKE_JWT, _FAKE_INGEST_KEY],
            "pair": ({"api-key": "nested-tuple-key", "status": 200},),
        },
        request_id="req-99",
    )

    assert hygiene_filter.filter(record) is True
    formatted_msg = record.getMessage()
    assert "arg-password" not in formatted_msg
    assert "SuperSecretBearerToken12345" not in formatted_msg
    assert "count=7" in formatted_msg

    assert record.request_id == "req-99"
    assert record.context["headers"]["Authorization"] == "[REDACTED]"
    assert record.context["headers"]["X-Request-Id"] == "req-99"
    assert record.context["tokens"] == "[REDACTED]"
    assert record.context["notes"] == ["[REDACTED_JWT]", "[REDACTED_AEGIS_KEY]"]
    assert isinstance(record.context["pair"], tuple)
    assert record.context["pair"][0] == {"api-key": "[REDACTED]", "status": 200}


def test_json_log_formatter_never_serializes_unsanitized_nested_values() -> None:
    formatter = JsonLogFormatter()
    # Intentionally skip SecretHygieneFilter to verify JsonLogFormatter sanitizes independently.
    record = _make_record(
        msg="event for %s",
        args=({"secret": "inline-arg-secret"},),
        details={
            "level1": {
                "password": "pw-value",
                "credentials": {"user": "u", "pass": "p"},
                "meta": [
                    _FAKE_INGEST_KEY,
                    _FAKE_JWT,
                    _FAKE_BEARER,
                    "https://dbuser:DbSecretPass99@db:5432/aegis_db",
                ],
                "nested_tuple": ({"authorization": "Bearer nested-tuple-secret", "safe": True},),
            },
            "metrics": {"retries": 2, "ratio": 0.5, "active": False},
        },
        api_key="top-level-api-key",
    )

    serialized = formatter.format(record)

    for forbidden in (
        "inline-arg-secret",
        "pw-value",
        "top-level-api-key",
        "nested-tuple-secret",
        _FAKE_INGEST_KEY,
        _FAKE_JWT,
        "SuperSecretBearerToken12345",
        "DbSecretPass99",
    ):
        assert forbidden not in serialized

    parsed = json.loads(serialized)
    assert parsed["api_key"] == "[REDACTED]"
    assert parsed["details"]["level1"]["password"] == "[REDACTED]"
    assert parsed["details"]["level1"]["credentials"] == "[REDACTED]"
    assert parsed["details"]["level1"]["meta"] == [
        "[REDACTED_AEGIS_KEY]",
        "[REDACTED_JWT]",
        "Bearer [REDACTED]",
        "https://[REDACTED]@db:5432/aegis_db",
    ]
    assert parsed["details"]["level1"]["nested_tuple"] == [
        {"authorization": "[REDACTED]", "safe": True}
    ]
    assert parsed["details"]["metrics"] == {"retries": 2, "ratio": 0.5, "active": False}


def test_sanitize_log_value_handles_cycles_and_max_depth() -> None:
    cyclic: dict[str, object] = {"safe": "ok"}
    cyclic["self"] = cyclic
    res_cycle = sanitize_log_value(cyclic)
    assert res_cycle["safe"] == "ok"
    assert res_cycle["self"] == "[CYCLE]"

    deep: dict[str, object] = {"secret": "hidden"}
    for _ in range(20):
        deep = {"nest": deep}
    serialized = json.dumps(sanitize_log_value(deep, max_depth=5))
    assert "hidden" not in serialized
    assert "[TRUNCATED]" in serialized


@pytest.mark.parametrize(
    "param_name",
    [
        "token",
        "access_token",
        "jwt",
        "api_key",
        "apikey",
        "key",
        "auth",
        "authorization",
        "secret",
        "password",
        "sig",
        "signature",
        "Token",
        "ACCESS_TOKEN",
        "Authorization",
        "%74%6f%6b%65%6e",
        "api%5Fkey",
        "access%5ftoken",
    ],
)
def test_query_param_redaction_recognizes_all_sensitive_names_and_separators(param_name: str) -> None:
    raw_amp = f"service_name=demo-app&{param_name}={_FAKE_OPAQUE}&limit=50"
    red_amp = redact_query_string_params(raw_amp)
    assert _FAKE_OPAQUE not in red_amp
    assert red_amp == f"service_name=demo-app&{param_name}=[REDACTED]&limit=50"

    raw_semi = f"service_name=demo-app;{param_name}={_FAKE_JWT};severity=ERROR"
    red_semi = redact_query_string_params(raw_semi)
    assert _FAKE_JWT not in red_semi
    assert red_semi == f"service_name=demo-app;{param_name}=[REDACTED];severity=ERROR"


def test_scrub_log_text_query_delimiters_idempotence_and_redos_bound() -> None:
    samples = [
        f'127.0.0.1 - "WebSocket /api/v1/telemetry/stream?token={_FAKE_OPAQUE}" [accepted]',
        f'127.0.0.1 - "GET /api/v1/telemetry/events?access_token={_FAKE_OPAQUE}&service_name=demo-app HTTP/1.1" 200',
        f"url='https://user:DbPass99@host/ws?authorization={_FAKE_OPAQUE};sig=SIG999&page=2'",
        f"Authorization: Bearer {_FAKE_OPAQUE} password=SECRET_PW",
    ]
    for sample in samples:
        once = scrub_log_text(sample)
        twice = scrub_log_text(once)
        assert _FAKE_OPAQUE not in once
        assert "SECRET_PW" not in once
        assert "DbPass99" not in once
        assert "SIG999" not in once
        assert "[REDACTED]]" not in once
        assert once == twice

    assert "service_name=demo-app" in scrub_log_text(samples[1])
    assert "page=2" in scrub_log_text(samples[2])

    # Linear-time bound on adversarial long query string
    adversarial = "/api/v1/telemetry/events?" + "&".join(f"param{i}=val{i}" for i in range(4000)) + f"&token={_FAKE_OPAQUE}"
    start = time.perf_counter()
    scrubbed = scrub_log_text(adversarial)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5
    assert _FAKE_OPAQUE not in scrubbed
    assert "token=[REDACTED]" in scrubbed
    assert "param3999=val3999" in scrubbed


def test_uvicorn_log_config_and_formatters_preserve_args_and_redact_queries() -> None:
    config_path = Path(__file__).resolve().parents[2] / "app" / "core" / "uvicorn_log_config.json"
    cfg_data = json.loads(config_path.read_text(encoding="utf-8"))
    assert cfg_data["filters"]["secret_hygiene"]["()"] == "app.core.logging.SecretHygieneFilter"
    assert "secret_hygiene" in cfg_data["handlers"]["default"]["filters"]
    assert "secret_hygiene" in cfg_data["handlers"]["access"]["filters"]

    uv_root = logging.getLogger("uvicorn")
    uv_error = logging.getLogger("uvicorn.error")
    uv_access = logging.getLogger("uvicorn.access")

    orig_root_handlers = list(uv_root.handlers)
    orig_error_handlers = list(uv_error.handlers)
    orig_access_handlers = list(uv_access.handlers)
    orig_root_filters = list(uv_root.filters)
    orig_error_filters = list(uv_error.filters)
    orig_access_filters = list(uv_access.filters)
    orig_root_prop = uv_root.propagate
    orig_access_prop = uv_access.propagate

    error_stream = io.StringIO()
    access_stream = io.StringIO()
    error_handler = logging.StreamHandler(error_stream)
    error_handler.setFormatter(DefaultFormatter("%(levelprefix)s %(message)s", use_colors=False))
    access_handler = logging.StreamHandler(access_stream)
    access_handler.setFormatter(
        AccessFormatter('%(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s', use_colors=False)
    )

    try:
        uv_root.handlers = [error_handler]
        uv_root.filters.clear()
        uv_root.propagate = False
        uv_error.handlers = []
        uv_error.filters.clear()
        uv_access.handlers = [access_handler]
        uv_access.filters.clear()
        uv_access.propagate = False

        # Validate startup dictConfig filter resolution directly, too
        logging.config.dictConfig(
            {
                **cfg_data,
                "handlers": {
                    "default": {
                        "()": lambda: error_handler,
                        "filters": ["secret_hygiene"],
                    },
                    "access": {
                        "()": lambda: access_handler,
                        "filters": ["secret_hygiene"],
                    },
                },
            }
        )
        # Re-bind our StringIO handlers since dictConfig configures them in-place
        uv_root.handlers = [error_handler]
        uv_access.handlers = [access_handler]

        # Calling configure_logging repeatedly must not duplicate SecretHygieneFilter
        configure_logging()
        configure_logging()
        assert sum(isinstance(f, SecretHygieneFilter) for f in error_handler.filters) == 1
        assert sum(isinstance(f, SecretHygieneFilter) for f in access_handler.filters) == 1
        assert sum(isinstance(f, SecretHygieneFilter) for f in uv_root.filters) == 1
        assert sum(isinstance(f, SecretHygieneFilter) for f in uv_error.filters) == 1
        assert sum(isinstance(f, SecretHygieneFilter) for f in uv_access.filters) == 1

        # Verify SecretHygieneFilter preserves record.msg, tuple length, positions, and int status code
        hygiene_filter = error_handler.filters[0]
        probe_record = logging.LogRecord(
            name="uvicorn.access",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg='%s - "%s %s HTTP/%s" %d',
            args=(
                "127.0.0.1:53150",
                "GET",
                f"/api/v1/telemetry/events?token={_FAKE_OPAQUE}&limit=50",
                "1.1",
                200,
            ),
            exc_info=None,
        )
        assert hygiene_filter.filter(probe_record) is True
        assert probe_record.msg == '%s - "%s %s HTTP/%s" %d'
        assert isinstance(probe_record.args, tuple)
        assert len(probe_record.args) == 5
        assert probe_record.args[0] == "127.0.0.1:53150"
        assert probe_record.args[1] == "GET"
        assert probe_record.args[2] == "/api/v1/telemetry/events?token=[REDACTED]&limit=50"
        assert probe_record.args[3] == "1.1"
        assert probe_record.args[4] == 200 and isinstance(probe_record.args[4], int)

        # Real Uvicorn emissions across WebSocket error + HTTP access logs
        uv_error.info(
            '%s - "WebSocket %s" [accepted]',
            "127.0.0.1:53148",
            f"/api/v1/telemetry/stream?token={_FAKE_OPAQUE}",
        )
        uv_error.info(
            '%s - "WebSocket %s" 403',
            "127.0.0.1:53149",
            f"/api/v1/telemetry/stream?access_token={_FAKE_JWT};service_name=demo-app",
        )
        uv_access.info(
            '%s - "%s %s HTTP/%s" %d',
            "127.0.0.1:53150",
            "GET",
            f"/api/v1/telemetry/events?service_name=demo-app&api%5Fkey={_FAKE_OPAQUE}&Signature=SIG123&severity=ERROR",
            "1.1",
            200,
        )
        uv_access.info(
            '%s - "%s %s HTTP/%s" %d',
            "127.0.0.1:53151",
            "GET",
            "/api/v1/telemetry/events?service_name=demo-app&limit=50",
            "1.1",
            200,
        )

        error_output = error_stream.getvalue()
        access_output = access_stream.getvalue()
        combined = error_output + "\n" + access_output

        assert _FAKE_OPAQUE not in combined
        assert _FAKE_JWT not in combined
        assert "SIG123" not in combined
        assert "[REDACTED]]" not in combined

        assert 'INFO:     127.0.0.1:53148 - "WebSocket /api/v1/telemetry/stream?token=[REDACTED]" [accepted]' in error_output
        assert 'INFO:     127.0.0.1:53149 - "WebSocket /api/v1/telemetry/stream?access_token=[REDACTED];service_name=demo-app" 403' in error_output
        assert 'INFO:     127.0.0.1:53150 - "GET /api/v1/telemetry/events?service_name=demo-app&api%5Fkey=[REDACTED]&Signature=[REDACTED]&severity=ERROR HTTP/1.1" 200' in access_output
        assert 'INFO:     127.0.0.1:53151 - "GET /api/v1/telemetry/events?service_name=demo-app&limit=50 HTTP/1.1" 200' in access_output
    finally:
        uv_root.handlers = orig_root_handlers
        uv_error.handlers = orig_error_handlers
        uv_access.handlers = orig_access_handlers
        uv_root.filters = orig_root_filters
        uv_error.filters = orig_error_filters
        uv_access.filters = orig_access_filters
        uv_root.propagate = orig_root_prop
        uv_access.propagate = orig_access_prop


def test_websocket_query_token_rejection_audit_log_omits_url_and_token(
    client,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from starlette.websockets import WebSocketDisconnect

    caplog.set_level(logging.WARNING, logger="aegis.audit")
    with client.websocket_connect(f"/api/v1/telemetry/stream?token={_FAKE_OPAQUE}") as ws:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 1008

    audit_records = [r for r in caplog.records if r.name == "aegis.audit"]
    assert any(getattr(r, "reason", None) == "query_string_token_forbidden" for r in audit_records)
    audit_dump = "\n".join(f"{r.getMessage()} {r.__dict__}" for r in audit_records)
    assert _FAKE_OPAQUE not in audit_dump
    assert "/api/v1/telemetry/stream" not in audit_dump


def test_configure_logging_silences_amqp_debug_loggers() -> None:
    configure_logging(level=logging.DEBUG)
    for name in ("aio_pika", "aiormq", "pamqp"):
        assert logging.getLogger(name).level == logging.WARNING


def test_scrub_log_text_redacts_bare_openai_keys() -> None:
    legacy = "sk-" + "FakeOpenAILogKey1234567890abcd"
    proj = "sk-proj-" + "FakeOpenAIProjLogKey_1234567890_XYZ"
    cleaned = scrub_log_text(f"error with {legacy} and {proj}")
    assert legacy not in cleaned
    assert proj not in cleaned
    assert cleaned.count("[REDACTED_OPENAI_KEY]") == 2
