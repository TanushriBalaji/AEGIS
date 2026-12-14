from datetime import datetime, timedelta, timezone
from uuid import UUID

from pydantic import ValidationError
import pytest

from app.core.config import get_settings
from app.ingestion.schemas import LogBatchIn, LogEventIn
from app.processing.normalization import normalize_event, normalize_exception_type


def _valid_event_dict(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service_name": "Orders-API",
        "environment": "dev",
        "severity": "warn",
        "message": "Order lookup timed out",
        "trace_id": "A" * 32,
        "span_id": "B" * 16,
        "correlation_id": "corr-123",
        "request_id": "req-456",
        "exception_type": "builtins.TimeoutError",
        "source": "orders.handler",
        "metadata": {"attempt": 1},
    }
    base.update(overrides)
    return base


def test_schema_and_normalization_happy_path() -> None:
    naive_ts = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=5)
    event_in = LogEventIn(**_valid_event_dict(timestamp=naive_ts))
    normalized = normalize_event(event_in)

    assert isinstance(normalized.event_id, UUID)
    assert normalized.timestamp.tzinfo == timezone.utc
    assert normalized.ingested_at.tzinfo == timezone.utc
    assert normalized.timestamp == naive_ts.replace(tzinfo=timezone.utc)
    assert normalized.service_name == "orders-api"
    assert normalized.environment == "development"
    assert normalized.severity == "WARNING"
    assert normalized.trace_id == "a" * 32
    assert normalized.span_id == "b" * 16
    assert normalized.exception_type == "TimeoutError"
    assert normalized.schema_version == 1


@pytest.mark.parametrize(
    ("raw_sev", "expected"),
    [
        ("trace", "TRACE"),
        ("DEBUG", "DEBUG"),
        ("info", "INFO"),
        ("warn", "WARNING"),
        ("WARNING", "WARNING"),
        ("err", "ERROR"),
        ("ERROR", "ERROR"),
        ("fatal", "CRITICAL"),
        ("CRITICAL", "CRITICAL"),
    ],
)
def test_severity_normalization_aliases(raw_sev: str, expected: str) -> None:
    event_in = LogEventIn(**_valid_event_dict(severity=raw_sev))
    assert normalize_event(event_in).severity == expected


def test_environment_normalization_and_allowlist() -> None:
    assert normalize_event(LogEventIn(**_valid_event_dict(environment="prod"))).environment == "production"
    assert normalize_event(LogEventIn(**_valid_event_dict(environment="stg"))).environment == "staging"
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(environment="unknown-env"))


def test_exception_name_normalization() -> None:
    assert normalize_exception_type("  builtins.ValueError ") == "ValueError"
    assert normalize_exception_type("sqlalchemy.exc.OperationalError") == "sqlalchemy.exc.OperationalError"
    assert normalize_exception_type("   ") is None
    assert normalize_exception_type(None) is None


def test_timestamp_timezone_conversion_and_future_skew_rejection() -> None:
    offset_tz = timezone(timedelta(hours=5, minutes=30))
    aware_ts = datetime.now(offset_tz) - timedelta(seconds=10)
    event = normalize_event(LogEventIn(**_valid_event_dict(timestamp=aware_ts)))
    assert event.timestamp.tzinfo == timezone.utc
    assert event.timestamp == aware_ts.astimezone(timezone.utc)

    cfg = get_settings()
    too_far_future = datetime.now(timezone.utc) + timedelta(seconds=cfg.max_future_skew_seconds + 60)
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(timestamp=too_far_future))


@pytest.mark.parametrize(
    "bad_service",
    ["-starts-with-dash", "has space", "bad/slash", "a" * 101, ""],
)
def test_invalid_service_name_rejected(bad_service: str) -> None:
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(service_name=bad_service))


def test_schema_forbids_extra_fields_and_invalid_ids_and_version() -> None:
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(unexpected_field="boom"))
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(trace_id="not-32-hex"))
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(span_id="1234"))
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(schema_version="2"))


def test_size_depth_keys_and_batch_limits() -> None:
    cfg = get_settings()

    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(message="x" * (cfg.max_message_chars + 1)))

    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(stack_trace="x" * (cfg.max_stack_trace_chars + 1)))

    # Exceed metadata depth
    deep: dict[str, object] = {"leaf": "ok"}
    for _ in range(cfg.max_metadata_depth + 1):
        deep = {"nested": deep}
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(metadata=deep))

    # Exceed metadata key count
    too_many_keys = {f"k{i}": i for i in range(cfg.max_metadata_keys + 1)}
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(metadata=too_many_keys))

    # Exceed metadata serialized bytes
    huge_meta = {"blob": "x" * (cfg.max_metadata_bytes + 100)}
    with pytest.raises(ValidationError):
        LogEventIn(**_valid_event_dict(metadata=huge_meta))

    # Batch limits
    with pytest.raises(ValidationError):
        LogBatchIn(events=[])

    valid_event = LogEventIn(**_valid_event_dict())
    with pytest.raises(ValidationError):
        LogBatchIn(events=[valid_event] * (cfg.ingest_max_batch_size + 1))


def test_w3c_trace_and_span_id_validation_and_normalization() -> None:
    # Valid trace & span IDs trim whitespace and normalize to lowercase
    event_valid = LogEventIn(
        **_valid_event_dict(
            trace_id="  4BF92F3577B34DA6A3CE929D0E0E4736  ",
            span_id="  00F067AA0BA902B7  ",
        )
    )
    assert event_valid.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert event_valid.span_id == "00f067aa0ba902b7"
    normalized = normalize_event(event_valid)
    assert normalized.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert normalized.span_id == "00f067aa0ba902b7"

    # Invalid trace IDs: length, non-hex characters, all-zero
    for bad_trace_id in (
        "a" * 31,
        "a" * 33,
        "g" * 32,
        "4bf92f3577b34da6a3ce929d0e0e473z",
        "0" * 32,
        f"  {'0' * 32}  ",
    ):
        with pytest.raises(ValidationError):
            LogEventIn(**_valid_event_dict(trace_id=bad_trace_id))

    # Invalid span IDs: length, non-hex characters, all-zero
    for bad_span_id in (
        "b" * 15,
        "b" * 17,
        "z" * 16,
        "00f067aa0ba902bg",
        "0" * 16,
        f"  {'0' * 16}  ",
    ):
        with pytest.raises(ValidationError):
            LogEventIn(**_valid_event_dict(span_id=bad_span_id))

    # Direct normalization defense-in-depth rejects constructed all-zero IDs
    unvalidated_trace = LogEventIn.model_construct(**_valid_event_dict(trace_id="0" * 32))
    with pytest.raises(ValueError, match="Invalid trace_id"):
        normalize_event(unvalidated_trace)

    unvalidated_span = LogEventIn.model_construct(**_valid_event_dict(span_id="0" * 16))
    with pytest.raises(ValueError, match="Invalid span_id"):
        normalize_event(unvalidated_span)


def test_normalization_strips_nul_control_chars_and_ansi_escapes() -> None:
    raw = LogEventIn(
        **_valid_event_dict(
            message="hello\x00\x07\x1b[31mRED\x1b[0m\nworld",
            metadata={"note": "ok\x00\x1b[1mbold\x1b[0m"},
        )
    )
    normalized = normalize_event(raw)
    assert normalized.message == "helloRED\nworld"
    assert "\x00" not in normalized.message
    assert "\x1b" not in normalized.message
    assert normalized.metadata["note"] == "okbold"

