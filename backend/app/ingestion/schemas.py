from datetime import datetime, timedelta, timezone
import json
import re
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import get_settings

SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
TRACE_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$")
SPAN_ID_RE = re.compile(r"^[0-9a-fA-F]{16}$")
ALL_ZERO_TRACE_ID = "0" * 32
ALL_ZERO_SPAN_ID = "0" * 16

SEVERITY_ALIASES: dict[str, str] = {
    "TRACE": "TRACE",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "INFORMATION": "INFO",
    "WARN": "WARNING",
    "WARNING": "WARNING",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERGENCY": "CRITICAL",
}

ENVIRONMENT_ALIASES: dict[str, str] = {
    "dev": "development",
    "devel": "development",
    "development": "development",
    "local": "development",
    "stage": "staging",
    "stg": "staging",
    "staging": "staging",
    "prod": "production",
    "prd": "production",
    "production": "production",
    "test": "test",
    "testing": "test",
}

ALLOWED_ENVIRONMENTS = frozenset({"development", "staging", "production", "test"})


def _inspect_metadata_bounds(
    value: Any,
    *,
    current_depth: int,
    max_depth: int,
    key_counter: list[int],
    max_keys: int,
) -> None:
    if isinstance(value, dict):
        if current_depth > max_depth:
            raise ValueError(f"metadata exceeds maximum nesting depth of {max_depth}")
        key_counter[0] += len(value)
        if key_counter[0] > max_keys:
            raise ValueError(f"metadata exceeds maximum key count of {max_keys}")
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("metadata keys must be strings")
            _inspect_metadata_bounds(
                item,
                current_depth=current_depth + 1,
                max_depth=max_depth,
                key_counter=key_counter,
                max_keys=max_keys,
            )
    elif isinstance(value, list):
        if current_depth > max_depth:
            raise ValueError(f"metadata exceeds maximum nesting depth of {max_depth}")
        for item in value:
            _inspect_metadata_bounds(
                item,
                current_depth=current_depth + 1,
                max_depth=max_depth,
                key_counter=key_counter,
                max_keys=max_keys,
            )


class LogEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    service_name: str = Field(..., min_length=1, max_length=100)
    environment: str = Field(default="development", min_length=1, max_length=50)
    severity: str = Field(..., min_length=1, max_length=20)
    message: str = Field(..., min_length=1)

    logger_name: str | None = Field(default=None, max_length=255)
    event_type: str = Field(default="log", min_length=1, max_length=100)
    trace_id: str | None = None
    span_id: str | None = None
    correlation_id: str | None = Field(default=None, max_length=128)
    request_id: str | None = Field(default=None, max_length=128)
    exception_type: str | None = Field(default=None, max_length=255)
    stack_trace: str | None = None
    source: str | None = Field(default=None, max_length=255)
    metadata: dict[str, Any] = Field(default_factory=dict)

    event_id: UUID | None = None
    schema_version: str | int = "1"

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value: datetime) -> datetime:
        cfg = get_settings()
        ts = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
        max_allowed = datetime.now(timezone.utc) + timedelta(seconds=cfg.max_future_skew_seconds)
        if ts > max_allowed:
            raise ValueError("timestamp is too far in the future")
        return ts

    @field_validator("service_name")
    @classmethod
    def validate_service_name(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not SERVICE_NAME_RE.match(cleaned):
            raise ValueError("service_name must match ^[a-z0-9][a-z0-9._-]{0,99}$")
        return cleaned

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value: str) -> str:
        cleaned = value.strip().lower()
        normalized = ENVIRONMENT_ALIASES.get(cleaned)
        if normalized is None or normalized not in ALLOWED_ENVIRONMENTS:
            raise ValueError("environment is not in the allowlist")
        return normalized

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if cleaned not in SEVERITY_ALIASES:
            raise ValueError("unsupported severity level")
        return cleaned

    @field_validator("message")
    @classmethod
    def validate_message_length(cls, value: str) -> str:
        cfg = get_settings()
        if not value.strip():
            raise ValueError("message must not be blank")
        if len(value) > cfg.max_message_chars:
            raise ValueError(f"message exceeds max length of {cfg.max_message_chars} characters")
        return value

    @field_validator("stack_trace")
    @classmethod
    def validate_stack_trace_length(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cfg = get_settings()
        if len(value) > cfg.max_stack_trace_chars:
            raise ValueError(
                f"stack_trace exceeds max length of {cfg.max_stack_trace_chars} characters"
            )
        return value

    @field_validator("trace_id")
    @classmethod
    def validate_trace_id(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        cleaned = value.strip().lower()
        if not TRACE_ID_RE.match(cleaned) or cleaned == ALL_ZERO_TRACE_ID:
            raise ValueError("trace_id must be a non-zero 32-character hexadecimal string")
        return cleaned

    @field_validator("span_id")
    @classmethod
    def validate_span_id(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        cleaned = value.strip().lower()
        if not SPAN_ID_RE.match(cleaned) or cleaned == ALL_ZERO_SPAN_ID:
            raise ValueError("span_id must be a non-zero 16-character hexadecimal string")
        return cleaned

    @field_validator("schema_version")
    @classmethod
    def validate_schema_version(cls, value: str | int) -> str:
        if isinstance(value, bool):
            raise ValueError("schema_version must be '1'")
        text = str(value).strip()
        if text != "1":
            raise ValueError("unsupported schema_version; only '1' is accepted")
        return text

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        cfg = get_settings()
        key_counter = [0]
        _inspect_metadata_bounds(
            value,
            current_depth=1,
            max_depth=cfg.max_metadata_depth,
            key_counter=key_counter,
            max_keys=cfg.max_metadata_keys,
        )
        try:
            encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata must be JSON-serializable") from exc
        if len(encoded) > cfg.max_metadata_bytes:
            raise ValueError(f"metadata exceeds maximum size of {cfg.max_metadata_bytes} bytes")
        return value


class LogBatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[LogEventIn] = Field(..., min_length=1)

    @field_validator("events")
    @classmethod
    def validate_batch_size(cls, value: list[LogEventIn]) -> list[LogEventIn]:
        cfg = get_settings()
        if len(value) > cfg.ingest_max_batch_size:
            raise ValueError(f"batch size exceeds maximum of {cfg.ingest_max_batch_size} events")
        return value
