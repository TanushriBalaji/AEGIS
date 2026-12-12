from datetime import datetime
import logging
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import get_settings
from app.ingestion.schemas import LogEventIn
from app.processing.fingerprinting import compute_fingerprint
from app.processing.normalization import normalize_event
from app.processing.redaction import (
    RedactionError,
    Redactor,
    build_default_redactor,
    merge_findings,
)

audit_logger = logging.getLogger("aegis.audit")


class SanitizedEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_id: UUID
    timestamp: datetime
    ingested_at: datetime
    service_name: str
    environment: str
    severity: str
    message: str
    logger_name: str | None = None
    event_type: str
    trace_id: str | None = None
    span_id: str | None = None
    correlation_id: str | None = None
    request_id: str | None = None
    exception_type: str | None = None
    sanitized_stack_trace: str | None = None
    source: str | None = None
    fingerprint: str
    grouping_key: str | None = None
    schema_version: int = 1
    redaction_applied: bool = False
    redaction_summary: dict[str, int] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


def _redact_optional_string(
    redactor: Redactor,
    value: str | None,
    findings: dict[str, int],
) -> str | None:
    if value is None:
        return None
    res = redactor.redact_text(value)
    merge_findings(findings, res.findings)
    return str(res.value)


def process_incoming(
    event_in: LogEventIn,
    client: Any = None,
    *,
    redactor: Redactor | None = None,
) -> SanitizedEvent:
    """Normalize -> Redact (fail-closed) -> Fingerprint an incoming log event."""
    normalized = normalize_event(event_in)
    active_redactor = redactor if redactor is not None else build_default_redactor()
    cfg = get_settings()

    findings: dict[str, int] = {}
    try:
        msg_res = active_redactor.redact_text(normalized.message)
        merge_findings(findings, msg_res.findings)
        sanitized_message = str(msg_res.value)

        sanitized_stack_trace = _redact_optional_string(
            active_redactor, normalized.stack_trace, findings
        )
        sanitized_exception_type = _redact_optional_string(
            active_redactor, normalized.exception_type, findings
        )
        sanitized_logger_name = _redact_optional_string(
            active_redactor, normalized.logger_name, findings
        )
        sanitized_source = _redact_optional_string(
            active_redactor, normalized.source, findings
        )
        sanitized_event_type = _redact_optional_string(
            active_redactor, normalized.event_type, findings
        ) or "log"
        sanitized_correlation_id = _redact_optional_string(
            active_redactor, normalized.correlation_id, findings
        )
        sanitized_request_id = _redact_optional_string(
            active_redactor, normalized.request_id, findings
        )

        meta_res = active_redactor.redact_value(
            normalized.metadata,
            max_depth=cfg.max_metadata_depth + 1,
        )
        merge_findings(findings, meta_res.findings)
        sanitized_metadata = meta_res.value if isinstance(meta_res.value, dict) else {}
    except RedactionError:
        raise
    except Exception as exc:
        raise RedactionError("Redaction failed unexpectedly") from exc

    redaction_applied = any(count > 0 for count in findings.values())
    if redaction_applied:
        audit_logger.info(
            "telemetry_redaction_applied",
            extra={
                "audit_event": "telemetry_redaction_applied",
                "event_id": str(normalized.event_id),
                "service_name": normalized.service_name,
                "client_name": getattr(client, "name", None),
                "redaction_summary": dict(findings),
            },
        )

    fingerprint, grouping_key = compute_fingerprint(
        service_name=normalized.service_name,
        event_type=sanitized_event_type,
        exception_type=sanitized_exception_type,
        redacted_message=sanitized_message,
        redacted_stack_trace=sanitized_stack_trace,
    )

    return SanitizedEvent(
        event_id=normalized.event_id,
        timestamp=normalized.timestamp,
        ingested_at=normalized.ingested_at,
        service_name=normalized.service_name,
        environment=normalized.environment,
        severity=normalized.severity,
        message=sanitized_message,
        logger_name=sanitized_logger_name,
        event_type=sanitized_event_type,
        trace_id=normalized.trace_id,
        span_id=normalized.span_id,
        correlation_id=sanitized_correlation_id,
        request_id=sanitized_request_id,
        exception_type=sanitized_exception_type,
        sanitized_stack_trace=sanitized_stack_trace,
        source=sanitized_source,
        fingerprint=fingerprint,
        grouping_key=grouping_key,
        schema_version=normalized.schema_version,
        redaction_applied=redaction_applied,
        redaction_summary=findings,
        metadata=sanitized_metadata,
    )
