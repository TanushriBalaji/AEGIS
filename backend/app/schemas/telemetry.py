from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class TelemetryEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: int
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
    schema_version: int
    redaction_applied: bool
    redaction_summary: dict[str, int]
    metadata: dict[str, Any] = Field(validation_alias="event_metadata")


class TelemetryEventListResponse(BaseModel):
    items: list[TelemetryEventResponse]
    limit: int
    offset: int
    has_more: bool
