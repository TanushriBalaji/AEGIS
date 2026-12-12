from dataclasses import dataclass
import logging
from typing import Any

from fastapi import HTTPException, status
from pydantic import ValidationError

from app.ingestion.schemas import LogBatchIn, LogEventIn
from app.messaging.publisher import PublishError, TelemetryPublisherProtocol
from app.models.ingestion_client import IngestionClient
from app.processing.pipeline import SanitizedEvent, process_incoming
from app.processing.redaction import RedactionError

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("aegis.audit")


def sanitize_validation_errors(errors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip submitted values (input/ctx) from Pydantic validation errors to prevent secret leakage."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        sanitized.append(
            {
                "loc": list(err.get("loc", ())),
                "msg": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "value_error")),
            }
        )
    return sanitized


@dataclass(frozen=True)
class IngestionResult:
    accepted_event_ids: list[str]
    partial_failure: bool = False


class TelemetryIngestionService:
    def __init__(self, publisher: TelemetryPublisherProtocol) -> None:
        self._publisher = publisher

    def parse_and_validate(self, payload: Any) -> list[LogEventIn]:
        if not isinstance(payload, dict):
            audit_logger.warning(
                "ingestion_payload_rejected",
                extra={"audit_event": "ingestion_payload_rejected", "reason": "non_object_json"},
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Request body must be a JSON object",
            )

        try:
            if "events" in payload:
                batch = LogBatchIn.model_validate(payload)
                return list(batch.events)
            single = LogEventIn.model_validate(payload)
            return [single]
        except ValidationError as exc:
            safe_errors = sanitize_validation_errors(exc.errors())
            audit_logger.warning(
                "ingestion_payload_rejected",
                extra={
                    "audit_event": "ingestion_payload_rejected",
                    "reason": "validation_error",
                    "error_count": len(safe_errors),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=safe_errors,
            ) from exc

    async def ingest_payload(
        self,
        *,
        payload: Any,
        client: IngestionClient,
    ) -> IngestionResult:
        events = self.parse_and_validate(payload)

        # Enforce service_name binding across the entire batch before processing or publishing.
        for idx, event in enumerate(events):
            if event.service_name != client.service_name:
                audit_logger.warning(
                    "ingestion_service_mismatch",
                    extra={
                        "audit_event": "ingestion_service_mismatch",
                        "client_name": client.name,
                        "key_prefix": client.key_prefix,
                        "expected_service": client.service_name,
                        "event_index": idx,
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Event service_name does not match ingestion client binding",
                )

        sanitized_events: list[SanitizedEvent] = []
        try:
            for event in events:
                sanitized_events.append(process_incoming(event, client=client))
        except RedactionError as exc:
            logger.error(
                "telemetry_redaction_failed",
                extra={"client_name": client.name, "error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Telemetry sanitization failed",
            ) from exc

        accepted_ids: list[str] = []
        for sanitized in sanitized_events:
            try:
                await self._publisher.publish_event(sanitized)
                accepted_ids.append(str(sanitized.event_id))
            except PublishError:
                return IngestionResult(accepted_event_ids=accepted_ids, partial_failure=True)

        return IngestionResult(accepted_event_ids=accepted_ids, partial_failure=False)
