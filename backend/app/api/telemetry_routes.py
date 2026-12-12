from datetime import datetime, timezone
import json
import logging
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.database.connection import get_db
from app.ingestion.auth import get_ingestion_client
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.ingestion.schemas import SEVERITY_ALIASES
from app.ingestion.service import TelemetryIngestionService
from app.messaging.publisher import TelemetryPublisherProtocol
from app.models.ingestion_client import IngestionClient
from app.models.user import User
from app.repositories.telemetry_repository import get_event_by_event_id, list_events
from app.schemas.telemetry import TelemetryEventListResponse, TelemetryEventResponse

audit_logger = logging.getLogger("aegis.audit")

telemetry_router = APIRouter()

_default_rate_limiter: TokenBucketRateLimiter | None = None


def get_rate_limiter(request: Request) -> TokenBucketRateLimiter:
    limiter = getattr(request.app.state, "ingest_rate_limiter", None)
    if limiter is not None:
        return limiter
    global _default_rate_limiter
    if _default_rate_limiter is None:
        _default_rate_limiter = TokenBucketRateLimiter(
            requests_per_minute=get_settings().ingest_rate_limit_per_minute
        )
    return _default_rate_limiter


def get_publisher(request: Request) -> TelemetryPublisherProtocol:
    publisher = getattr(request.app.state, "telemetry_publisher", None)
    if publisher is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Message broker unavailable",
            headers={"Retry-After": "5"},
        )
    return publisher


@telemetry_router.get("/health/queue", tags=["Health"])
async def queue_health_check(
    publisher: Annotated[TelemetryPublisherProtocol, Depends(get_publisher)],
) -> dict[str, str]:
    healthy = await publisher.is_healthy()
    if not healthy:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Message broker unavailable",
        )
    return {"status": "healthy", "queue": "connected"}


@telemetry_router.post(
    "/api/v1/telemetry/logs",
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Telemetry"],
)
async def ingest_telemetry_logs(
    request: Request,
    client: Annotated[IngestionClient, Depends(get_ingestion_client)],
    rate_limiter: Annotated[TokenBucketRateLimiter, Depends(get_rate_limiter)],
    publisher: Annotated[TelemetryPublisherProtocol, Depends(get_publisher)],
) -> JSONResponse:
    allowed, retry_after = rate_limiter.allow(client.key_prefix)
    if not allowed:
        audit_logger.warning(
            "ingestion_rate_limited",
            extra={
                "audit_event": "ingestion_rate_limited",
                "client_name": client.name,
                "key_prefix": client.key_prefix,
                "retry_after": retry_after,
            },
        )
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Rate limit exceeded"},
            headers={"Retry-After": str(retry_after)},
        )

    content_type = request.headers.get("content-type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        audit_logger.warning(
            "ingestion_payload_rejected",
            extra={
                "audit_event": "ingestion_payload_rejected",
                "reason": "unsupported_media_type",
                "client_name": client.name,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Content-Type must be application/json",
        )

    raw_body = await request.body()
    try:
        payload: Any = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        audit_logger.warning(
            "ingestion_payload_rejected",
            extra={
                "audit_event": "ingestion_payload_rejected",
                "reason": "malformed_json",
                "client_name": client.name,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed JSON payload",
        ) from exc

    service = TelemetryIngestionService(publisher)
    result = await service.ingest_payload(payload=payload, client=client)

    if result.partial_failure:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": "Telemetry queue unavailable",
                "accepted_count": len(result.accepted_event_ids),
                "accepted_event_ids": result.accepted_event_ids,
            },
            headers={"Retry-After": "5"},
        )

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "status": "accepted",
            "accepted_count": len(result.accepted_event_ids),
            "event_ids": result.accepted_event_ids,
        },
    )


def _normalize_query_dt(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@telemetry_router.get(
    "/api/v1/telemetry/events",
    response_model=TelemetryEventListResponse,
    tags=["Telemetry"],
)
def query_telemetry_events(
    _current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    start: Annotated[datetime | None, Query()] = None,
    end: Annotated[datetime | None, Query()] = None,
    service_name: Annotated[str | None, Query(max_length=100)] = None,
    severity: Annotated[str | None, Query(max_length=20)] = None,
    fingerprint: Annotated[str | None, Query(max_length=64)] = None,
    trace_id: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> TelemetryEventListResponse:
    norm_start = _normalize_query_dt(start)
    norm_end = _normalize_query_dt(end)
    if norm_start is not None and norm_end is not None and norm_start > norm_end:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="start must be less than or equal to end",
        )

    norm_severity: str | None = None
    if severity is not None:
        mapped = SEVERITY_ALIASES.get(severity.strip().upper())
        if mapped is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Unsupported severity filter",
            )
        norm_severity = mapped

    rows, has_more = list_events(
        db,
        start=norm_start,
        end=norm_end,
        service_name=service_name,
        severity=norm_severity,
        fingerprint=fingerprint,
        trace_id=trace_id,
        limit=limit,
        offset=offset,
    )
    items = [TelemetryEventResponse.model_validate(row) for row in rows]
    return TelemetryEventListResponse(
        items=items,
        limit=limit,
        offset=offset,
        has_more=has_more,
    )


@telemetry_router.get(
    "/api/v1/telemetry/events/{event_id}",
    response_model=TelemetryEventResponse,
    tags=["Telemetry"],
)
def get_telemetry_event(
    event_id: UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> TelemetryEventResponse:
    row = get_event_by_event_id(db, event_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Telemetry event not found",
        )
    return TelemetryEventResponse.model_validate(row)
