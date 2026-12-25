"""Phase 7 GitHub Webhook Ingestion Endpoint (G5).

Security invariants:
- Reads raw request bytes with a strict streaming body-size cap BEFORE JSON parsing.
- Verifies ``X-Hub-Signature-256`` via constant-time HMAC-SHA256 BEFORE JSON parsing.
- Requires ``Content-Type: application/json``, ``X-GitHub-Delivery``, and ``X-GitHub-Event``.
- Never logs raw webhook payloads, signature values, or the webhook secret.
- Persists unique ``delivery_id`` rows; duplicate deliveries return 200 without reprocessing.
- Publishes confirmed deliveries to durable RabbitMQ exchange ``aegis.github`` BEFORE commit;
  if RabbitMQ is unavailable, rolls back and returns 503 so retries are not silently dropped.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import get_db
from app.github.webhooks import verify_webhook_signature
from app.messaging.github_topology import GitHubTransport
from app.models.github import GitHubWebhookDelivery, WebhookDeliveryStatus

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/integrations/github", tags=["github-webhooks"])


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Read raw body in chunks, rejecting payloads exceeding ``max_bytes`` with 413."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Webhook payload exceeds maximum allowed size.",
                )
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Webhook payload exceeds maximum allowed size.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _extract_safe_int(obj: Any, key: str) -> int | None:
    if not isinstance(obj, dict):
        return None
    val = obj.get(key)
    if isinstance(val, int) and val > 0:
        return val
    return None


@router.post("/webhooks", status_code=status.HTTP_202_ACCEPTED)
async def receive_github_webhook(
    request: Request,
    db: Session = Depends(get_db),
) -> JSONResponse:
    cfg = get_settings()
    secret = cfg.github_webhook_secret
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GITHUB_NOT_CONFIGURED",
        )

    # 1. Enforce strict JSON content type
    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Content-Type must be application/json.",
        )

    # 2. Require X-GitHub-Delivery and X-GitHub-Event headers
    delivery_id = (request.headers.get("x-github-delivery") or "").strip()
    event_name = (request.headers.get("x-github-event") or "").strip().lower()
    if not delivery_id or len(delivery_id) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or invalid X-GitHub-Delivery header.",
        )
    if not event_name or len(event_name) > 64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or invalid X-GitHub-Event header.",
        )

    # 3. Read raw bytes with strict size cap BEFORE signature check or JSON parse
    raw_body = await _read_bounded_body(request, cfg.github_webhook_max_body_bytes)

    # 4. Verify HMAC-SHA256 signature in constant time BEFORE JSON parsing
    signature_header = request.headers.get("x-hub-signature-256")
    if not verify_webhook_signature(secret, raw_body, signature_header):
        logger.warning(
            "github_webhook_invalid_signature",
            extra={"delivery_id": delivery_id, "event_name": event_name},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook signature.",
        )

    # 5. Parse JSON only after signature verification succeeds
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed JSON webhook payload.",
        ) from exc
    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object.",
        )

    payload_sha256 = hashlib.sha256(raw_body).hexdigest()
    action_raw = payload.get("action")
    action_str = str(action_raw)[:64] if isinstance(action_raw, str) and action_raw.strip() else None
    gh_inst_id = _extract_safe_int(payload.get("installation"), "id")
    gh_repo_id = _extract_safe_int(payload.get("repository"), "id")

    # 6. Persist unique delivery record; duplicates return 200 without reprocessing
    delivery = GitHubWebhookDelivery(
        delivery_id=delivery_id,
        event_name=event_name,
        action=action_str,
        github_installation_id=gh_inst_id,
        github_repo_id=gh_repo_id,
        payload_sha256=payload_sha256,
        payload_bytes=len(raw_body),
        status=WebhookDeliveryStatus.RECEIVED,
    )
    try:
        db.add(delivery)
        db.flush()
    except IntegrityError:
        db.rollback()
        logger.info(
            "github_webhook_duplicate_ignored",
            extra={"delivery_id": delivery_id, "event_name": event_name},
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "duplicate", "delivery_id": delivery_id},
        )
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error(
            "github_webhook_db_unavailable",
            extra={"delivery_id": delivery_id, "error_class": type(exc).__name__},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable.",
        ) from exc

    # 7. Publish confirmed delivery to durable RabbitMQ exchange aegis.github BEFORE commit
    transport: GitHubTransport | None = getattr(request.app.state, "github_transport", None)
    if transport is None:
        db.rollback()
        logger.error(
            "github_webhook_transport_unavailable",
            extra={"delivery_id": delivery_id, "event_name": event_name},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Message broker unavailable.",
        )

    try:
        await transport.publish_webhook_delivery(
            delivery_id=delivery_id,
            event_name=event_name,
            payload=payload,
            correlation_id=f"gh-wh-{delivery_id}",
        )
    except Exception as exc:
        db.rollback()
        logger.error(
            "github_webhook_publish_failed",
            extra={
                "delivery_id": delivery_id,
                "event_name": event_name,
                "error_class": type(exc).__name__,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Message broker unavailable.",
        ) from exc

    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error(
            "github_webhook_commit_failed",
            extra={"delivery_id": delivery_id, "error_class": type(exc).__name__},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable.",
        ) from exc

    logger.info(
        "github_webhook_accepted",
        extra={
            "delivery_id": delivery_id,
            "event_name": event_name,
            "payload_bytes": len(raw_body),
            "payload_sha256": payload_sha256,
        },
    )
    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={"status": "accepted", "delivery_id": delivery_id, "event": event_name},
    )
