from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import secrets
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.ingestion_client import IngestionClient

audit_logger = logging.getLogger("aegis.audit")

KEY_HEADER_PREFIX = "aegis_ing_"
LAST_USED_THROTTLE_SECONDS = 60


def generate_ingestion_api_key() -> tuple[str, str, str]:
    """Generate (full_key, key_prefix, key_hash) for a service ingestion client."""
    prefix = secrets.token_hex(6)  # 12 hex chars, guaranteed no underscores
    secret = secrets.token_urlsafe(32)
    raw_key = f"{KEY_HEADER_PREFIX}{prefix}_{secret}"
    key_hash = hash_ingestion_key(raw_key)
    return raw_key, prefix, key_hash


def hash_ingestion_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def parse_ingestion_key(raw_key: str) -> tuple[str, str] | None:
    if not raw_key.startswith(KEY_HEADER_PREFIX):
        return None
    remainder = raw_key[len(KEY_HEADER_PREFIX) :]
    if "_" not in remainder:
        return None
    prefix, secret = remainder.split("_", 1)
    if not (6 <= len(prefix) <= 32) or len(secret) < 16:
        return None
    return prefix, secret


def extract_ingestion_key(request: Request) -> str | None:
    api_key_header = request.headers.get("x-api-key")
    if api_key_header:
        return api_key_header.strip()

    auth_header = request.headers.get("authorization")
    if auth_header:
        parts = auth_header.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
    return None


def get_ingestion_client(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> IngestionClient:
    raw_key = extract_ingestion_key(request)
    if not raw_key:
        audit_logger.warning(
            "ingestion_auth_failed",
            extra={"audit_event": "ingestion_auth_failed", "reason": "missing_key"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing ingestion API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    parsed = parse_ingestion_key(raw_key)
    if parsed is None:
        audit_logger.warning(
            "ingestion_auth_failed",
            extra={"audit_event": "ingestion_auth_failed", "reason": "invalid_key_format"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid ingestion API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    prefix, _ = parsed
    client = db.scalar(select(IngestionClient).where(IngestionClient.key_prefix == prefix))
    if client is None:
        audit_logger.warning(
            "ingestion_auth_failed",
            extra={
                "audit_event": "ingestion_auth_failed",
                "reason": "unknown_prefix",
                "key_prefix": prefix,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid ingestion API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    candidate_hash = hash_ingestion_key(raw_key)
    if not hmac.compare_digest(candidate_hash, client.key_hash):
        audit_logger.warning(
            "ingestion_auth_failed",
            extra={
                "audit_event": "ingestion_auth_failed",
                "reason": "hash_mismatch",
                "key_prefix": prefix,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid ingestion API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not client.is_active:
        audit_logger.warning(
            "ingestion_auth_forbidden",
            extra={
                "audit_event": "ingestion_auth_forbidden",
                "reason": "inactive_client",
                "key_prefix": prefix,
                "client_name": client.name,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Ingestion client is inactive",
        )

    now = datetime.now(timezone.utc)
    last_used = client.last_used_at
    if last_used is not None and last_used.tzinfo is None:
        last_used = last_used.replace(tzinfo=timezone.utc)
    if last_used is None or (now - last_used) >= timedelta(seconds=LAST_USED_THROTTLE_SECONDS):
        client.last_used_at = now
        db.commit()

    return client
