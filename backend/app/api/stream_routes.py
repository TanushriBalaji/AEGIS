import asyncio
import json
import logging
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from app.core.config import get_settings
from app.core.security import decode_access_token
from app.database.connection import SessionLocal, get_db
from app.ingestion.auth import KEY_HEADER_PREFIX
from app.ingestion.schemas import SEVERITY_ALIASES
from app.models.user import User
from app.streaming.ws_manager import SEVERITY_RANK, StreamClient, WebSocketStreamManager

audit_logger = logging.getLogger("aegis.audit")
stream_router = APIRouter()


def get_ws_manager(websocket: WebSocket) -> WebSocketStreamManager:
    manager = getattr(websocket.app.state, "ws_manager", None)
    if manager is None:
        manager = WebSocketStreamManager()
        websocket.app.state.ws_manager = manager
    return manager


def _is_origin_allowed(origin: str | None) -> bool:
    if not origin:
        return True
    normalized = origin.strip().rstrip("/").lower()
    allowed = {o.lower() for o in get_settings().ws_allowed_origins_list}
    return normalized in allowed


def _load_active_user_for_token(token: str, websocket: WebSocket) -> User | None:
    if not token or token.startswith(KEY_HEADER_PREFIX):
        return None
    subject = decode_access_token(token)
    if subject is None:
        return None
    try:
        user_id = int(subject)
    except ValueError:
        return None

    # Honor FastAPI get_db dependency override in tests while avoiding holding a DB session open.
    db_override = websocket.app.dependency_overrides.get(get_db)
    if db_override is not None:
        gen = db_override()
        try:
            db = next(gen)
            user = db.get(User, user_id)
            if user is None or not user.is_active:
                return None
            return user
        finally:
            gen.close()

    with SessionLocal() as db:
        user = db.get(User, user_id)
        if user is None or not user.is_active:
            return None
        return user


async def _extract_and_authenticate(websocket: WebSocket) -> User | None:
    cfg = get_settings()

    # Reject query-string tokens strictly (leaks into access logs and browser history).
    if "token" in websocket.query_params or "access_token" in websocket.query_params:
        audit_logger.warning(
            "ws_auth_failed",
            extra={"audit_event": "ws_auth_failed", "reason": "query_string_token_forbidden"},
        )
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Token must not be passed in query string",
        )
        return None

    auth_header = websocket.headers.get("authorization")
    token: str | None = None
    if auth_header:
        parts = auth_header.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1].strip()
        else:
            audit_logger.warning(
                "ws_auth_failed",
                extra={"audit_event": "ws_auth_failed", "reason": "invalid_auth_header"},
            )
            await websocket.close(
                code=status.WS_1008_POLICY_VIOLATION,
                reason="Authentication failed",
            )
            return None
    else:
        # Expect first message: {"type": "auth", "token": "<jwt>"} within WS_AUTH_TIMEOUT_SECONDS
        try:
            raw_msg = await asyncio.wait_for(
                websocket.receive_text(),
                timeout=cfg.ws_auth_timeout_seconds,
            )
        except (asyncio.TimeoutError, WebSocketDisconnect):
            audit_logger.warning(
                "ws_auth_failed",
                extra={"audit_event": "ws_auth_failed", "reason": "auth_timeout"},
            )
            try:
                await websocket.close(
                    code=status.WS_1008_POLICY_VIOLATION,
                    reason="Authentication timeout",
                )
            except Exception:
                pass
            return None

        if len(raw_msg.encode("utf-8")) > cfg.ws_max_client_message_bytes:
            audit_logger.warning(
                "ws_auth_failed",
                extra={"audit_event": "ws_auth_failed", "reason": "auth_message_too_large"},
            )
            await websocket.close(code=status.WS_1009_MESSAGE_TOO_BIG, reason="Message too large")
            return None

        try:
            parsed: Any = json.loads(raw_msg)
        except json.JSONDecodeError:
            parsed = None

        if (
            not isinstance(parsed, dict)
            or parsed.get("type") != "auth"
            or not isinstance(parsed.get("token"), str)
        ):
            audit_logger.warning(
                "ws_auth_failed",
                extra={"audit_event": "ws_auth_failed", "reason": "invalid_auth_message"},
            )
            await websocket.close(
                code=status.WS_1008_POLICY_VIOLATION,
                reason="Authentication required",
            )
            return None
        token = parsed["token"].strip()

    if token.startswith(KEY_HEADER_PREFIX):
        audit_logger.warning(
            "ws_auth_failed",
            extra={"audit_event": "ws_auth_failed", "reason": "ingestion_key_not_allowed"},
        )
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Authentication failed",
        )
        return None

    user = _load_active_user_for_token(token, websocket)
    if user is None:
        audit_logger.warning(
            "ws_auth_failed",
            extra={"audit_event": "ws_auth_failed", "reason": "invalid_or_inactive_user"},
        )
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Authentication failed",
        )
        return None
    return user


async def _sender_loop(client: StreamClient, *, heartbeat_seconds: int) -> None:
    while True:
        get_task = asyncio.create_task(client.queue.get())
        slow_task = asyncio.create_task(client.slow_disconnect_event.wait())
        try:
            done, pending = await asyncio.wait(
                {get_task, slow_task},
                timeout=heartbeat_seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for p in pending:
                p.cancel()
            if slow_task in done:
                await client.websocket.close(
                    code=status.WS_1008_POLICY_VIOLATION,
                    reason="Slow consumer disconnected",
                )
                return
            if get_task in done:
                frame = get_task.result()
                await client.websocket.send_text(frame)
            else:
                await client.websocket.send_json({"type": "ping"})
        except WebSocketDisconnect:
            return
        except Exception:
            return


async def _receiver_loop(
    client: StreamClient,
    *,
    idle_timeout_seconds: int,
    max_message_bytes: int,
) -> None:
    while True:
        try:
            raw = await asyncio.wait_for(
                client.websocket.receive_text(),
                timeout=idle_timeout_seconds,
            )
        except asyncio.TimeoutError:
            try:
                await client.websocket.close(
                    code=status.WS_1000_NORMAL_CLOSURE,
                    reason="Idle timeout",
                )
            except Exception:
                pass
            return
        except WebSocketDisconnect:
            return

        if len(raw.encode("utf-8")) > max_message_bytes:
            await client.websocket.close(
                code=status.WS_1009_MESSAGE_TOO_BIG,
                reason="Message too large",
            )
            return

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue

        if not isinstance(data, dict):
            continue

        msg_type = data.get("type")
        if msg_type == "ping":
            await client.websocket.send_json({"type": "pong"})
        elif msg_type == "pong":
            continue
        elif msg_type == "filter":
            svc = data.get("service_name")
            if isinstance(svc, str) and svc.strip():
                client.service_filter = svc.strip().lower()
            elif svc is None:
                client.service_filter = None

            min_sev = data.get("min_severity")
            if isinstance(min_sev, str) and min_sev.strip():
                canonical = SEVERITY_ALIASES.get(min_sev.strip().upper())
                if canonical is not None:
                    client.min_severity_rank = SEVERITY_RANK[canonical]
            elif min_sev is None:
                client.min_severity_rank = None

            await client.websocket.send_json(
                {
                    "type": "filter_ok",
                    "service_name": client.service_filter,
                    "min_severity_rank": client.min_severity_rank,
                }
            )


@stream_router.websocket("/api/v1/telemetry/stream")
async def telemetry_stream_websocket(websocket: WebSocket) -> None:
    origin = websocket.headers.get("origin")
    if not _is_origin_allowed(origin):
        audit_logger.warning(
            "ws_auth_failed",
            extra={"audit_event": "ws_auth_failed", "reason": "origin_not_allowed"},
        )
        await websocket.accept()
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Origin not allowed",
        )
        return

    await websocket.accept()
    user = await _extract_and_authenticate(websocket)
    if user is None:
        return

    ws_manager = get_ws_manager(websocket)
    client = await ws_manager.register(user.id, websocket)
    if client is None:
        audit_logger.warning(
            "ws_connection_limit_exceeded",
            extra={"audit_event": "ws_connection_limit_exceeded", "user_id": user.id},
        )
        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Connection limit exceeded",
        )
        return

    cfg = get_settings()
    try:
        await websocket.send_json({"type": "auth_ok", "user_id": user.id})
        sender = asyncio.create_task(
            _sender_loop(client, heartbeat_seconds=cfg.ws_heartbeat_seconds)
        )
        receiver = asyncio.create_task(
            _receiver_loop(
                client,
                idle_timeout_seconds=cfg.ws_idle_timeout_seconds,
                max_message_bytes=cfg.ws_max_client_message_bytes,
            )
        )
        done, pending = await asyncio.wait(
            {sender, receiver},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        for task in pending:
            try:
                await task
            except asyncio.CancelledError:
                pass
        for task in done:
            _ = task.exception() if not task.cancelled() else None
    finally:
        await ws_manager.unregister(client)
