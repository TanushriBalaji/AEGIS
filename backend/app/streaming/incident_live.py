"""Authenticated incident WebSocket fanout over the ephemeral RabbitMQ exchange."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any

from aio_pika import ExchangeType, Message
from aio_pika.abc import AbstractRobustConnection
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from app.api.stream_routes import _extract_and_authenticate, _is_origin_allowed
from app.core.config import get_settings
from app.core.security import decode_access_token
from app.messaging.connection import connect_robust_safe
from app.models.user import User

logger = logging.getLogger(__name__)
incident_stream_router = APIRouter()

_SEVERITY_RANK = {"INFORMATIONAL": 1, "SEV-4": 2, "SEV-3": 3, "SEV-2": 4, "SEV-1": 5}
_LIVE_FIELDS = frozenset(
    {"incident_id", "incident_key", "service", "rule_id", "status", "severity", "action", "last_seen_at"}
)


def sanitize_live_summary(value: Any) -> dict[str, Any] | None:
    """Accept only the compact, non-telemetry incident event contract."""
    if not isinstance(value, dict):
        return None
    required = {"incident_id", "service", "status", "severity", "action"}
    if not required.issubset(value):
        return None
    if isinstance(value["incident_id"], bool) or not isinstance(value["incident_id"], int):
        return None
    if any(not isinstance(value.get(name), str) or len(value[name]) > cap for name, cap in (
        ("service", 100), ("status", 32), ("severity", 32), ("action", 32),
    )):
        return None
    cleaned = {key: value[key] for key in _LIVE_FIELDS if key in value}
    for key, cap in (("incident_key", 64), ("rule_id", 100), ("last_seen_at", 64)):
        if key in cleaned and (not isinstance(cleaned[key], str) or len(cleaned[key]) > cap):
            return None
    return cleaned


@dataclass(eq=False)
class IncidentStreamClient:
    user_id: int
    websocket: WebSocket
    queue: asyncio.Queue[str]
    service_filter: str | None = None
    min_severity_rank: int | None = None
    slow_disconnect_event: asyncio.Event = field(default_factory=asyncio.Event)

    def matches(self, event: dict[str, Any]) -> bool:
        if self.service_filter is not None and event.get("service", "").lower() != self.service_filter:
            return False
        if self.min_severity_rank is not None:
            if _SEVERITY_RANK.get(str(event.get("severity", "")).upper(), 0) < self.min_severity_rank:
                return False
        return True


class IncidentStreamManager:
    """Bounded per-client queues; a slow consumer is disconnected."""

    def __init__(
        self,
        *,
        max_connections: int | None = None,
        max_connections_per_user: int | None = None,
        client_queue_size: int | None = None,
    ) -> None:
        cfg = get_settings()
        self.max_connections = max_connections or cfg.ws_max_connections
        self.max_connections_per_user = max_connections_per_user or cfg.ws_max_connections_per_user
        self.client_queue_size = client_queue_size or cfg.ws_client_queue_size
        self._clients: set[IncidentStreamClient] = set()
        self._user_counts: dict[int, int] = {}
        self._lock = asyncio.Lock()

    @property
    def active_connections(self) -> int:
        return len(self._clients)

    async def register(
        self,
        user_id: int,
        websocket: WebSocket,
        *,
        service_filter: str | None = None,
        min_severity_rank: int | None = None,
    ) -> IncidentStreamClient | None:
        async with self._lock:
            if len(self._clients) >= self.max_connections:
                return None
            if self._user_counts.get(user_id, 0) >= self.max_connections_per_user:
                return None
            client = IncidentStreamClient(
                user_id=user_id,
                websocket=websocket,
                queue=asyncio.Queue(maxsize=self.client_queue_size),
                service_filter=service_filter,
                min_severity_rank=min_severity_rank,
            )
            self._clients.add(client)
            self._user_counts[user_id] = self._user_counts.get(user_id, 0) + 1
            return client

    async def unregister(self, client: IncidentStreamClient) -> None:
        async with self._lock:
            if client not in self._clients:
                return
            self._clients.remove(client)
            remaining = self._user_counts.get(client.user_id, 1) - 1
            if remaining:
                self._user_counts[client.user_id] = remaining
            else:
                self._user_counts.pop(client.user_id, None)

    async def broadcast_incident(self, event: dict[str, Any]) -> int:
        safe_event = sanitize_live_summary(event)
        if safe_event is None:
            return 0
        frame = json.dumps({"type": "incident_event", "event": safe_event}, separators=(",", ":"))
        async with self._lock:
            clients = tuple(self._clients)
        delivered = 0
        slow: list[IncidentStreamClient] = []
        for client in clients:
            if not client.matches(safe_event):
                continue
            try:
                client.queue.put_nowait(frame)
                delivered += 1
            except asyncio.QueueFull:
                slow.append(client)
        for client in slow:
            client.slow_disconnect_event.set()
            await self.unregister(client)
            logger.warning("incident_ws_slow_client_disconnected", extra={"user_id": client.user_id})
        return delivered


class IncidentLiveStream:
    """RabbitMQ subscriber and best-effort publisher for incident summaries."""

    def __init__(self, *, manager: IncidentStreamManager | None = None, url: str | None = None) -> None:
        self.manager = manager or IncidentStreamManager()
        self._url = url or get_settings().rabbitmq_url
        self._connection: AbstractRobustConnection | None = None
        self._exchange: Any = None
        self._task: asyncio.Task[None] | None = None
        self._stopping = asyncio.Event()

    def start_background(self) -> None:
        if self._task is None or self._task.done():
            self._stopping.clear()
            self._task = asyncio.create_task(self._run(), name="incident-live-subscriber")

    async def _run(self) -> None:
        delay = 1.0
        while not self._stopping.is_set():
            try:
                self._connection = await connect_robust_safe(self._url, timeout=5.0)
                channel = await self._connection.channel()
                self._exchange = await channel.declare_exchange(
                    "aegis.incidents.live", ExchangeType.FANOUT, durable=False, auto_delete=False
                )
                queue = await channel.declare_queue("", durable=False, exclusive=True, auto_delete=True)
                await queue.bind(self._exchange)
                await queue.consume(self._on_message, no_ack=False)
                delay = 1.0
                await self._stopping.wait()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._exchange = None
                logger.warning("incident_live_subscriber_unavailable", extra={"error_class": type(exc).__name__})
                if self._connection is not None and not self._connection.is_closed:
                    await self._connection.close()
                self._connection = None
                try:
                    await asyncio.wait_for(self._stopping.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass
                delay = min(delay * 2, 30.0)
            finally:
                if self._connection is not None and self._connection.is_closed:
                    self._connection = None

    async def _on_message(self, message: Any) -> None:
        try:
            body = json.loads(message.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            await message.ack()
            return
        safe = sanitize_live_summary(body)
        if safe is not None:
            await self.manager.broadcast_incident(safe)
        await message.ack()

    async def publish_summary(self, summary: dict[str, Any]) -> None:
        safe = sanitize_live_summary(summary)
        exchange = self._exchange
        if safe is None or exchange is None:
            return
        try:
            await exchange.publish(
                Message(json.dumps(safe, separators=(",", ":")).encode("utf-8")),
                routing_key="",
                mandatory=False,
            )
        except Exception as exc:
            logger.warning("incident_live_publish_failed", extra={"error_class": type(exc).__name__})

    async def stop(self) -> None:
        self._stopping.set()
        task = self._task
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            self._task = None
        if self._connection is not None and not self._connection.is_closed:
            await self._connection.close()
        self._connection = None
        self._exchange = None


def get_incident_stream_manager(websocket: WebSocket) -> IncidentStreamManager:
    stream = getattr(websocket.app.state, "incident_live_stream", None)
    if stream is None:
        stream = IncidentLiveStream()
        websocket.app.state.incident_live_stream = stream
    return stream.manager


async def _send_incident_frames(client: IncidentStreamClient) -> None:
    cfg = get_settings()
    while True:
        get_task = asyncio.create_task(client.queue.get())
        slow_task = asyncio.create_task(client.slow_disconnect_event.wait())
        try:
            done, _pending = await asyncio.wait(
                {get_task, slow_task}, timeout=cfg.ws_heartbeat_seconds, return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            for task in (get_task, slow_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(get_task, slow_task, return_exceptions=True)
        if slow_task in done:
            await client.websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Slow consumer disconnected")
            return
        if get_task in done:
            await client.websocket.send_text(get_task.result())
        else:
            await client.websocket.send_json({"type": "ping"})


async def _receive_incident_controls(client: IncidentStreamClient) -> None:
    cfg = get_settings()
    while True:
        try:
            raw = await asyncio.wait_for(client.websocket.receive_text(), timeout=cfg.ws_idle_timeout_seconds)
        except asyncio.TimeoutError:
            await client.websocket.close(code=status.WS_1000_NORMAL_CLOSURE, reason="Idle timeout")
            return
        except WebSocketDisconnect:
            return
        if len(raw.encode("utf-8")) > cfg.ws_max_client_message_bytes:
            await client.websocket.close(code=status.WS_1009_MESSAGE_TOO_BIG, reason="Message too large")
            return
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and data.get("type") == "ping":
            await client.websocket.send_json({"type": "pong"})


@incident_stream_router.websocket("/api/v1/incidents/stream")
async def incidents_stream_websocket(websocket: WebSocket) -> None:
    origin = websocket.headers.get("origin")
    if not _is_origin_allowed(origin):
        await websocket.accept()
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Origin not allowed")
        return
    await websocket.accept()
    user = await _extract_and_authenticate(websocket)
    if user is None:
        return

    cfg = get_settings()
    service = websocket.query_params.get("service")
    service_filter = service.strip().lower() if service and service.strip() else None
    if service_filter is not None and len(service_filter) > 100:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid service filter")
        return
    min_severity = websocket.query_params.get("min_severity")
    severity_rank = None
    if min_severity:
        severity_rank = _SEVERITY_RANK.get(min_severity.strip().upper())
        if severity_rank is None:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid severity filter")
            return

    manager = get_incident_stream_manager(websocket)
    client = await manager.register(
        user.id, websocket, service_filter=service_filter, min_severity_rank=severity_rank
    )
    if client is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Connection limit exceeded")
        return

    sender: asyncio.Task[None] | None = None
    receiver: asyncio.Task[None] | None = None
    try:
        await websocket.send_json({"type": "auth_ok", "user_id": user.id})
        sender = asyncio.create_task(_send_incident_frames(client))
        receiver = asyncio.create_task(_receive_incident_controls(client))
        done, pending = await asyncio.wait({sender, receiver}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in pending:
            try:
                await task
            except asyncio.CancelledError:
                pass
        for task in done:
            if not task.cancelled():
                _ = task.exception()
    except asyncio.CancelledError:
        for task in (sender, receiver):
            if task is not None and not task.done():
                task.cancel()
        children = [task for task in (sender, receiver) if task is not None]
        if children:
            await asyncio.gather(*children, return_exceptions=True)
        raise
    finally:
        await manager.unregister(client)

