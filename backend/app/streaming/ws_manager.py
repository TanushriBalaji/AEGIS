import asyncio
from dataclasses import dataclass, field
import json
import logging
from typing import Any

from fastapi import WebSocket

from app.core.config import get_settings

logger = logging.getLogger(__name__)

SEVERITY_RANK: dict[str, int] = {
    "TRACE": 10,
    "DEBUG": 20,
    "INFO": 30,
    "WARNING": 40,
    "ERROR": 50,
    "CRITICAL": 60,
}


@dataclass(eq=False)
class StreamClient:
    user_id: int
    websocket: WebSocket
    queue: asyncio.Queue[str]
    service_filter: str | None = None
    min_severity_rank: int | None = None
    slow_disconnect_event: asyncio.Event = field(default_factory=asyncio.Event)

    def matches(self, event_dict: dict[str, Any]) -> bool:
        if self.service_filter is not None:
            if str(event_dict.get("service_name", "")).lower() != self.service_filter:
                return False
        if self.min_severity_rank is not None:
            event_sev = str(event_dict.get("severity", "")).upper()
            if SEVERITY_RANK.get(event_sev, 0) < self.min_severity_rank:
                return False
        return True


class WebSocketStreamManager:
    """In-process manager for authenticated telemetry WebSocket clients."""

    def __init__(
        self,
        *,
        max_connections: int | None = None,
        max_connections_per_user: int | None = None,
        client_queue_size: int | None = None,
    ) -> None:
        cfg = get_settings()
        self.max_connections = (
            max_connections if max_connections is not None else cfg.ws_max_connections
        )
        self.max_connections_per_user = (
            max_connections_per_user
            if max_connections_per_user is not None
            else cfg.ws_max_connections_per_user
        )
        self.client_queue_size = (
            client_queue_size if client_queue_size is not None else cfg.ws_client_queue_size
        )
        self._clients: set[StreamClient] = set()
        self._user_counts: dict[int, int] = {}
        self._lock = asyncio.Lock()

    @property
    def active_connections(self) -> int:
        return len(self._clients)

    async def register(self, user_id: int, websocket: WebSocket) -> StreamClient | None:
        async with self._lock:
            if len(self._clients) >= self.max_connections:
                return None
            if self._user_counts.get(user_id, 0) >= self.max_connections_per_user:
                return None

            client = StreamClient(
                user_id=user_id,
                websocket=websocket,
                queue=asyncio.Queue(maxsize=self.client_queue_size),
            )
            self._clients.add(client)
            self._user_counts[user_id] = self._user_counts.get(user_id, 0) + 1
            return client

    async def unregister(self, client: StreamClient) -> None:
        async with self._lock:
            if client not in self._clients:
                return
            self._clients.discard(client)
            remaining = self._user_counts.get(client.user_id, 1) - 1
            if remaining <= 0:
                self._user_counts.pop(client.user_id, None)
            else:
                self._user_counts[client.user_id] = remaining

    async def broadcast_event(self, event_dict: dict[str, Any]) -> int:
        frame = json.dumps({"type": "telemetry_event", "event": event_dict}, ensure_ascii=False)
        async with self._lock:
            clients_snapshot = list(self._clients)

        delivered = 0
        slow_clients: list[StreamClient] = []
        for client in clients_snapshot:
            if not client.matches(event_dict):
                continue
            try:
                client.queue.put_nowait(frame)
                delivered += 1
            except asyncio.QueueFull:
                slow_clients.append(client)

        for slow in slow_clients:
            logger.warning(
                "ws_slow_client_disconnected",
                extra={"user_id": slow.user_id},
            )
            slow.slow_disconnect_event.set()
            await self.unregister(slow)

        return delivered
