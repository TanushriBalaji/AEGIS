import asyncio
import json
import logging

from aio_pika import ExchangeType
from aio_pika.abc import AbstractChannel, AbstractIncomingMessage, AbstractRobustConnection
from pydantic import ValidationError

from app.core.config import get_settings
from app.messaging.connection import connect_robust_safe
from app.messaging.topology import QueueTopology
from app.schemas.telemetry import TelemetryEventResponse
from app.streaming.ws_manager import WebSocketStreamManager

logger = logging.getLogger(__name__)


class LiveTelemetrySubscriber:
    """Subscribes to the RabbitMQ fanout exchange and forwards sanitized events to WebSockets."""

    def __init__(
        self,
        ws_manager: WebSocketStreamManager,
        *,
        rabbitmq_url: str | None = None,
        topology: QueueTopology | None = None,
    ) -> None:
        cfg = get_settings()
        self._ws_manager = ws_manager
        self._url = rabbitmq_url if rabbitmq_url is not None else cfg.rabbitmq_url
        self._topology = (
            topology
            if topology is not None
            else QueueTopology(retry_tiers_seconds=cfg.retry_delays_tuple)
        )
        self._connection: AbstractRobustConnection | None = None
        self._channel: AbstractChannel | None = None
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    def start_background(self) -> None:
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._run_loop())

    async def start_once(self) -> None:
        """Connect once and start consuming (used by tests and the background loop)."""
        self._connection = await connect_robust_safe(self._url, timeout=5)
        try:
            self._channel = await self._connection.channel()
            live_exchange = await self._channel.declare_exchange(
                self._topology.live_exchange,
                ExchangeType.FANOUT,
                durable=False,
            )
            queue = await self._channel.declare_queue(
                name="",
                exclusive=True,
                auto_delete=True,
            )
            await queue.bind(live_exchange)
            await queue.consume(self._on_message, no_ack=True)
        except BaseException:
            await self._close_resources()
            raise
        logger.info(
            "live_telemetry_subscriber_connected",
            extra={"exchange": self._topology.live_exchange},
        )

    async def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self.start_once()
                await self._stop_event.wait()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning(
                    "live_telemetry_subscriber_connect_retry",
                    extra={"error_type": type(exc).__name__},
                )
                await self._close_resources()
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    continue
        await self._close_resources()

    async def _on_message(self, message: AbstractIncomingMessage) -> None:
        try:
            raw = json.loads(message.body.decode("utf-8"))
            validated = TelemetryEventResponse.model_validate(raw)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            logger.warning(
                "live_telemetry_invalid_payload_ignored",
                extra={"error_type": type(exc).__name__},
            )
            return
        await self._ws_manager.broadcast_event(validated.model_dump(mode="json"))

    async def _close_resources(self) -> None:
        if self._channel is not None and not self._channel.is_closed:
            try:
                await self._channel.close()
            except Exception:
                pass
        self._channel = None
        if self._connection is not None and not self._connection.is_closed:
            try:
                await self._connection.close()
            except Exception:
                pass
        self._connection = None

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        await self._close_resources()
