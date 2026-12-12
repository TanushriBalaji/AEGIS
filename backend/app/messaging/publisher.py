import asyncio
import logging
from typing import Protocol

import aio_pika
from aio_pika import DeliveryMode, Message
from aio_pika.abc import AbstractChannel, AbstractExchange, AbstractRobustConnection

from app.core.config import get_settings
from app.messaging.connection import connect_robust_safe
from app.messaging.topology import QueueTopology, declare_topology
from app.processing.pipeline import SanitizedEvent

logger = logging.getLogger(__name__)


class PublishError(Exception):
    """Raised when RabbitMQ publishing fails or broker confirmation times out."""


class TelemetryPublisherProtocol(Protocol):
    async def publish_event(self, event: SanitizedEvent) -> None: ...

    async def is_healthy(self) -> bool: ...

    async def close(self) -> None: ...


class RabbitMQTelemetryPublisher:
    def __init__(
        self,
        *,
        rabbitmq_url: str | None = None,
        topology: QueueTopology | None = None,
        publish_timeout_seconds: float = 5.0,
    ) -> None:
        cfg = get_settings()
        self._url = rabbitmq_url if rabbitmq_url is not None else cfg.rabbitmq_url
        self._topology = (
            topology
            if topology is not None
            else QueueTopology(retry_tiers_seconds=cfg.retry_delays_tuple)
        )
        self._publish_timeout = publish_timeout_seconds
        self._connection: AbstractRobustConnection | None = None
        self._channel: AbstractChannel | None = None
        self._telemetry_exchange: AbstractExchange | None = None
        self._lock = asyncio.Lock()

    async def connect(self, *, timeout: float = 5.0) -> None:
        async with self._lock:
            if (
                self._connection is not None
                and not self._connection.is_closed
                and self._channel is not None
                and not self._channel.is_closed
                and self._telemetry_exchange is not None
            ):
                return

            await self._reset_locked()
            try:
                self._connection = await connect_robust_safe(
                    self._url,
                    timeout=timeout,
                )
                self._channel = await self._connection.channel(publisher_confirms=True)
                declared = await declare_topology(self._channel, self._topology)
                self._telemetry_exchange = declared.telemetry_exchange
            except BaseException:
                await self._reset_locked()
                raise
            logger.info("RabbitMQ telemetry publisher connected and topology declared")

    async def _reset_locked(self) -> None:
        self._telemetry_exchange = None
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

    async def publish_event(self, event: SanitizedEvent) -> None:
        try:
            await self.connect(timeout=self._publish_timeout)
            assert self._telemetry_exchange is not None

            message = Message(
                body=event.model_dump_json().encode("utf-8"),
                delivery_mode=DeliveryMode.PERSISTENT,
                content_type="application/json",
                message_id=str(event.event_id),
                headers={
                    "schema_version": event.schema_version,
                    "service_name": event.service_name,
                },
            )
            await self._telemetry_exchange.publish(
                message,
                routing_key=self._topology.telemetry_routing_key,
                mandatory=True,
                timeout=self._publish_timeout,
            )
        except Exception as exc:
            logger.error(
                "telemetry_publish_failed",
                extra={
                    "event_id": str(event.event_id),
                    "service_name": event.service_name,
                    "error_type": type(exc).__name__,
                },
            )
            async with self._lock:
                await self._reset_locked()
            raise PublishError("Message broker unavailable") from exc

    async def is_healthy(self) -> bool:
        try:
            await self.connect(timeout=2.0)
            if (
                self._connection is None
                or self._connection.is_closed
                or self._channel is None
                or self._channel.is_closed
            ):
                return False
            await self._channel.declare_exchange(
                self._topology.telemetry_exchange,
                aio_pika.ExchangeType.DIRECT,
                durable=True,
                passive=True,
                timeout=2.0,
            )
            return True
        except Exception:
            async with self._lock:
                await self._reset_locked()
            return False

    async def close(self) -> None:
        async with self._lock:
            await self._reset_locked()
