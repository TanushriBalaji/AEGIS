"""Publisher-confirmed signal transport and best-effort incident fanout."""

import asyncio
import json
import logging
from typing import Any

from aio_pika import DeliveryMode, ExchangeType, Message
from aio_pika.abc import AbstractChannel, AbstractExchange, AbstractRobustConnection

from app.core.config import get_settings
from app.messaging.connection import connect_robust_safe
from app.messaging.detection_topology import (
    DeclaredDetectionTopology,
    DetectionTopology,
    declare_detection_topology,
)

logger = logging.getLogger(__name__)


class DetectionTransport:
    def __init__(
        self,
        *,
        rabbitmq_url: str | None = None,
        topology: DetectionTopology | None = None,
        publish_timeout_seconds: float = 5.0,
    ) -> None:
        settings = get_settings()
        self._url = rabbitmq_url or settings.rabbitmq_url
        self._topology = topology or DetectionTopology(
            retry_tiers_seconds=settings.retry_delays_tuple
        )
        self._timeout = publish_timeout_seconds
        self._connection: AbstractRobustConnection | None = None
        self._channel: AbstractChannel | None = None
        self._declared: DeclaredDetectionTopology | None = None
        self._lock = asyncio.Lock()

    @property
    def is_healthy(self) -> bool:
        connection = self._connection
        return bool(
            connection is not None
            and not connection.is_closed
            and not getattr(connection, "reconnecting", False)
            and self._channel is not None
            and not self._channel.is_closed
            and self._declared is not None
        )

    @property
    def declared(self) -> DeclaredDetectionTopology | None:
        return self._declared

    @property
    def topology(self) -> DetectionTopology:
        return self._topology

    async def connect(self) -> None:
        async with self._lock:
            if self.is_healthy:
                return
            await self._reset_locked()
            self._connection = await connect_robust_safe(self._url, timeout=self._timeout)
            try:
                self._channel = await self._connection.channel(publisher_confirms=True)
                self._declared = await declare_detection_topology(self._channel, self._topology)
            except BaseException:
                await self._reset_locked()
                raise

    async def _reset_locked(self) -> None:
        self._declared = None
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

    async def publish_signal(self, payload: dict[str, Any], *, signal_id: str) -> None:
        await self.connect()
        assert self._declared is not None
        message = Message(
            body=json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
            delivery_mode=DeliveryMode.PERSISTENT,
            content_type="application/json",
            message_id=signal_id,
            headers={"schema_version": 1},
        )
        # The channel uses publisher confirms. A false confirmation raises here.
        confirmation = await self._declared.signal_exchange.publish(
            message,
            routing_key=self._topology.signal_routing_key,
            mandatory=True,
            timeout=self._timeout,
        )
        if confirmation is False:
            raise RuntimeError("detection signal publish was not confirmed")

    async def health_probe(self) -> bool:
        try:
            await self.connect()
            assert self._channel is not None
            await self._channel.declare_exchange(
                self._topology.signal_exchange_name,
                ExchangeType.DIRECT,
                durable=True,
                passive=True,
                timeout=2.0,
            )
            return self.is_healthy
        except Exception:
            return False

    async def publish_retry(
        self,
        *,
        body: bytes,
        message_id: str | None,
        retry_count: int,
        error_class: str,
        tier_seconds: int,
        delay_seconds: float,
    ) -> None:
        await self.connect()
        assert self._declared is not None
        message = Message(
            body=body,
            delivery_mode=DeliveryMode.PERSISTENT,
            content_type="application/json",
            message_id=message_id,
            expiration=max(0.05, delay_seconds),
            headers={"x-retry-count": retry_count, "x-last-error-class": error_class},
        )
        confirmation = await self._declared.retry_exchange.publish(
            message,
            routing_key=self._topology.retry_routing_key(tier_seconds),
            mandatory=True,
            timeout=self._timeout,
        )
        if confirmation is False:
            raise RuntimeError("detection retry publish was not confirmed")

    async def publish_dead_letter(
        self,
        *,
        body: bytes,
        message_id: str | None,
        retry_count: int,
        error_class: str,
    ) -> None:
        await self.connect()
        assert self._declared is not None
        message = Message(
            body=body,
            delivery_mode=DeliveryMode.PERSISTENT,
            content_type="application/json",
            message_id=message_id,
            headers={"x-retry-count": retry_count, "x-error-class": error_class},
        )
        confirmation = await self._declared.dlq_exchange.publish(
            message,
            routing_key=self._topology.dlq_routing_key,
            mandatory=True,
            timeout=self._timeout,
        )
        if confirmation is False:
            raise RuntimeError("detection DLQ publish was not confirmed")

    async def publish_incident_live(self, summary: dict[str, Any]) -> None:
        try:
            await self.connect()
            assert self._declared is not None
            message = Message(
                body=json.dumps(summary, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
                delivery_mode=DeliveryMode.NOT_PERSISTENT,
                content_type="application/json",
            )
            await self._declared.live_exchange.publish(
                message,
                routing_key="",
                mandatory=False,
                timeout=self._timeout,
            )
        except Exception as exc:
            logger.warning("incident_live_publish_failed", extra={"error_class": type(exc).__name__})

    async def close(self) -> None:
        async with self._lock:
            await self._reset_locked()
