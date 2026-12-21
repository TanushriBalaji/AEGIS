"""RabbitMQ topology and publisher-confirmed transport for Phase 6 validation jobs (D11)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
import logging

from aio_pika import DeliveryMode, ExchangeType, Message
from aio_pika.abc import AbstractChannel, AbstractExchange, AbstractQueue, AbstractRobustConnection

from app.core.config import get_settings
from app.messaging.connection import connect_robust_safe

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ValidationTopology:
    exchange_name: str = "aegis.validation"
    routing_key: str = "validation.run.v1"
    queue_name: str = "aegis.validation"
    retry_exchange_name: str = "aegis.validation.retry"
    dlq_exchange_name: str = "aegis.validation.dlq"
    dlq_routing_key: str = "validation.dlq"
    dlq_queue_name: str = "aegis.validation.dlq"
    retry_tiers_seconds: tuple[int, ...] = (5, 30, 120)

    def retry_routing_key(self, tier: int) -> str:
        return f"retry.{tier}s"

    def retry_queue_name(self, tier: int) -> str:
        return f"{self.queue_name}.retry.{tier}s"


@dataclass
class DeclaredValidationTopology:
    exchange: AbstractExchange
    retry_exchange: AbstractExchange
    dlq_exchange: AbstractExchange
    queue: AbstractQueue
    dlq_queue: AbstractQueue
    retry_queues: dict[int, AbstractQueue]


async def declare_validation_topology(
    channel: AbstractChannel,
    topology: ValidationTopology,
) -> DeclaredValidationTopology:
    exchange = await channel.declare_exchange(
        topology.exchange_name,
        ExchangeType.DIRECT,
        durable=True,
    )
    retry_exchange = await channel.declare_exchange(
        topology.retry_exchange_name,
        ExchangeType.DIRECT,
        durable=True,
    )
    dlq_exchange = await channel.declare_exchange(
        topology.dlq_exchange_name,
        ExchangeType.DIRECT,
        durable=True,
    )

    queue = await channel.declare_queue(topology.queue_name, durable=True)
    await queue.bind(exchange, routing_key=topology.routing_key)

    dlq_queue = await channel.declare_queue(topology.dlq_queue_name, durable=True)
    await dlq_queue.bind(dlq_exchange, routing_key=topology.dlq_routing_key)

    retry_queues: dict[int, AbstractQueue] = {}
    for tier in topology.retry_tiers_seconds:
        retry_queue = await channel.declare_queue(
            topology.retry_queue_name(tier),
            durable=True,
            arguments={
                "x-dead-letter-exchange": topology.exchange_name,
                "x-dead-letter-routing-key": topology.routing_key,
            },
        )
        await retry_queue.bind(retry_exchange, routing_key=topology.retry_routing_key(tier))
        retry_queues[tier] = retry_queue

    return DeclaredValidationTopology(
        exchange=exchange,
        retry_exchange=retry_exchange,
        dlq_exchange=dlq_exchange,
        queue=queue,
        dlq_queue=dlq_queue,
        retry_queues=retry_queues,
    )


class ValidationTransport:
    """Publisher-confirmed RabbitMQ transport for Phase 6 sandbox validation jobs."""

    def __init__(
        self,
        *,
        rabbitmq_url: str | None = None,
        topology: ValidationTopology | None = None,
        publish_timeout_seconds: float = 5.0,
    ) -> None:
        cfg = get_settings()
        self._url = rabbitmq_url or cfg.rabbitmq_url
        self._topology = topology or ValidationTopology(
            retry_tiers_seconds=cfg.retry_delays_tuple
        )
        self._timeout = publish_timeout_seconds
        self._connection: AbstractRobustConnection | None = None
        self._channel: AbstractChannel | None = None
        self._declared: DeclaredValidationTopology | None = None
        self._lock = asyncio.Lock()

    @property
    def topology(self) -> ValidationTopology:
        return self._topology

    @property
    def declared(self) -> DeclaredValidationTopology | None:
        return self._declared

    @property
    def is_healthy(self) -> bool:
        conn = self._connection
        return bool(
            conn is not None
            and not conn.is_closed
            and not getattr(conn, "reconnecting", False)
            and self._channel is not None
            and not self._channel.is_closed
            and self._declared is not None
        )

    async def connect(self) -> None:
        async with self._lock:
            if self.is_healthy:
                return
            await self._reset_locked()
            self._connection = await connect_robust_safe(self._url, timeout=self._timeout)
            try:
                self._channel = await self._connection.channel(publisher_confirms=True)
                await self._channel.set_qos(prefetch_count=1)
                self._declared = await declare_validation_topology(self._channel, self._topology)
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

    async def close(self) -> None:
        async with self._lock:
            await self._reset_locked()

    async def publish_validation_job(
        self,
        *,
        validation_run_id: int,
        proposal_id: int,
        patch_version_id: int,
        correlation_id: str | None = None,
    ) -> None:
        if not self.is_healthy:
            await self.connect()
        assert self._declared is not None
        payload = json.dumps(
            {
                "validation_run_id": int(validation_run_id),
                "proposal_id": int(proposal_id),
                "patch_version_id": int(patch_version_id),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        message = Message(
            body=payload,
            content_type="application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            correlation_id=correlation_id or f"val-{validation_run_id}",
            headers={"x-retry-count": 0},
        )
        await asyncio.wait_for(
            self._declared.exchange.publish(message, routing_key=self._topology.routing_key),
            timeout=self._timeout,
        )

    async def publish_retry(
        self,
        *,
        body: bytes,
        retry_count: int,
        tier_seconds: int,
        error_class: str,
        correlation_id: str | None = None,
    ) -> None:
        if not self.is_healthy:
            await self.connect()
        assert self._declared is not None
        message = Message(
            body=body,
            content_type="application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            expiration=int(tier_seconds * 1000),
            correlation_id=correlation_id,
            headers={
                "x-retry-count": int(retry_count),
                "x-last-error-class": error_class[:200],
            },
        )
        await asyncio.wait_for(
            self._declared.retry_exchange.publish(
                message,
                routing_key=self._topology.retry_routing_key(tier_seconds),
            ),
            timeout=self._timeout,
        )

    async def publish_dead_letter(
        self,
        *,
        body: bytes,
        error_class: str,
        retry_count: int,
        correlation_id: str | None = None,
    ) -> None:
        if not self.is_healthy:
            await self.connect()
        assert self._declared is not None
        message = Message(
            body=body,
            content_type="application/json",
            delivery_mode=DeliveryMode.PERSISTENT,
            correlation_id=correlation_id,
            headers={
                "x-retry-count": int(retry_count),
                "x-dlq-error-class": error_class[:200],
            },
        )
        await asyncio.wait_for(
            self._declared.dlq_exchange.publish(
                message,
                routing_key=self._topology.dlq_routing_key,
            ),
            timeout=self._timeout,
        )


_shared_validation_transport: ValidationTransport | None = None


def get_validation_transport() -> ValidationTransport:
    global _shared_validation_transport
    if _shared_validation_transport is None:
        _shared_validation_transport = ValidationTransport()
    return _shared_validation_transport
