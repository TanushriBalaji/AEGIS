"""RabbitMQ topology for detection signals and incident fanout only."""

from dataclasses import dataclass

from aio_pika import ExchangeType
from aio_pika.abc import AbstractChannel, AbstractExchange, AbstractQueue


@dataclass(frozen=True)
class DetectionTopology:
    signal_exchange_name: str = "aegis.detection.signals"
    signal_routing_key: str = "signals.v1"
    manager_queue_name: str = "aegis.incident.manager"
    retry_exchange_name: str = "aegis.detection.retry"
    dlq_exchange_name: str = "aegis.detection.dlq"
    dlq_routing_key: str = "signals.dlq"
    dlq_queue_name: str = "aegis.incident.manager.dlq"
    live_exchange_name: str = "aegis.incidents.live"
    retry_tiers_seconds: tuple[int, ...] = (5, 30, 120)

    def retry_routing_key(self, tier: int) -> str:
        return f"retry.{tier}s"

    def retry_queue_name(self, tier: int) -> str:
        return f"{self.manager_queue_name}.retry.{tier}s"


@dataclass
class DeclaredDetectionTopology:
    signal_exchange: AbstractExchange
    retry_exchange: AbstractExchange
    dlq_exchange: AbstractExchange
    live_exchange: AbstractExchange
    manager_queue: AbstractQueue
    dlq_queue: AbstractQueue
    retry_queues: dict[int, AbstractQueue]


async def declare_detection_topology(
    channel: AbstractChannel,
    topology: DetectionTopology,
) -> DeclaredDetectionTopology:
    signal_exchange = await channel.declare_exchange(
        topology.signal_exchange_name,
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
    # Ephemeral websocket fanout; this exchange never shares the telemetry live path.
    live_exchange = await channel.declare_exchange(
        topology.live_exchange_name,
        ExchangeType.FANOUT,
        durable=False,
        auto_delete=False,
    )
    manager_queue = await channel.declare_queue(topology.manager_queue_name, durable=True)
    await manager_queue.bind(signal_exchange, routing_key=topology.signal_routing_key)

    dlq_queue = await channel.declare_queue(topology.dlq_queue_name, durable=True)
    await dlq_queue.bind(dlq_exchange, routing_key=topology.dlq_routing_key)

    retry_queues: dict[int, AbstractQueue] = {}
    for tier in topology.retry_tiers_seconds:
        retry_queue = await channel.declare_queue(
            topology.retry_queue_name(tier),
            durable=True,
            arguments={
                "x-dead-letter-exchange": topology.signal_exchange_name,
                "x-dead-letter-routing-key": topology.signal_routing_key,
            },
        )
        await retry_queue.bind(retry_exchange, routing_key=topology.retry_routing_key(tier))
        retry_queues[tier] = retry_queue

    return DeclaredDetectionTopology(
        signal_exchange=signal_exchange,
        retry_exchange=retry_exchange,
        dlq_exchange=dlq_exchange,
        live_exchange=live_exchange,
        manager_queue=manager_queue,
        dlq_queue=dlq_queue,
        retry_queues=retry_queues,
    )
