from dataclasses import dataclass

from aio_pika import ExchangeType
from aio_pika.abc import AbstractChannel, AbstractExchange, AbstractQueue


@dataclass(frozen=True)
class QueueTopology:
    telemetry_exchange: str = "aegis.telemetry"
    telemetry_routing_key: str = "events.v1"
    telemetry_queue: str = "telemetry.events"
    retry_exchange: str = "aegis.telemetry.retry"
    dlq_exchange: str = "aegis.telemetry.dlq"
    dlq_routing_key: str = "events.dlq"
    dlq_queue: str = "telemetry.events.dlq"
    live_exchange: str = "aegis.telemetry.live"
    retry_tiers_seconds: tuple[int, ...] = (5, 30, 120)

    def retry_queue_name(self, delay_seconds: int) -> str:
        return f"{self.telemetry_queue}.retry.{delay_seconds}s"

    def retry_routing_key(self, delay_seconds: int) -> str:
        return f"retry.{delay_seconds}s"

    @classmethod
    def with_prefix(
        cls,
        prefix: str = "",
        *,
        retry_tiers_seconds: tuple[int, ...] = (5, 30, 120),
    ) -> "QueueTopology":
        if not prefix:
            return cls(retry_tiers_seconds=retry_tiers_seconds)
        p = prefix.rstrip(".")
        return cls(
            telemetry_exchange=f"{p}.aegis.telemetry",
            telemetry_routing_key="events.v1",
            telemetry_queue=f"{p}.telemetry.events",
            retry_exchange=f"{p}.aegis.telemetry.retry",
            dlq_exchange=f"{p}.aegis.telemetry.dlq",
            dlq_routing_key="events.dlq",
            dlq_queue=f"{p}.telemetry.events.dlq",
            live_exchange=f"{p}.aegis.telemetry.live",
            retry_tiers_seconds=retry_tiers_seconds,
        )


@dataclass
class DeclaredTopology:
    telemetry_exchange: AbstractExchange
    retry_exchange: AbstractExchange
    dlq_exchange: AbstractExchange
    live_exchange: AbstractExchange
    telemetry_queue: AbstractQueue
    dlq_queue: AbstractQueue
    retry_queues: dict[int, AbstractQueue]


async def declare_topology(
    channel: AbstractChannel,
    topology: QueueTopology,
) -> DeclaredTopology:
    """Declare exchanges, queues, retry tiers, DLQ, and live fanout exchange idempotently."""
    telemetry_exchange = await channel.declare_exchange(
        topology.telemetry_exchange,
        ExchangeType.DIRECT,
        durable=True,
    )
    retry_exchange = await channel.declare_exchange(
        topology.retry_exchange,
        ExchangeType.DIRECT,
        durable=True,
    )
    dlq_exchange = await channel.declare_exchange(
        topology.dlq_exchange,
        ExchangeType.DIRECT,
        durable=True,
    )
    live_exchange = await channel.declare_exchange(
        topology.live_exchange,
        ExchangeType.FANOUT,
        durable=False,
    )

    telemetry_queue = await channel.declare_queue(
        topology.telemetry_queue,
        durable=True,
    )
    await telemetry_queue.bind(telemetry_exchange, routing_key=topology.telemetry_routing_key)

    dlq_queue = await channel.declare_queue(
        topology.dlq_queue,
        durable=True,
    )
    await dlq_queue.bind(dlq_exchange, routing_key=topology.dlq_routing_key)

    retry_queues: dict[int, AbstractQueue] = {}
    for delay_seconds in topology.retry_tiers_seconds:
        retry_queue = await channel.declare_queue(
            topology.retry_queue_name(delay_seconds),
            durable=True,
            arguments={
                "x-dead-letter-exchange": topology.telemetry_exchange,
                "x-dead-letter-routing-key": topology.telemetry_routing_key,
            },
        )
        await retry_queue.bind(
            retry_exchange,
            routing_key=topology.retry_routing_key(delay_seconds),
        )
        retry_queues[delay_seconds] = retry_queue

    return DeclaredTopology(
        telemetry_exchange=telemetry_exchange,
        retry_exchange=retry_exchange,
        dlq_exchange=dlq_exchange,
        live_exchange=live_exchange,
        telemetry_queue=telemetry_queue,
        dlq_queue=dlq_queue,
        retry_queues=retry_queues,
    )
