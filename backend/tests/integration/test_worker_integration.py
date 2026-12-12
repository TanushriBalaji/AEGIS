import asyncio
from datetime import datetime, timezone
import json
import threading
from uuid import uuid4

import aio_pika
from aio_pika import DeliveryMode, Message
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.ingestion.schemas import LogEventIn
from app.messaging.consumer import TelemetryConsumer, default_persist_event
from app.messaging.publisher import RabbitMQTelemetryPublisher
from app.messaging.topology import QueueTopology, declare_topology
from app.models.telemetry_event import TelemetryEvent
from app.processing.pipeline import SanitizedEvent, process_incoming

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


def _make_sanitized_event(*, message: str = "Worker integration event", event_id=None) -> SanitizedEvent:
    return process_incoming(
        LogEventIn(
            event_id=event_id,
            timestamp=datetime.now(timezone.utc),
            service_name="demo-app",
            environment="development",
            severity="ERROR",
            message=message,
            exception_type="RuntimeError",
            metadata={"integration": True},
        )
    )


async def _cleanup_topology(rabbitmq_url: str, topology: QueueTopology) -> None:
    conn = await aio_pika.connect_robust(rabbitmq_url, timeout=5)
    try:
        ch = await conn.channel()
        for q_name in [
            topology.telemetry_queue,
            topology.dlq_queue,
            *(topology.retry_queue_name(d) for d in topology.retry_tiers_seconds),
        ]:
            try:
                await ch.queue_delete(q_name)
            except Exception:
                pass
        for ex_name in [
            topology.telemetry_exchange,
            topology.retry_exchange,
            topology.dlq_exchange,
            topology.live_exchange,
        ]:
            try:
                await ch.exchange_delete(ex_name)
            except Exception:
                pass
    finally:
        await conn.close()


async def _wait_for_row(
    session_factory: sessionmaker[Session],
    event_id,
    *,
    timeout: float = 10.0,
) -> TelemetryEvent | None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        with session_factory() as db:
            row = db.scalar(select(TelemetryEvent).where(TelemetryEvent.event_id == event_id))
            if row is not None:
                return row
        await asyncio.sleep(0.1)
    return None


async def _pull_one_message(
    rabbitmq_url: str,
    queue_name: str,
    *,
    timeout: float = 10.0,
) -> aio_pika.abc.AbstractIncomingMessage | None:
    conn = await aio_pika.connect_robust(rabbitmq_url, timeout=5)
    try:
        ch = await conn.channel()
        q = await ch.get_queue(queue_name)
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            msg = await q.get(fail=False)
            if msg is not None:
                await msg.ack()
                return msg
            await asyncio.sleep(0.1)
        return None
    finally:
        await conn.close()


async def test_publish_consume_persist_and_live_fanout_and_duplicate_idempotency(
    integration_rabbitmq_url: str,
    integration_session_factory: sessionmaker[Session],
) -> None:
    topology = QueueTopology.with_prefix(f"it_{uuid4().hex[:8]}", retry_tiers_seconds=(1, 2))
    publisher = RabbitMQTelemetryPublisher(rabbitmq_url=integration_rabbitmq_url, topology=topology)
    consumer = TelemetryConsumer(
        rabbitmq_url=integration_rabbitmq_url,
        topology=topology,
        session_factory=integration_session_factory,
        concurrency=4,
        max_retries=2,
    )

    live_conn = await aio_pika.connect_robust(integration_rabbitmq_url, timeout=5)
    live_events: list[dict] = []
    try:
        await publisher.connect()
        live_ch = await live_conn.channel()
        live_ex = await live_ch.declare_exchange(
            topology.live_exchange, aio_pika.ExchangeType.FANOUT, durable=False
        )
        live_q = await live_ch.declare_queue(exclusive=True, auto_delete=True)
        await live_q.bind(live_ex)

        async def on_live(msg: aio_pika.abc.AbstractIncomingMessage) -> None:
            async with msg.process():
                live_events.append(json.loads(msg.body.decode("utf-8")))

        await live_q.consume(on_live)
        await consumer.start()

        eid = uuid4()
        event = _make_sanitized_event(event_id=eid, message="DB timeout password=SECRET_ABC")

        # Publish twice to verify idempotency + no duplicate broadcast
        await publisher.publish_event(event)
        row = await _wait_for_row(integration_session_factory, eid, timeout=8.0)
        assert row is not None
        assert row.fingerprint == event.fingerprint
        assert "SECRET_ABC" not in row.message

        await publisher.publish_event(event)
        await asyncio.sleep(0.5)

        with integration_session_factory() as db:
            count = db.scalar(
                select(func.count()).select_from(TelemetryEvent).where(TelemetryEvent.event_id == eid)
            )
        assert count == 1
        assert len(live_events) == 1
        assert live_events[0]["event_id"] == str(eid)
    finally:
        await consumer.stop()
        await publisher.close()
        await live_conn.close()
        await _cleanup_topology(integration_rabbitmq_url, topology)


async def test_transient_failure_retries_and_succeeds(
    integration_rabbitmq_url: str,
    integration_session_factory: sessionmaker[Session],
) -> None:
    topology = QueueTopology.with_prefix(f"it_{uuid4().hex[:8]}", retry_tiers_seconds=(1, 2))
    publisher = RabbitMQTelemetryPublisher(rabbitmq_url=integration_rabbitmq_url, topology=topology)
    attempts = {"count": 0}

    def flaky_persist(sf: sessionmaker[Session], ev: SanitizedEvent) -> tuple[bool, str | None]:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise ConnectionError("Simulated transient DB blip")
        return default_persist_event(sf, ev)

    consumer = TelemetryConsumer(
        rabbitmq_url=integration_rabbitmq_url,
        topology=topology,
        session_factory=integration_session_factory,
        persist_fn=flaky_persist,
        concurrency=2,
        max_retries=3,
    )
    try:
        await consumer.start()
        eid = uuid4()
        await publisher.publish_event(_make_sanitized_event(event_id=eid))

        row = await _wait_for_row(integration_session_factory, eid, timeout=10.0)
        assert row is not None
        assert attempts["count"] == 2
    finally:
        await consumer.stop()
        await publisher.close()
        await _cleanup_topology(integration_rabbitmq_url, topology)


async def test_exhausted_retries_and_poison_message_route_to_dlq(
    integration_rabbitmq_url: str,
    integration_session_factory: sessionmaker[Session],
) -> None:
    topology = QueueTopology.with_prefix(f"it_{uuid4().hex[:8]}", retry_tiers_seconds=(1,))

    def always_fail(_sf: sessionmaker[Session], _ev: SanitizedEvent) -> tuple[bool, str | None]:
        raise RuntimeError("Persistent DB failure with sensitive_details=NEVER_IN_HEADER")

    consumer = TelemetryConsumer(
        rabbitmq_url=integration_rabbitmq_url,
        topology=topology,
        session_factory=integration_session_factory,
        persist_fn=always_fail,
        concurrency=2,
        max_retries=1,
    )
    publisher = RabbitMQTelemetryPublisher(rabbitmq_url=integration_rabbitmq_url, topology=topology)
    raw_conn = await aio_pika.connect_robust(integration_rabbitmq_url, timeout=5)
    try:
        await consumer.start()

        # 1. Poison message -> DLQ immediately with retry_count=0
        ch = await raw_conn.channel(publisher_confirms=True)
        declared = await declare_topology(ch, topology)
        await declared.telemetry_exchange.publish(
            Message(
                body=b"{not valid json",
                delivery_mode=DeliveryMode.PERSISTENT,
                message_id="poison-msg-1",
            ),
            routing_key=topology.telemetry_routing_key,
            mandatory=True,
        )

        dlq_poison = await _pull_one_message(integration_rabbitmq_url, topology.dlq_queue, timeout=6.0)
        assert dlq_poison is not None
        assert dlq_poison.headers["x-reason"] == "poison_message"
        assert dlq_poison.headers["x-error-type"] == "JSONDecodeError"
        assert dlq_poison.headers["x-retry-count"] == 0
        assert "not valid json" not in json.dumps(dict(dlq_poison.headers))

        # 2. Exhausted transient retries -> DLQ with exception class name only in headers
        eid = uuid4()
        await publisher.publish_event(_make_sanitized_event(event_id=eid))

        dlq_exhausted = await _pull_one_message(integration_rabbitmq_url, topology.dlq_queue, timeout=10.0)
        assert dlq_exhausted is not None
        assert dlq_exhausted.headers["x-reason"] == "max_retries_exceeded"
        assert dlq_exhausted.headers["x-error-type"] == "RuntimeError"
        assert dlq_exhausted.headers["x-retry-count"] == 1
        assert "NEVER_IN_HEADER" not in json.dumps(dict(dlq_exhausted.headers))
    finally:
        await consumer.stop()
        await publisher.close()
        await raw_conn.close()
        await _cleanup_topology(integration_rabbitmq_url, topology)


async def test_ack_not_sent_before_db_commit(
    integration_rabbitmq_url: str,
    integration_session_factory: sessionmaker[Session],
) -> None:
    topology = QueueTopology.with_prefix(f"it_{uuid4().hex[:8]}", retry_tiers_seconds=(1,))
    publisher = RabbitMQTelemetryPublisher(rabbitmq_url=integration_rabbitmq_url, topology=topology)

    entered_persist = threading.Event()
    allow_commit = threading.Event()

    def gated_persist(sf: sessionmaker[Session], ev: SanitizedEvent) -> tuple[bool, str | None]:
        entered_persist.set()
        allow_commit.wait(timeout=10.0)
        return default_persist_event(sf, ev)

    consumer = TelemetryConsumer(
        rabbitmq_url=integration_rabbitmq_url,
        topology=topology,
        session_factory=integration_session_factory,
        persist_fn=gated_persist,
        concurrency=1,
        max_retries=1,
    )
    try:
        await consumer.start()
        eid = uuid4()
        await publisher.publish_event(_make_sanitized_event(event_id=eid))

        # Wait until worker thread is inside persist_fn (BEFORE DB commit)
        assert await asyncio.to_thread(entered_persist.wait, 5.0)

        # While blocked pre-commit, DB must NOT have the row yet and worker task is still in-flight (unacked)
        with integration_session_factory() as db:
            assert db.scalar(select(TelemetryEvent).where(TelemetryEvent.event_id == eid)) is None
        assert len(consumer._in_flight) == 1

        # Release commit gate -> commit finishes -> ack sent -> in_flight drains -> row visible in DB
        allow_commit.set()
        row = await _wait_for_row(integration_session_factory, eid, timeout=8.0)
        assert row is not None
        await asyncio.sleep(0.2)
        assert len(consumer._in_flight) == 0
    finally:
        allow_commit.set()
        await consumer.stop()
        await publisher.close()
        await _cleanup_topology(integration_rabbitmq_url, topology)
