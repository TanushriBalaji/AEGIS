import asyncio
from datetime import datetime, timezone
import json
from uuid import uuid4

import aio_pika
from aio_pika import DeliveryMode, ExchangeType, Message
import pytest

from app.ingestion.schemas import LogEventIn
from app.messaging.topology import QueueTopology
from app.processing.pipeline import process_incoming
from app.schemas.telemetry import TelemetryEventResponse
from app.streaming.live_subscriber import LiveTelemetrySubscriber
from app.streaming.ws_manager import WebSocketStreamManager

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


async def test_fanout_exchange_delivers_to_live_subscriber_and_ws_clients(
    integration_rabbitmq_url: str,
) -> None:
    topology = QueueTopology.with_prefix(f"it_live_{uuid4().hex[:8]}")
    manager = WebSocketStreamManager(max_connections=10, max_connections_per_user=5, client_queue_size=10)
    subscriber = LiveTelemetrySubscriber(
        manager,
        rabbitmq_url=integration_rabbitmq_url,
        topology=topology,
    )

    class DummySocket:
        pass

    client = await manager.register(1, DummySocket())  # type: ignore[arg-type]
    assert client is not None

    pub_conn = await aio_pika.connect_robust(integration_rabbitmq_url, timeout=5)
    try:
        await subscriber.start_once()

        sanitized = process_incoming(
            LogEventIn(
                timestamp=datetime.now(timezone.utc),
                service_name="demo-app",
                environment="development",
                severity="ERROR",
                message="Fanout live test password=SHOULD_BE_REDACTED",
            )
        )
        response_payload = TelemetryEventResponse(
            id=999,
            event_id=sanitized.event_id,
            timestamp=sanitized.timestamp,
            ingested_at=sanitized.ingested_at,
            service_name=sanitized.service_name,
            environment=sanitized.environment,
            severity=sanitized.severity,
            message=sanitized.message,
            logger_name=sanitized.logger_name,
            event_type=sanitized.event_type,
            trace_id=sanitized.trace_id,
            span_id=sanitized.span_id,
            correlation_id=sanitized.correlation_id,
            request_id=sanitized.request_id,
            exception_type=sanitized.exception_type,
            sanitized_stack_trace=sanitized.sanitized_stack_trace,
            source=sanitized.source,
            fingerprint=sanitized.fingerprint,
            grouping_key=sanitized.grouping_key,
            schema_version=sanitized.schema_version,
            redaction_applied=sanitized.redaction_applied,
            redaction_summary=sanitized.redaction_summary,
            event_metadata=sanitized.metadata,
        )

        ch = await pub_conn.channel()
        live_ex = await ch.declare_exchange(
            topology.live_exchange, ExchangeType.FANOUT, durable=False
        )
        await live_ex.publish(
            Message(
                body=response_payload.model_dump_json().encode("utf-8"),
                delivery_mode=DeliveryMode.NOT_PERSISTENT,
                content_type="application/json",
            ),
            routing_key="",
        )

        frame_str = await asyncio.wait_for(client.queue.get(), timeout=5.0)
        frame = json.loads(frame_str)
        assert frame["type"] == "telemetry_event"
        assert frame["event"]["event_id"] == str(sanitized.event_id)
        assert "SHOULD_BE_REDACTED" not in frame_str
    finally:
        await subscriber.stop()
        try:
            ch = await pub_conn.channel()
            await ch.exchange_delete(topology.live_exchange)
        except Exception:
            pass
        await pub_conn.close()
