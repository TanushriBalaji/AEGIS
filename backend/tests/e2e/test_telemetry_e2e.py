import asyncio
import json
from uuid import uuid4

import aio_pika
from aio_pika import ExchangeType
import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session, sessionmaker
import websockets

from app.messaging.topology import QueueTopology
from app.models.telemetry_event import TelemetryEvent

pytestmark = [pytest.mark.e2e, pytest.mark.anyio]

DEMO_FAKE_SECRETS = (
    "FAKE_PASSWORD_123",
    "FAKE.JWT.TOKEN",
    "fakeuser:FAKEPASS",
    "fake.customer@example.com",
)


async def test_demo_app_to_jaeger_and_websocket_full_e2e_pipeline(
    live_rabbitmq_url: str,
    live_session_factory: sessionmaker[Session],
    live_user_jwt: str,
) -> None:
    """Verify all 10 end-to-end telemetry stages across the live Docker Compose stack."""
    marker = f"e2e-marker-{uuid4().hex[:12]}"
    corr_id = f"e2e-corr-{uuid4().hex[:12]}"
    topology = QueueTopology()

    # Step A: Bind a temporary exclusive queue to aegis.telemetry/events.v1 BEFORE triggering
    rmq_conn = await aio_pika.connect_robust(live_rabbitmq_url, timeout=5)
    captured_broker_messages: list[dict] = []
    broker_match_event = asyncio.Event()

    ws_received_events: list[dict] = []
    ws_match_event = asyncio.Event()

    try:
        ch = await rmq_conn.channel()
        telemetry_ex = await ch.declare_exchange(
            topology.telemetry_exchange, ExchangeType.DIRECT, durable=True
        )
        tap_queue = await ch.declare_queue(name="", exclusive=True, auto_delete=True)
        await tap_queue.bind(telemetry_ex, routing_key=topology.telemetry_routing_key)

        async def _on_broker_msg(msg: aio_pika.abc.AbstractIncomingMessage) -> None:
            raw_text = msg.body.decode("utf-8")
            parsed = json.loads(raw_text)
            if marker in raw_text:
                captured_broker_messages.append({"raw": raw_text, "parsed": parsed})
                broker_match_event.set()

        await tap_queue.consume(_on_broker_msg, no_ack=True)

        # Step B: Connect authenticated WebSocket BEFORE triggering
        ws_headers = {"Authorization": f"Bearer {live_user_jwt}"}
        async with websockets.connect(
            "ws://backend:8000/api/v1/telemetry/stream",
            additional_headers=ws_headers,
        ) as ws:
            auth_frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
            assert auth_frame["type"] == "auth_ok"

            async def _ws_reader() -> None:
                while not ws_match_event.is_set():
                    raw = await ws.recv()
                    frame = json.loads(raw)
                    if frame.get("type") == "telemetry_event" and marker in raw:
                        ws_received_events.append({"raw": raw, "event": frame["event"]})
                        ws_match_event.set()

            ws_task = asyncio.create_task(_ws_reader())
            try:
                # Step C: Trigger controlled HTTP 500 on demo-app with unique marker + correlation_id
                async with httpx.AsyncClient(timeout=10.0) as http:
                    resp = await http.post(
                        "http://demo-app:8001/simulate/error",
                        headers={"X-Correlation-ID": corr_id},
                        json={"scenario": "http_500", "marker": marker},
                    )
                    assert resp.status_code == 500
                    assert resp.headers.get("x-correlation-id") == corr_id
                    assert (await http.get("http://demo-app:8001/health")).status_code == 200

                # (1)-(5) Verify sanitized message reached RabbitMQ
                await asyncio.wait_for(broker_match_event.wait(), timeout=15.0)
                broker_entry = captured_broker_messages[0]
                broker_raw = broker_entry["raw"]
                broker_event = broker_entry["parsed"]

                assert broker_event["service_name"] == "demo-app"
                assert broker_event["environment"] == "development"
                assert broker_event["severity"] == "ERROR"
                assert broker_event["exception_type"] == "RuntimeError"
                assert broker_event["schema_version"] == 1
                assert broker_event["correlation_id"] == corr_id
                assert broker_event["redaction_applied"] is True
                assert broker_event["redaction_summary"]
                assert broker_event["trace_id"] is not None and len(broker_event["trace_id"]) == 32
                for secret in DEMO_FAKE_SECRETS:
                    assert secret not in broker_raw

                event_id = broker_event["event_id"]
                trace_id = broker_event["trace_id"]

                # (6)-(7) Verify worker persisted sanitized row in PostgreSQL (direct SQL query)
                persisted_row: TelemetryEvent | None = None
                full_row_text: str = ""
                deadline = asyncio.get_running_loop().time() + 15.0
                while asyncio.get_running_loop().time() < deadline:
                    with live_session_factory() as db:
                        persisted_row = db.scalar(
                            select(TelemetryEvent).where(TelemetryEvent.event_id == event_id)
                        )
                        if persisted_row is not None:
                            full_row_text = db.execute(
                                text(
                                    "SELECT row_to_json(t)::text FROM telemetry_events t "
                                    "WHERE event_id = :eid"
                                ),
                                {"eid": event_id},
                            ).scalar_one()
                            break
                    await asyncio.sleep(0.2)

                assert persisted_row is not None, "Worker did not persist event to PostgreSQL"
                assert persisted_row.service_name == "demo-app"
                assert persisted_row.severity == "ERROR"
                assert persisted_row.schema_version == 1
                assert persisted_row.redaction_applied is True
                assert len(persisted_row.fingerprint) == 64
                assert marker in full_row_text
                for secret in DEMO_FAKE_SECRETS:
                    assert secret not in full_row_text

                # (8) Verify historical REST API returns the event
                async with httpx.AsyncClient(timeout=10.0) as http:
                    auth_hdr = {"Authorization": f"Bearer {live_user_jwt}"}
                    list_resp = await http.get(
                        "http://backend:8000/api/v1/telemetry/events",
                        params={"service_name": "demo-app", "trace_id": trace_id},
                        headers=auth_hdr,
                    )
                    assert list_resp.status_code == 200
                    ids = [item["event_id"] for item in list_resp.json()["items"]]
                    assert event_id in ids

                    single_resp = await http.get(
                        f"http://backend:8000/api/v1/telemetry/events/{event_id}",
                        headers=auth_hdr,
                    )
                    assert single_resp.status_code == 200
                    for secret in DEMO_FAKE_SECRETS:
                        assert secret not in single_resp.text

                # (9) Verify live WebSocket client received the sanitized event
                await asyncio.wait_for(ws_match_event.wait(), timeout=15.0)
                ws_entry = ws_received_events[0]
                assert ws_entry["event"]["event_id"] == event_id
                for secret in DEMO_FAKE_SECRETS:
                    assert secret not in ws_entry["raw"]

                # (10) Verify trace exists in Jaeger
                jaeger_found = False
                jaeger_deadline = asyncio.get_running_loop().time() + 15.0
                async with httpx.AsyncClient(timeout=5.0) as http:
                    while asyncio.get_running_loop().time() < jaeger_deadline:
                        j_resp = await http.get(
                            "http://jaeger:16686/api/traces",
                            params={"service": "demo-app", "limit": 20},
                        )
                        if j_resp.status_code == 200:
                            traces = j_resp.json().get("data", [])
                            if any(t.get("traceID") == trace_id for t in traces):
                                jaeger_found = True
                                break
                        await asyncio.sleep(0.5)
                assert jaeger_found, f"Trace {trace_id} for service demo-app not found in Jaeger"
            finally:
                ws_task.cancel()
                try:
                    await ws_task
                except asyncio.CancelledError:
                    pass
    finally:
        await rmq_conn.close()
