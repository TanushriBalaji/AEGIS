import asyncio
from datetime import datetime, timezone
import json
from uuid import uuid4

import aio_pika
from aio_pika import ExchangeType
import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker
import websockets

from app.messaging.topology import QueueTopology

pytestmark = [pytest.mark.e2e, pytest.mark.anyio]


async def test_security_proof_zero_secret_leakage_across_all_surfaces(
    live_rabbitmq_url: str,
    live_session_factory: sessionmaker[Session],
    live_user_jwt: str,
    live_demo_api_key: str,
) -> None:
    """Prove known fake secrets never appear in RabbitMQ, PostgreSQL, DLQ, WebSocket, or 422 errors."""
    marker = f"sec-proof-{uuid4().hex[:10]}"
    fake_secrets = [
        "FAKE_PROOF_PW_98765",
        "FAKE_PROOF_JWT_54321",
        "FAKE_PROOF_DB_PASS_11111",
        "AKIA" + "IOSFODNN7PROOFT1",
        "ghp_" + "1234567890abcdefghij1234567890proof",
        "proof.secret.user@example.com",
        "123-45-6789",
    ]
    sensitive_message = (
        f"Security proof {marker}: "
        f"password={fake_secrets[0]} "
        f"Authorization: Bearer {fake_secrets[1]} "
        f"postgresql://proofuser:{fake_secrets[2]}@db:5432/prod "
        f"aws={fake_secrets[3]} gh={fake_secrets[4]} "
        f"email={fake_secrets[5]} ssn={fake_secrets[6]}"
    )

    topology = QueueTopology()
    rmq_conn = await aio_pika.connect_robust(live_rabbitmq_url, timeout=5)
    broker_payloads: list[str] = []
    broker_seen = asyncio.Event()
    ws_frames: list[str] = []
    ws_seen = asyncio.Event()

    try:
        ch = await rmq_conn.channel()
        telemetry_ex = await ch.declare_exchange(
            topology.telemetry_exchange, ExchangeType.DIRECT, durable=True
        )
        tap_q = await ch.declare_queue(name="", exclusive=True, auto_delete=True)
        await tap_q.bind(telemetry_ex, routing_key=topology.telemetry_routing_key)

        async def _on_broker(msg: aio_pika.abc.AbstractIncomingMessage) -> None:
            raw = msg.body.decode("utf-8")
            if marker in raw:
                broker_payloads.append(raw)
                broker_seen.set()

        await tap_q.consume(_on_broker, no_ack=True)

        async with websockets.connect(
            "ws://backend:8000/api/v1/telemetry/stream",
            additional_headers={"Authorization": f"Bearer {live_user_jwt}"},
        ) as ws:
            assert json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))["type"] == "auth_ok"

            async def _read_ws() -> None:
                while not ws_seen.is_set():
                    frame_raw = await ws.recv()
                    if marker in frame_raw:
                        ws_frames.append(frame_raw)
                        ws_seen.set()

            ws_task = asyncio.create_task(_read_ws())
            try:
                async with httpx.AsyncClient(timeout=10.0) as http:
                    # (f) Invalid payload with fake secrets -> 422 response must NEVER echo secrets
                    bad_resp = await http.post(
                        "http://backend:8000/api/v1/telemetry/logs",
                        headers={"X-API-Key": live_demo_api_key},
                        json={
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "service_name": "demo-app",
                            "environment": "development",
                            "severity": fake_secrets[0],
                            "message": sensitive_message,
                        },
                    )
                    assert bad_resp.status_code == 422
                    for secret in fake_secrets:
                        assert secret not in bad_resp.text
                    assert live_demo_api_key not in bad_resp.text

                    # Valid event carrying all fake secrets across message, stack_trace, metadata
                    ok_resp = await http.post(
                        "http://backend:8000/api/v1/telemetry/logs",
                        headers={"X-API-Key": live_demo_api_key},
                        json={
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "service_name": "demo-app",
                            "environment": "development",
                            "severity": "ERROR",
                            "message": sensitive_message,
                            "stack_trace": f'File "/app/p.py", line 1, in f\n  # {sensitive_message}',
                            "metadata": {
                                "password": fake_secrets[0],
                                "nested": {"note": sensitive_message},
                            },
                        },
                    )
                    assert ok_resp.status_code == 202
                    event_id = ok_resp.json()["event_ids"][0]

                # (a) RabbitMQ message body must contain zero secrets
                await asyncio.wait_for(broker_seen.wait(), timeout=10.0)
                for secret in fake_secrets:
                    assert secret not in broker_payloads[0]
                assert live_demo_api_key not in broker_payloads[0]

                # (b) PostgreSQL full row text must contain zero secrets
                full_row_text: str | None = None
                deadline = asyncio.get_running_loop().time() + 15.0
                while asyncio.get_running_loop().time() < deadline:
                    with live_session_factory() as db:
                        full_row_text = db.execute(
                            text(
                                "SELECT row_to_json(t)::text FROM telemetry_events t "
                                "WHERE event_id = :eid"
                            ),
                            {"eid": event_id},
                        ).scalar_one_or_none()
                        if full_row_text is not None:
                            break
                    await asyncio.sleep(0.2)
                assert full_row_text is not None
                for secret in fake_secrets:
                    assert secret not in full_row_text
                assert live_demo_api_key not in full_row_text

                # (e) Live WebSocket frame must contain zero secrets
                await asyncio.wait_for(ws_seen.wait(), timeout=10.0)
                for secret in fake_secrets:
                    assert secret not in ws_frames[0]
                assert live_demo_api_key not in ws_frames[0]

                # (c) Live DLQ must have zero leaked secrets (verify passive queue state)
                dlq_q = await ch.declare_queue(topology.dlq_queue, durable=True, passive=True)
                assert dlq_q.declaration_result.message_count == 0
            finally:
                ws_task.cancel()
                try:
                    await ws_task
                except asyncio.CancelledError:
                    pass
    finally:
        await rmq_conn.close()
