import asyncio
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

import app.messaging.consumer as consumer_mod
from app.messaging.consumer import TelemetryConsumer
from app.messaging.topology import DeclaredTopology
import app.workers.telemetry_worker as worker_mod

pytestmark = pytest.mark.anyio


class _FakeQueue:
    def __init__(self, *, fail_consume: bool = False) -> None:
        self._fail_consume = fail_consume
        self.cancelled_tags: list[str] = []

    async def consume(self, _callback, no_ack: bool = False) -> str:
        assert no_ack is False
        if self._fail_consume:
            raise RuntimeError("simulated consume failure")
        return "ctag-operational-1"

    async def cancel(self, tag: str) -> None:
        self.cancelled_tags.append(tag)


class _FakeChannel:
    def __init__(self, *, is_closed: bool = False) -> None:
        self.is_closed = is_closed
        self.close_calls = 0

    async def set_qos(self, **_kwargs) -> None:
        return None

    async def close(self) -> None:
        self.close_calls += 1
        self.is_closed = True


class _FakeConnection:
    def __init__(
        self,
        *,
        is_closed: bool = False,
        reconnecting: bool = False,
        consume_channel: _FakeChannel | None = None,
        publish_channel: _FakeChannel | None = None,
    ) -> None:
        self.is_closed = is_closed
        self.reconnecting = reconnecting
        self.close_calls = 0
        self._consume_channel = consume_channel or _FakeChannel()
        self._publish_channel = publish_channel or _FakeChannel()

    async def channel(self, *, publisher_confirms: bool = False) -> _FakeChannel:
        return self._publish_channel if publisher_confirms else self._consume_channel

    async def close(self) -> None:
        self.close_calls += 1
        self.is_closed = True


def _make_topology(queue: _FakeQueue | None = None) -> DeclaredTopology:
    return DeclaredTopology(
        telemetry_exchange=SimpleNamespace(),
        retry_exchange=SimpleNamespace(),
        dlq_exchange=SimpleNamespace(),
        live_exchange=SimpleNamespace(),
        telemetry_queue=queue or _FakeQueue(),
        retry_queues={},
        dlq_queue=SimpleNamespace(),
    )


async def test_consumer_health_states_and_partial_init_and_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_conn = _FakeConnection()
    fake_topology = _make_topology()

    async def fake_connect_robust_safe(_url: str, *, timeout: float = 5.0) -> _FakeConnection:
        return fake_conn

    async def fake_declare_topology(_channel, _topology) -> DeclaredTopology:
        return fake_topology

    monkeypatch.setattr(consumer_mod, "connect_robust_safe", fake_connect_robust_safe)
    monkeypatch.setattr(consumer_mod, "declare_topology", fake_declare_topology)

    consumer = TelemetryConsumer(rabbitmq_url="amqp://u:p@localhost:5672/aegis")

    # 1. Before initialization: not healthy
    assert consumer.is_healthy is False

    # 2. Start succeeds -> fully operational
    await consumer.start()
    assert consumer.is_healthy is True

    # 3. Closed connection -> unhealthy
    fake_conn.is_closed = True
    assert consumer.is_healthy is False
    fake_conn.is_closed = False
    assert consumer.is_healthy is True

    # 4. Connection actively reconnecting -> unhealthy, then recovers
    fake_conn.reconnecting = True
    assert consumer.is_healthy is False
    fake_conn.reconnecting = False
    assert consumer.is_healthy is True

    # 5. Closed consume channel -> unhealthy, then recovers after channel reopen
    fake_conn._consume_channel.is_closed = True
    assert consumer.is_healthy is False
    fake_conn._consume_channel.is_closed = False
    assert consumer.is_healthy is True

    # 6. Missing / blank consumer tag -> unhealthy, then recovers
    saved_tag = consumer._consumer_tag
    consumer._consumer_tag = None
    assert consumer.is_healthy is False
    consumer._consumer_tag = "   "
    assert consumer.is_healthy is False
    consumer._consumer_tag = saved_tag
    assert consumer.is_healthy is True

    # 7. Partial initialization state (declared topology missing) -> unhealthy
    saved_declared = consumer._declared
    consumer._declared = None
    assert consumer.is_healthy is False
    consumer._declared = saved_declared
    assert consumer.is_healthy is True

    # 8. Graceful stop -> unhealthy and cleans up state
    await consumer.stop()
    assert consumer.is_healthy is False
    assert consumer._declared is None
    assert consumer._consumer_tag is None
    assert consumer._consume_channel is None
    assert consumer._connection is None

    # 9. Reconnect via start() after stop() -> healthy again
    fake_conn = _FakeConnection()
    await consumer.start()
    assert consumer.is_healthy is True
    await consumer.stop()


async def test_partial_init_failure_during_consume_setup_never_reports_healthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_conn = _FakeConnection()
    failing_topology = _make_topology(queue=_FakeQueue(fail_consume=True))

    async def fake_connect_robust_safe(_url: str, *, timeout: float = 5.0) -> _FakeConnection:
        return fake_conn

    async def fake_declare_topology(_channel, _topology) -> DeclaredTopology:
        return failing_topology

    monkeypatch.setattr(consumer_mod, "connect_robust_safe", fake_connect_robust_safe)
    monkeypatch.setattr(consumer_mod, "declare_topology", fake_declare_topology)

    consumer = TelemetryConsumer(rabbitmq_url="amqp://u:p@localhost:5672/aegis")

    with pytest.raises(RuntimeError, match="simulated consume failure"):
        await consumer.start()

    assert consumer.is_healthy is False
    assert consumer._connection is None
    assert consumer._consume_channel is None
    assert consumer._declared is None
    assert consumer._consumer_tag is None
    assert fake_conn.is_closed is True


async def test_worker_heartbeat_stops_when_unhealthy_and_resumes_on_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hb_path = tmp_path / "worker_heartbeat"
    monkeypatch.setattr(worker_mod, "HEARTBEAT_FILE", hb_path)

    fake_conn = _FakeConnection()
    fake_topology = _make_topology()

    async def fake_connect_robust_safe(_url: str, *, timeout: float = 5.0) -> _FakeConnection:
        return fake_conn

    async def fake_declare_topology(_channel, _topology) -> DeclaredTopology:
        return fake_topology

    monkeypatch.setattr(consumer_mod, "connect_robust_safe", fake_connect_robust_safe)
    monkeypatch.setattr(consumer_mod, "declare_topology", fake_declare_topology)

    consumer = TelemetryConsumer(rabbitmq_url="amqp://u:p@localhost:5672/aegis")
    await consumer.start()
    assert consumer.is_healthy is True

    # Speed up _heartbeat_loop sleep checks during the unit test without changing production logic.
    real_wait_for = asyncio.wait_for

    async def fast_wait_for(aw, timeout: float):
        return await real_wait_for(aw, timeout=min(timeout, 0.02))

    monkeypatch.setattr(worker_mod.asyncio, "wait_for", fast_wait_for)

    stop_event = asyncio.Event()
    hb_task = asyncio.create_task(worker_mod._heartbeat_loop(consumer, stop_event))
    try:
        # Operational -> heartbeat file is created/updated
        await asyncio.sleep(0.06)
        assert hb_path.exists()

        # Simulate stale mtime in the past and degrade consume channel
        stale_mtime = 1_700_000_000.0
        os.utime(hb_path, (stale_mtime, stale_mtime))
        fake_conn._consume_channel.is_closed = True
        assert consumer.is_healthy is False

        await asyncio.sleep(0.08)
        assert hb_path.stat().st_mtime == stale_mtime

        # Recover consume channel -> heartbeat resumes updating mtime
        fake_conn._consume_channel.is_closed = False
        assert consumer.is_healthy is True
        await asyncio.sleep(0.08)
        assert hb_path.stat().st_mtime > stale_mtime
    finally:
        stop_event.set()
        await hb_task
        await consumer.stop()
