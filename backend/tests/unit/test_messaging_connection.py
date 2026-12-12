import asyncio
import gc
import warnings

import aio_pika
from aiormq.exceptions import AMQPConnectionError
import pytest

from app.messaging.connection import connect_robust_safe
import app.messaging.consumer as consumer_mod
import app.messaging.publisher as publisher_mod
from app.messaging.consumer import TelemetryConsumer
from app.messaging.publisher import RabbitMQTelemetryPublisher
import app.streaming.live_subscriber as subscriber_mod
from app.streaming.live_subscriber import LiveTelemetrySubscriber
from app.streaming.ws_manager import WebSocketStreamManager

pytestmark = pytest.mark.anyio


async def test_connect_robust_safe_closes_failed_connection_without_runtime_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created_connections: list[aio_pika.RobustConnection] = []
    close_calls = 0
    orig_cls = aio_pika.RobustConnection

    class TrackingRobustConnection(orig_cls):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created_connections.append(self)

        async def close(self, *args, **kwargs):
            nonlocal close_calls
            close_calls += 1
            return await super().close(*args, **kwargs)

    monkeypatch.setattr(aio_pika, "RobustConnection", TrackingRobustConnection)

    async def _attempt_failed_connect() -> Exception:
        with pytest.raises((AMQPConnectionError, OSError)) as exc_info:
            await connect_robust_safe(
                "amqp://test_user:test_pass@127.0.0.1:1/aegis_test",
                timeout=1.0,
            )
        return exc_info.value

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        raised = await _attempt_failed_connect()
        assert isinstance(raised, (AMQPConnectionError, OSError))
        assert len(created_connections) == 1
        assert close_calls == 1
        assert created_connections[0].is_closed is True

        # Drop all references and trigger GC inside a worker thread (no running event loop).
        created_connections.clear()
        del raised
        await asyncio.sleep(0.05)
        await asyncio.to_thread(gc.collect)

    unawaited = [
        f"{w.category.__name__}: {w.message}"
        for w in caught
        if "RobustConnection.close" in str(w.message) or "was never awaited" in str(w.message)
    ]
    assert unawaited == [], f"Unexpected unawaited coroutine warnings: {unawaited}"


async def test_connect_robust_safe_preserves_original_exception_when_close_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel_error = ConnectionError("simulated initial broker refusal")
    close_attempted = False

    class FailingCloseRobustConnection:
        def __init__(self, _url) -> None:
            pass

        async def connect(self, *, timeout: float = 5.0) -> None:
            raise sentinel_error

        async def close(self) -> None:
            nonlocal close_attempted
            close_attempted = True
            raise RuntimeError("cleanup close error must not mask original exception")

    monkeypatch.setattr(aio_pika, "RobustConnection", FailingCloseRobustConnection)

    with pytest.raises(ConnectionError) as exc_info:
        await connect_robust_safe("amqp://test_user:test_pass@127.0.0.1:1/aegis_test", timeout=1.0)

    assert exc_info.value is sentinel_error
    assert close_attempted is True


async def test_partial_initialization_failure_cleans_up_in_all_three_call_sites(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakePartialChannel:
        def __init__(self, *, fail_on_declare: bool = False) -> None:
            self.is_closed = False
            self.close_calls = 0
            self._fail_on_declare = fail_on_declare

        async def set_qos(self, **_kwargs) -> None:
            return None

        async def declare_exchange(self, *_args, **_kwargs):
            if self._fail_on_declare:
                raise RuntimeError("simulated exchange declare failure")
            return object()

        async def close(self) -> None:
            self.close_calls += 1
            self.is_closed = True

    class FakePartialConnection:
        def __init__(self, *, fail_on_channel: bool = False, fail_on_declare: bool = False) -> None:
            self.is_closed = False
            self.close_calls = 0
            self._fail_on_channel = fail_on_channel
            self._fail_on_declare = fail_on_declare
            self.created_channels: list[FakePartialChannel] = []

        async def channel(self, **_kwargs) -> FakePartialChannel:
            if self._fail_on_channel:
                raise RuntimeError("simulated channel open failure")
            ch = FakePartialChannel(fail_on_declare=self._fail_on_declare)
            self.created_channels.append(ch)
            return ch

        async def close(self) -> None:
            self.close_calls += 1
            self.is_closed = True

    # 1. TelemetryConsumer.start() partial failure after connect
    consumer_conn = FakePartialConnection(fail_on_declare=True)

    async def fake_connect_consumer(_url: str, *, timeout: float = 5.0):
        return consumer_conn

    monkeypatch.setattr(consumer_mod, "connect_robust_safe", fake_connect_consumer)
    consumer = TelemetryConsumer(rabbitmq_url="amqp://u:p@localhost:5672/aegis_test")
    with pytest.raises(RuntimeError, match="simulated exchange declare failure"):
        await consumer.start()
    assert consumer_conn.is_closed is True
    assert consumer_conn.close_calls == 1
    assert consumer_conn.created_channels[0].is_closed is True
    assert consumer._connection is None
    assert consumer._consume_channel is None

    # 2. RabbitMQTelemetryPublisher.connect() partial failure after connect
    pub_conn = FakePartialConnection(fail_on_declare=True)

    async def fake_connect_pub(_url: str, *, timeout: float = 5.0):
        return pub_conn

    monkeypatch.setattr(publisher_mod, "connect_robust_safe", fake_connect_pub)
    publisher = RabbitMQTelemetryPublisher(rabbitmq_url="amqp://u:p@localhost:5672/aegis_test")
    with pytest.raises(RuntimeError, match="simulated exchange declare failure"):
        await publisher.connect(timeout=1.0)
    assert pub_conn.is_closed is True
    assert pub_conn.close_calls == 1
    assert pub_conn.created_channels[0].is_closed is True
    assert publisher._connection is None
    assert publisher._channel is None

    # 3. LiveTelemetrySubscriber.start_once() partial failure after connect
    sub_conn = FakePartialConnection(fail_on_channel=True)

    async def fake_connect_sub(_url: str, *, timeout: float = 5.0):
        return sub_conn

    monkeypatch.setattr(subscriber_mod, "connect_robust_safe", fake_connect_sub)
    subscriber = LiveTelemetrySubscriber(
        WebSocketStreamManager(),
        rabbitmq_url="amqp://u:p@localhost:5672/aegis_test",
    )
    with pytest.raises(RuntimeError, match="simulated channel open failure"):
        await subscriber.start_once()
    assert sub_conn.is_closed is True
    assert sub_conn.close_calls == 1
    assert subscriber._connection is None
    assert subscriber._channel is None
