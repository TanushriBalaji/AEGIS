import asyncio
import logging
from pathlib import Path
import signal

from app.core.config import settings
from app.core.logging import configure_logging
from app.messaging.consumer import TelemetryConsumer

configure_logging(level=logging.DEBUG if settings.debug else logging.INFO)
logger = logging.getLogger(__name__)

HEARTBEAT_FILE = Path("/tmp/aegis_worker_heartbeat")


def _write_heartbeat() -> None:
    try:
        HEARTBEAT_FILE.write_text("ok", encoding="utf-8")
    except OSError:
        pass


def _clear_heartbeat() -> None:
    try:
        if HEARTBEAT_FILE.exists():
            HEARTBEAT_FILE.unlink()
    except OSError:
        pass


async def _heartbeat_loop(consumer: TelemetryConsumer, stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        if consumer.is_healthy:
            _write_heartbeat()
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=3.0)
        except asyncio.TimeoutError:
            continue


async def run_worker() -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_shutdown() -> None:
        logger.info("telemetry_worker_shutdown_signal_received")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_shutdown)
        except NotImplementedError:
            signal.signal(sig, lambda _s, _f: _request_shutdown())

    _clear_heartbeat()
    consumer = TelemetryConsumer()

    while not stop_event.is_set():
        try:
            await consumer.start()
            if consumer.is_healthy:
                _write_heartbeat()
            break
        except Exception as exc:
            logger.warning(
                "telemetry_worker_connect_retry",
                extra={"error_type": type(exc).__name__},
            )
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                continue

    hb_task = asyncio.create_task(_heartbeat_loop(consumer, stop_event))
    try:
        await stop_event.wait()
    finally:
        hb_task.cancel()
        try:
            await hb_task
        except asyncio.CancelledError:
            pass
        _clear_heartbeat()
        await consumer.stop()


def main() -> None:
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
