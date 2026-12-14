"""Detection evaluator and incident manager process entry point."""

from __future__ import annotations

import asyncio
from dataclasses import asdict
from datetime import datetime, timezone
import logging
from pathlib import Path
import signal
from typing import Any

from sqlalchemy import text

from app.core.config import settings
from app.core.logging import configure_logging
from app.database.connection import SessionLocal
from app.detection.clock import Clock
from app.incidents.service import IncidentService
from app.messaging.detection_transport import DetectionTransport
from app.workers.detection_evaluator import evaluate_tick, publish_status
from app.workers.detection_manager import DetectionManagerConsumer

configure_logging(level=logging.DEBUG if settings.debug else logging.INFO)
logger = logging.getLogger(__name__)

HEARTBEAT_FILE = Path("/tmp/aegis_detection_worker_heartbeat")
EVALUATOR_INTERVAL_SECONDS = settings.detection_eval_interval_seconds
HEALTH_INTERVAL_SECONDS = 3.0


class SystemClock:
    """Production wall clock injected into detector and persistence services."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


def _clear_heartbeat() -> None:
    try:
        HEARTBEAT_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def _write_heartbeat() -> None:
    try:
        HEARTBEAT_FILE.write_text("ok", encoding="utf-8")
    except OSError:
        pass


def _database_probe() -> bool:
    try:
        with SessionLocal() as db:
            return db.execute(text("SELECT 1")).scalar_one() == 1
    except Exception:
        return False


def _wire_signal(signal: Any) -> dict[str, Any]:
    """Convert the immutable incident signal into the bounded JSON contract."""
    result = asdict(signal)
    result["severity"] = signal.severity.value
    result["affected_services"] = list(signal.affected_services)
    result["event_ids"] = [str(value) for value in signal.event_ids]
    result["severity_reason"] = dict(signal.severity_reason)
    result["evidence"] = dict(signal.evidence)
    return result


async def _sleep_or_stop(stop_event: asyncio.Event, seconds: float) -> None:
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=seconds)
    except asyncio.TimeoutError:
        pass


async def _health_loop(
    transport: DetectionTransport,
    manager: DetectionManagerConsumer,
    stop_event: asyncio.Event,
) -> None:
    while not stop_event.is_set():
        broker_ok = await asyncio.gather(transport.health_probe(), manager.health_probe())
        db_ok = await asyncio.to_thread(_database_probe)
        if all(broker_ok) and db_ok:
            _write_heartbeat()
        else:
            _clear_heartbeat()
        await _sleep_or_stop(stop_event, HEALTH_INTERVAL_SECONDS)


async def run_worker(*, stop_event: asyncio.Event | None = None) -> None:
    stop = stop_event or asyncio.Event()
    loop = asyncio.get_running_loop()

    def request_shutdown() -> None:
        logger.info("detection_worker_shutdown_signal_received")
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, request_shutdown)
        except (NotImplementedError, RuntimeError):
            try:
                signal.signal(sig, lambda _sig, _frame: request_shutdown())
            except (ValueError, OSError):
                pass

    _clear_heartbeat()
    clock: Clock = SystemClock()
    transport = DetectionTransport()
    incident_service = IncidentService(
        SessionLocal,
        clock=clock,
        reopen_window_seconds=settings.detection_reopen_window_seconds,
        max_linked_events=settings.detection_max_linked_events_per_incident,
        max_evidence_bytes=settings.detection_max_incident_evidence_bytes,
        notify_interval_seconds=settings.detection_notify_interval_seconds,
    )
    manager = DetectionManagerConsumer(
        service=incident_service,
        session_factory=SessionLocal,
        transport=transport,
        clock=clock,
        concurrency=8,
    )
    health_task: asyncio.Task[None] | None = None
    try:
        health_task = asyncio.create_task(_health_loop(transport, manager, stop))
        while not stop.is_set():
            try:
                await transport.connect()
                await manager.start()
                if not await transport.health_probe() or not await manager.health_probe():
                    raise ConnectionError("detection RabbitMQ health probe failed")
                if not await asyncio.to_thread(_database_probe):
                    raise ConnectionError("detection database health probe failed")

                tick = await asyncio.to_thread(
                    evaluate_tick,
                    SessionLocal,
                    clock=clock,
                )
                publish_error: Exception | None = None
                published_count = 0
                for incident_summary in tick.recovery_summaries:
                    await transport.publish_incident_live(incident_summary)
                for signal_data in tick.signals:
                    try:
                        await transport.publish_signal(
                            _wire_signal(signal_data), signal_id=signal_data.signal_id
                        )
                        published_count += 1
                    except Exception as exc:
                        publish_error = exc
                        logger.warning(
                            "detection_signal_publish_failed",
                            extra={"error_class": type(exc).__name__, "signal_id": signal_data.signal_id},
                        )
                        break
                await asyncio.to_thread(
                    publish_status,
                    SessionLocal,
                    clock=clock,
                    tick_success=publish_error is None,
                    last_error_class=type(publish_error).__name__ if publish_error else None,
                    delta={
                        "events_processed": tick.events_processed,
                        "evaluation_duration_ms": tick.evaluation_duration_ms,
                    },
                )
                logger.info(
                    "detection_evaluator_tick_completed",
                    extra={
                        "events_processed": tick.events_processed,
                        "signals_published": published_count,
                        "recovery_events": len(tick.recovery_summaries),
                        "evaluation_duration_ms": round(tick.evaluation_duration_ms, 3),
                    },
                )
                if publish_error is not None:
                    await _sleep_or_stop(stop, HEALTH_INTERVAL_SECONDS)
                else:
                    await _sleep_or_stop(stop, EVALUATOR_INTERVAL_SECONDS)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _clear_heartbeat()
                logger.warning(
                    "detection_worker_degraded",
                    extra={"error_class": type(exc).__name__},
                )
                try:
                    await asyncio.to_thread(
                        publish_status,
                        SessionLocal,
                        clock=clock,
                        last_error_class=type(exc).__name__,
                        tick_success=False,
                    )
                except Exception:
                    pass
                await _sleep_or_stop(stop, HEALTH_INTERVAL_SECONDS)
    finally:
        if health_task is not None:
            health_task.cancel()
            await asyncio.gather(health_task, return_exceptions=True)
        try:
            await manager.stop()
        finally:
            await transport.close()
            _clear_heartbeat()
            logger.info("detection_worker_stopped")


def main() -> None:
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
