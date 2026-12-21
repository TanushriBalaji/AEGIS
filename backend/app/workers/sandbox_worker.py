"""Phase 6 async Sandbox Validation Worker (RabbitMQ consumer + reconciler, D10/D11).

The sandbox-worker is the ONLY service permitted to talk to Docker (through the
internal-only docker-socket-proxy). It never executes untrusted generated code
inside its own process.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import signal
import time

from aio_pika.abc import AbstractIncomingMessage
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.logging import configure_logging
from app.database.connection import SessionLocal
from app.messaging.validation_topology import ValidationTopology, ValidationTransport
from app.sandbox.capabilities import SandboxIsolationError
from app.sandbox.container_runtime import SandboxContainerRuntime, probe_docker_proxy
from app.sandbox.orchestrator import TransientValidationInfraError, run_validation_pipeline
from app.sandbox.reconciler import reconcile_sandboxes

configure_logging(level=logging.DEBUG if settings.debug else logging.INFO)
logger = logging.getLogger(__name__)

HEARTBEAT_FILE = Path("/tmp/aegis_sandbox_worker_heartbeat")
_IN_FLIGHT_RUN_IDS: set[int] = set()
HEALTH_INTERVAL_SECONDS = 3.0


def _write_heartbeat() -> None:
    try:
        HEARTBEAT_FILE.write_text("ok", encoding="utf-8")
    except OSError:
        pass


def _clear_heartbeat() -> None:
    try:
        HEARTBEAT_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def _database_probe(session_factory: sessionmaker[Session]) -> bool:
    try:
        with session_factory() as db:
            return db.execute(text("SELECT 1")).scalar_one() == 1
    except Exception:
        return False


async def handle_validation_message(
    message: AbstractIncomingMessage,
    *,
    transport: ValidationTransport,
    session_factory: sessionmaker[Session] = SessionLocal,
    runtime: SandboxContainerRuntime | None = None,
) -> str:
    """Process one RabbitMQ validation job with manual ack after commit, retry tiers, and DLQ."""
    headers = dict(message.headers or {})
    retry_count = int(headers.get("x-retry-count", 0) or 0)
    tiers = transport.topology.retry_tiers_seconds

    try:
        payload = json.loads(message.body.decode("utf-8"))
        validation_run_id = int(payload["validation_run_id"])
    except Exception as exc:
        err_cls = type(exc).__name__
        logger.error("validation_message_malformed", extra={"error_class": err_cls})
        await transport.publish_dead_letter(
            body=message.body,
            error_class=err_cls,
            retry_count=retry_count,
            correlation_id=message.correlation_id,
        )
        await message.ack()
        return "dlq"

    if validation_run_id in _IN_FLIGHT_RUN_IDS:
        logger.warning(
            "validation_redelivery_already_in_flight",
            extra={"validation_run_id": validation_run_id},
        )
        await message.ack()
        return "in_flight_noop"

    _IN_FLIGHT_RUN_IDS.add(validation_run_id)
    try:
        result = await asyncio.to_thread(
            run_validation_pipeline,
            validation_run_id=validation_run_id,
            session_factory=session_factory,
            runtime=runtime,
        )
        await message.ack()
        logger.info(
            "validation_job_processed",
            extra={
                "validation_run_id": validation_run_id,
                "final_status": result.final_status.value,
                "outcome": result.outcome.value if result.outcome else None,
                "skipped_already_terminal": result.skipped_already_terminal,
            },
        )
        return "noop" if result.skipped_already_terminal else "acked"
    except (TransientValidationInfraError, Exception) as exc:
        err_cls = type(exc).__name__
        logger.error(
            "validation_job_error",
            extra={
                "validation_run_id": validation_run_id,
                "retry_count": retry_count,
                "error_class": err_cls,
            },
        )
        if retry_count < len(tiers):
            tier_seconds = tiers[retry_count]
            await transport.publish_retry(
                body=message.body,
                retry_count=retry_count + 1,
                tier_seconds=tier_seconds,
                error_class=err_cls,
                correlation_id=message.correlation_id,
            )
            await message.ack()
            return "retried"

        await transport.publish_dead_letter(
            body=message.body,
            error_class=err_cls,
            retry_count=retry_count,
            correlation_id=message.correlation_id,
        )
        await message.ack()
        return "dlq"
    finally:
        _IN_FLIGHT_RUN_IDS.discard(validation_run_id)


async def run_worker() -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_stop() -> None:
        logger.info("sandbox_worker_shutdown_requested")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_stop)
        except NotImplementedError:
            pass

    topology = ValidationTopology(retry_tiers_seconds=settings.retry_delays_tuple)
    transport = ValidationTransport(topology=topology)
    runtime = SandboxContainerRuntime()

    logger.info(
        "sandbox_worker_starting",
        extra={
            "queue": topology.queue_name,
            "docker_proxy_url": settings.sandbox_docker_proxy_url,
            "require_gvisor": settings.aegis_sandbox_require_gvisor,
            "reconciler_interval_seconds": settings.validation_reconciler_interval_seconds,
        },
    )

    consumer_tag: str | None = None
    last_reconcile = 0.0

    try:
        while not stop_event.is_set():
            try:
                caps = await asyncio.to_thread(probe_docker_proxy)
                db_ok = await asyncio.to_thread(_database_probe, SessionLocal)

                if not transport.is_healthy:
                    await transport.connect()
                    assert transport.declared is not None

                    async def _on_message(msg: AbstractIncomingMessage) -> None:
                        await handle_validation_message(
                            msg,
                            transport=transport,
                            session_factory=SessionLocal,
                            runtime=runtime,
                        )

                    consumer_tag = await transport.declared.queue.consume(_on_message, no_ack=False)
                    logger.info("sandbox_worker_consuming", extra={"queue": topology.queue_name})

                if db_ok and transport.is_healthy:
                    _write_heartbeat()
                    now_mono = time.monotonic()
                    if now_mono - last_reconcile >= settings.validation_reconciler_interval_seconds:
                        await asyncio.to_thread(reconcile_sandboxes, SessionLocal, runtime)
                        last_reconcile = now_mono
                    logger.debug(
                        "sandbox_worker_healthy",
                        extra={
                            "isolation_mode": caps.isolation_mode,
                            "development_only": caps.development_only,
                        },
                    )
                else:
                    logger.warning("sandbox_worker_dependency_unhealthy")
            except SandboxIsolationError as exc:
                logger.error(
                    "sandbox_worker_isolation_refused",
                    extra={"error_class": type(exc).__name__},
                )
                _clear_heartbeat()
                raise
            except Exception as exc:
                logger.warning(
                    "sandbox_worker_dependency_error",
                    extra={"error_class": type(exc).__name__},
                )
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=HEALTH_INTERVAL_SECONDS)
            except TimeoutError:
                continue
    finally:
        if consumer_tag and transport.declared is not None:
            try:
                await transport.declared.queue.cancel(consumer_tag)
            except Exception:
                pass
        await transport.close()
        _clear_heartbeat()
        logger.info("sandbox_worker_stopped")


def main() -> int:
    asyncio.run(run_worker())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
