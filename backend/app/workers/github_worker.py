"""Phase 7 async GitHub Worker (RabbitMQ consumer for webhooks and PR publishing, G5).

Follows AEGIS worker conventions:
- Durable queue ``aegis.github``, retry tiers ``aegis.github.retry.*``, DLQ ``aegis.github.dlq``.
- Manual acknowledgement strictly AFTER database commit.
- Idempotent delivery and publication processing.
- Graceful shutdown and redelivery recovery.
- Never logs raw webhook payloads, tokens, or private keys.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import signal

from aio_pika.abc import AbstractIncomingMessage
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings, settings
from app.core.logging import configure_logging
from app.database.connection import SessionLocal
from app.github.client import GitHubClient
from app.github.publisher import publish_github_publication
from app.github.webhooks import process_github_webhook_event
from app.messaging.github_topology import GitHubTopology, GitHubTransport

configure_logging(level=logging.DEBUG if settings.debug else logging.INFO)
logger = logging.getLogger(__name__)

HEARTBEAT_FILE = Path("/tmp/aegis_github_worker_heartbeat")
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


async def handle_github_message(
    message: AbstractIncomingMessage,
    *,
    transport: GitHubTransport,
    session_factory: sessionmaker[Session] = SessionLocal,
    github_client: GitHubClient | None = None,
    cfg: Settings | None = None,
) -> str:
    """Process one RabbitMQ GitHub job with manual ack after commit, retry tiers, and DLQ."""
    headers = dict(message.headers or {})
    retry_count = int(headers.get("x-retry-count", 0) or 0)
    tiers = transport.topology.retry_tiers_seconds

    try:
        body_obj = json.loads(message.body.decode("utf-8"))
        if not isinstance(body_obj, dict):
            raise ValueError("Message payload must be a JSON object")
        job_type = str(body_obj.get("job_type") or "")
        if job_type not in ("webhook", "publish"):
            raise ValueError(f"Unsupported job_type: {job_type!r}")
    except Exception as exc:
        err_cls = type(exc).__name__
        logger.error("github_message_malformed", extra={"error_class": err_cls})
        await transport.publish_dead_letter(
            body=message.body,
            error_class=err_cls,
            retry_count=retry_count,
            correlation_id=message.correlation_id,
        )
        await message.ack()
        return "dlq"

    resolved_cfg = cfg or get_settings()
    client = github_client
    own_client = False
    if client is None and resolved_cfg.is_github_configured:
        client = GitHubClient(cfg=resolved_cfg)
        own_client = True

    try:
        if job_type == "webhook":
            delivery_id = str(body_obj.get("delivery_id") or "").strip()
            event_name = str(body_obj.get("event_name") or "").strip()
            payload = body_obj.get("payload")
            if not delivery_id or not event_name or not isinstance(payload, dict):
                raise ValueError("Webhook job missing delivery_id, event_name, or payload object")
            res = await asyncio.to_thread(
                process_github_webhook_event,
                delivery_id=delivery_id,
                event_name=event_name,
                payload=payload,
                session_factory=session_factory,
                github_client=client,
            )
            await message.ack()
            logger.info(
                "github_webhook_job_processed",
                extra={
                    "delivery_id": delivery_id,
                    "event_name": event_name,
                    "status": res.status.value,
                    "skipped_duplicate": res.skipped_duplicate,
                },
            )
            return "noop" if res.skipped_duplicate else "acked"

        # job_type == "publish"
        publication_id = int(body_obj["publication_id"])
        if client is None:
            raise RuntimeError("GITHUB_NOT_CONFIGURED")
        pub_res = await asyncio.to_thread(
            publish_github_publication,
            publication_id=publication_id,
            session_factory=session_factory,
            github_client=client,
            cfg=resolved_cfg,
        )
        await message.ack()
        logger.info(
            "github_publish_job_processed",
            extra={
                "publication_id": publication_id,
                "final_status": pub_res.final_status.value,
                "skipped_already_terminal": pub_res.skipped_already_terminal,
            },
        )
        return "noop" if pub_res.skipped_already_terminal else "acked"

    except Exception as exc:
        err_cls = type(exc).__name__
        logger.error(
            "github_job_error",
            extra={
                "job_type": job_type,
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
        if own_client and client is not None:
            client.close()


async def run_worker() -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_stop() -> None:
        logger.info("github_worker_shutdown_requested")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_stop)
        except NotImplementedError:
            pass

    topology = GitHubTopology(retry_tiers_seconds=settings.retry_delays_tuple)
    transport = GitHubTransport(topology=topology)

    logger.info(
        "github_worker_starting",
        extra={
            "queue": topology.queue_name,
            "github_configured": settings.is_github_configured,
        },
    )

    consumer_tag: str | None = None
    try:
        while not stop_event.is_set():
            try:
                db_ok = await asyncio.to_thread(_database_probe, SessionLocal)
                if not transport.is_healthy:
                    await transport.connect()
                    assert transport.declared is not None

                    async def _on_message(msg: AbstractIncomingMessage) -> None:
                        await handle_github_message(
                            msg,
                            transport=transport,
                            session_factory=SessionLocal,
                        )

                    consumer_tag = await transport.declared.queue.consume(_on_message, no_ack=False)
                    logger.info("github_worker_consuming", extra={"queue": topology.queue_name})

                if db_ok and transport.is_healthy:
                    _write_heartbeat()
                else:
                    logger.warning("github_worker_dependency_unhealthy")
            except Exception as exc:
                logger.warning(
                    "github_worker_dependency_error",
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
        logger.info("github_worker_stopped")


def main() -> int:
    asyncio.run(run_worker())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
