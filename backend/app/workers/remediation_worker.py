"""Phase 5 async Remediation Worker (RabbitMQ consumer + 12-node LangGraph execution, D12)."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import signal

from aio_pika.abc import AbstractIncomingMessage
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.logging import configure_logging
from app.database.connection import SessionLocal
from app.messaging.remediation_topology import RemediationTopology, RemediationTransport
from app.rag.embeddings import FastEmbedService
from app.rag.qdrant_store import QdrantVectorStore
from app.rag.retriever import HybridRetriever
from app.remediation.graph import run_remediation_proposal
from app.remediation.llm_provider import OpenAIRemediationProvider, RemediationProvider

configure_logging(level=logging.DEBUG if settings.debug else logging.INFO)
logger = logging.getLogger(__name__)

HEARTBEAT_FILE = Path("/tmp/aegis_remediation_worker_heartbeat")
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


def _build_default_provider() -> RemediationProvider | None:
    if not settings.llm_enabled or settings.llm_provider != "openai":
        return None
    return OpenAIRemediationProvider()


def _build_default_retriever() -> HybridRetriever | None:
    try:
        embedder = FastEmbedService(model_name=settings.embedding_model)
        store = QdrantVectorStore(
            model_name=embedder.model_name,
            dimension=embedder.dimension,
        )
        return HybridRetriever(
            embedder=embedder,
            vector_store=store,
            similarity_threshold=settings.embedding_similarity_threshold,
        )
    except Exception as exc:
        logger.warning(
            "remediation_worker_retriever_unavailable",
            extra={"error_class": type(exc).__name__},
        )
        return None


async def handle_remediation_message(
    message: AbstractIncomingMessage,
    *,
    transport: RemediationTransport,
    session_factory: sessionmaker[Session] = SessionLocal,
    provider: RemediationProvider | None = None,
    llm_enabled: bool | None = None,
    retriever: HybridRetriever | None = None,
) -> str:
    """Process one RabbitMQ remediation job with manual ack after commit, retry tiers, and DLQ."""
    headers = dict(message.headers or {})
    retry_count = int(headers.get("x-retry-count", 0) or 0)
    tiers = transport.topology.retry_tiers_seconds

    try:
        payload = json.loads(message.body.decode("utf-8"))
        proposal_id = int(payload["proposal_id"])
    except Exception as exc:
        err_cls = type(exc).__name__
        logger.error("remediation_message_malformed", extra={"error_class": err_cls})
        await transport.publish_dead_letter(
            body=message.body,
            error_class=err_cls,
            retry_count=retry_count,
            correlation_id=message.correlation_id,
        )
        await message.ack()
        return "dlq"

    try:
        final_state = await asyncio.to_thread(
            run_remediation_proposal,
            proposal_id=proposal_id,
            session_factory=session_factory,
            provider=provider,
            llm_enabled=llm_enabled,
            retriever=retriever,
        )
        await message.ack()
        logger.info(
            "remediation_job_processed",
            extra={
                "proposal_id": proposal_id,
                "final_status": final_state.get("final_status"),
                "halted": final_state.get("halted"),
            },
        )
        return "acked"
    except Exception as exc:
        err_cls = type(exc).__name__
        logger.error(
            "remediation_job_error",
            extra={"proposal_id": proposal_id, "retry_count": retry_count, "error_class": err_cls},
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


async def run_worker() -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _request_stop() -> None:
        logger.info("remediation_worker_shutdown_requested")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_stop)
        except NotImplementedError:
            pass

    topology = RemediationTopology(retry_tiers_seconds=settings.retry_delays_tuple)
    transport = RemediationTransport(topology=topology)
    provider = _build_default_provider()
    retriever = _build_default_retriever()

    logger.info(
        "remediation_worker_starting",
        extra={
            "queue": topology.queue_name,
            "llm_enabled": settings.llm_enabled,
            "llm_provider": settings.llm_provider,
            "concurrency": settings.remediation_worker_concurrency,
        },
    )

    consumer_tag: str | None = None
    try:
        while not stop_event.is_set():
            try:
                if not transport.is_healthy:
                    await transport.connect()
                    assert transport.declared is not None

                    async def _on_message(msg: AbstractIncomingMessage) -> None:
                        await handle_remediation_message(
                            msg,
                            transport=transport,
                            session_factory=SessionLocal,
                            provider=provider,
                            llm_enabled=settings.llm_enabled,
                            retriever=retriever,
                        )

                    consumer_tag = await transport.declared.queue.consume(_on_message, no_ack=False)
                    logger.info("remediation_worker_consuming", extra={"queue": topology.queue_name})

                if _database_probe(SessionLocal) and transport.is_healthy:
                    _write_heartbeat()
                else:
                    logger.warning("remediation_worker_dependency_unhealthy")
            except Exception as exc:
                logger.warning(
                    "remediation_worker_connect_retry",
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
        logger.info("remediation_worker_stopped")


def main() -> int:
    asyncio.run(run_worker())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
