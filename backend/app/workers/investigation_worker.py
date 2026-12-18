"""Phase 4 async Investigation Worker (RabbitMQ consumer + LangGraph execution, D11)."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import signal
from typing import Any

from aio_pika.abc import AbstractIncomingMessage
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.logging import configure_logging
from app.database.connection import SessionLocal
from app.investigation.graph import run_investigation
from app.investigation.llm.openai_provider import OpenAIProvider
from app.investigation.llm.provider import LLMProvider
from app.messaging.investigation_topology import InvestigationTopology, InvestigationTransport
from app.rag.embeddings import FastEmbedService
from app.rag.qdrant_store import QdrantVectorStore
from app.rag.retriever import HybridRetriever

configure_logging(level=logging.DEBUG if settings.debug else logging.INFO)
logger = logging.getLogger(__name__)

HEARTBEAT_FILE = Path("/tmp/aegis_investigation_worker_heartbeat")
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


def _build_default_provider() -> LLMProvider | None:
    if not settings.llm_enabled or settings.llm_provider != "openai":
        return None
    return OpenAIProvider()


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
        logger.warning("investigation_worker_retriever_unavailable", extra={"error_class": type(exc).__name__})
        return None


async def handle_investigation_message(
    message: AbstractIncomingMessage,
    *,
    transport: InvestigationTransport,
    session_factory: sessionmaker[Session] = SessionLocal,
    llm_provider: LLMProvider | None = None,
    llm_enabled: bool | None = None,
    retriever: HybridRetriever | None = None,
) -> str:
    """Process one RabbitMQ investigation job with manual ack after commit, retry tiers, and DLQ."""
    headers = dict(message.headers or {})
    retry_count = int(headers.get("x-retry-count", 0) or 0)
    tiers = transport.topology.retry_tiers_seconds

    try:
        payload = json.loads(message.body.decode("utf-8"))
        investigation_id = int(payload["investigation_id"])
    except Exception as exc:
        err_cls = type(exc).__name__
        logger.error("investigation_message_malformed", extra={"error_class": err_cls})
        await transport.publish_dead_letter(
            body=message.body,
            message_id=message.message_id,
            retry_count=retry_count,
            error_class=err_cls,
        )
        await message.ack()
        return "dlq"

    def _run_sync() -> dict[str, Any]:
        with session_factory() as db:
            return dict(
                run_investigation(
                    db,
                    investigation_id,
                    llm_provider=llm_provider,
                    llm_enabled=llm_enabled,
                    retriever=retriever,
                )
            )

    try:
        result = await asyncio.to_thread(_run_sync)
        # Manual ack ONLY after DB commit succeeded inside run_investigation.
        await message.ack()
        logger.info(
            "investigation_message_completed",
            extra={
                "investigation_id": investigation_id,
                "final_status": str(result.get("final_status")),
            },
        )
        return "acked"
    except Exception as exc:
        err_cls = type(exc).__name__
        logger.error(
            "investigation_message_failed",
            extra={
                "investigation_id": investigation_id,
                "retry_count": retry_count,
                "error_class": err_cls,
            },
        )
        if retry_count < len(tiers):
            tier = tiers[retry_count]
            await transport.publish_retry(
                body=message.body,
                message_id=message.message_id,
                retry_count=retry_count + 1,
                error_class=err_cls,
                tier_seconds=tier,
            )
            await message.ack()
            return "retried"

        await transport.publish_dead_letter(
            body=message.body,
            message_id=message.message_id,
            retry_count=retry_count,
            error_class=err_cls,
        )
        await message.ack()
        return "dlq"


async def run_worker(
    *,
    stop_event: asyncio.Event | None = None,
    session_factory: sessionmaker[Session] = SessionLocal,
    transport: InvestigationTransport | None = None,
    llm_provider: LLMProvider | None = None,
    llm_enabled: bool | None = None,
    retriever: HybridRetriever | None = None,
) -> None:
    stop = stop_event or asyncio.Event()
    loop = asyncio.get_running_loop()

    def request_shutdown() -> None:
        logger.info("investigation_worker_shutdown_signal_received")
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, request_shutdown)
        except (NotImplementedError, RuntimeError):
            try:
                signal.signal(sig, lambda _s, _f: request_shutdown())
            except (ValueError, OSError):
                pass

    active_transport = transport or InvestigationTransport(
        topology=InvestigationTopology(retry_tiers_seconds=settings.retry_delays_tuple)
    )
    active_provider = llm_provider if llm_provider is not None else _build_default_provider()
    active_retriever = retriever if retriever is not None else _build_default_retriever()
    effective_llm_enabled = settings.llm_enabled if llm_enabled is None else llm_enabled

    _clear_heartbeat()
    logger.info(
        "investigation_worker_started",
        extra={
            "mode": "langgraph_rabbitmq",
            "llm_enabled": effective_llm_enabled,
            "qdrant_url": settings.qdrant_url,
            "queue": active_transport.topology.queue_name,
        },
    )

    consumer_tag: str | None = None

    async def _on_message(msg: AbstractIncomingMessage) -> None:
        await handle_investigation_message(
            msg,
            transport=active_transport,
            session_factory=session_factory,
            llm_provider=active_provider,
            llm_enabled=effective_llm_enabled,
            retriever=active_retriever,
        )

    try:
        while not stop.is_set():
            db_ok = await asyncio.to_thread(_database_probe, session_factory)
            mq_ok = False
            try:
                if not active_transport.is_healthy:
                    consumer_tag = None
                    await active_transport.connect()
                if active_transport.declared is not None and consumer_tag is None:
                    consumer_tag = await active_transport.declared.queue.consume(_on_message, no_ack=False)
                mq_ok = active_transport.is_healthy
            except Exception as exc:
                consumer_tag = None
                logger.warning(
                    "investigation_worker_rabbitmq_unavailable",
                    extra={"error_class": type(exc).__name__},
                )

            if db_ok and mq_ok:
                _write_heartbeat()
            else:
                _clear_heartbeat()

            try:
                await asyncio.wait_for(stop.wait(), timeout=HEALTH_INTERVAL_SECONDS)
            except asyncio.TimeoutError:
                pass
    finally:
        if consumer_tag and active_transport.declared is not None:
            try:
                await active_transport.declared.queue.cancel(consumer_tag)
            except Exception:
                pass
        await active_transport.close()
        _clear_heartbeat()
        logger.info("investigation_worker_stopped")


def main() -> None:
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
