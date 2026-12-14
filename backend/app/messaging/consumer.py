import asyncio
from collections.abc import Callable
from datetime import datetime, timezone
import json
import logging
import random
from typing import Any

from aio_pika import DeliveryMode, Message
from aio_pika.abc import (
    AbstractChannel,
    AbstractIncomingMessage,
    AbstractRobustConnection,
)
from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.database.connection import SessionLocal
from app.detection.metrics import aggregate_event
from app.messaging.connection import connect_robust_safe
from app.messaging.topology import DeclaredTopology, QueueTopology, declare_topology
from app.processing.pipeline import SanitizedEvent
from app.repositories.telemetry_repository import insert_event_idempotent
from app.schemas.telemetry import TelemetryEventResponse

logger = logging.getLogger(__name__)

PersistFn = Callable[[sessionmaker[Session], SanitizedEvent], tuple[bool, str | None]]


def default_persist_event(
    session_factory: sessionmaker[Session],
    event: SanitizedEvent,
) -> tuple[bool, str | None]:
    """Persist telemetry and derived metrics atomically before returning to the ack path."""
    settings = get_settings()
    with session_factory() as db:
        with db.begin():
            inserted, row = insert_event_idempotent(db, event, commit=False)
            if not inserted or row is None:
                return False, None
            aggregate_event(
                db,
                event,
                now=datetime.now(timezone.utc),
                late_event_max_age_seconds=settings.detection_late_event_max_age_seconds,
                exception_top_k=settings.detection_exception_top_k,
            )
            payload = TelemetryEventResponse.model_validate(row).model_dump_json()
        return True, payload


def _extract_retry_count(headers: dict[str, Any] | None) -> int:
    if not headers:
        return 0
    raw = headers.get("x-retry-count", 0)
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 0


class TelemetryConsumer:
    def __init__(
        self,
        *,
        rabbitmq_url: str | None = None,
        topology: QueueTopology | None = None,
        session_factory: sessionmaker[Session] = SessionLocal,
        persist_fn: PersistFn = default_persist_event,
        concurrency: int | None = None,
        max_retries: int | None = None,
    ) -> None:
        cfg = get_settings()
        self._url = rabbitmq_url if rabbitmq_url is not None else cfg.rabbitmq_url
        self._topology = (
            topology
            if topology is not None
            else QueueTopology(retry_tiers_seconds=cfg.retry_delays_tuple)
        )
        self._session_factory = session_factory
        self._persist_fn = persist_fn
        self._concurrency = concurrency if concurrency is not None else cfg.worker_concurrency
        self._max_retries = max_retries if max_retries is not None else cfg.max_retries

        self._connection: AbstractRobustConnection | None = None
        self._consume_channel: AbstractChannel | None = None
        self._publish_channel: AbstractChannel | None = None
        self._declared: DeclaredTopology | None = None
        self._pub_topology: DeclaredTopology | None = None
        self._consumer_tag: str | None = None
        self._in_flight: set[asyncio.Task[None]] = set()
        self._stopping = False

    @property
    def is_healthy(self) -> bool:
        """Return True only when connection, consume channel, and queue subscription are active."""
        if self._stopping:
            return False
        conn = self._connection
        if conn is None or conn.is_closed:
            return False
        if getattr(conn, "reconnecting", False) is True:
            return False
        ch = self._consume_channel
        if ch is None or ch.is_closed:
            return False
        if self._declared is None:
            return False
        if not isinstance(self._consumer_tag, str) or not self._consumer_tag.strip():
            return False
        return True

    async def start(self) -> None:
        self._stopping = False
        self._connection = await connect_robust_safe(self._url, timeout=10)
        try:
            self._consume_channel = await self._connection.channel()
            await self._consume_channel.set_qos(prefetch_count=self._concurrency)
            self._declared = await declare_topology(self._consume_channel, self._topology)

            # Dedicated publish channel with publisher confirms for retries/DLQ + live fanout.
            self._publish_channel = await self._connection.channel(publisher_confirms=True)
            self._pub_topology = await declare_topology(self._publish_channel, self._topology)

            self._consumer_tag = await self._declared.telemetry_queue.consume(
                self._on_message,
                no_ack=False,
            )
        except BaseException:
            await self.stop()
            raise
        logger.info(
            "telemetry_worker_consuming",
            extra={
                "queue": self._topology.telemetry_queue,
                "prefetch_count": self._concurrency,
                "max_retries": self._max_retries,
            },
        )

    async def stop(self, *, drain_timeout: float = 15.0) -> None:
        self._stopping = True
        if self._declared is not None and self._consumer_tag is not None:
            try:
                await self._declared.telemetry_queue.cancel(self._consumer_tag)
            except Exception as exc:
                logger.warning(
                    "telemetry_worker_cancel_warning",
                    extra={"error_type": type(exc).__name__},
                )
            self._consumer_tag = None

        if self._in_flight:
            pending = list(self._in_flight)
            logger.info("telemetry_worker_draining", extra={"in_flight_count": len(pending)})
            done, still_pending = await asyncio.wait(pending, timeout=drain_timeout)
            for task in still_pending:
                task.cancel()
            if done:
                for task in done:
                    _ = task.exception() if not task.cancelled() else None

        for ch in (self._consume_channel, self._publish_channel):
            if ch is not None and not ch.is_closed:
                try:
                    await ch.close()
                except Exception:
                    pass
        self._consume_channel = None
        self._publish_channel = None
        self._declared = None
        self._pub_topology = None

        if self._connection is not None and not self._connection.is_closed:
            try:
                await self._connection.close()
            except Exception:
                pass
        self._connection = None
        logger.info("telemetry_worker_stopped")

    async def _on_message(self, message: AbstractIncomingMessage) -> None:
        task = asyncio.create_task(self._handle_message(message))
        self._in_flight.add(task)
        task.add_done_callback(self._in_flight.discard)

    async def _handle_message(self, message: AbstractIncomingMessage) -> None:
        retry_count = _extract_retry_count(message.headers)

        # 1. Decode & validate; poison messages go straight to DLQ with no retries.
        try:
            raw_obj = json.loads(message.body.decode("utf-8"))
            sanitized_event = SanitizedEvent.model_validate(raw_obj)
            if sanitized_event.schema_version != 1:
                raise ValueError("Unsupported schema_version")
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError, TypeError) as exc:
            logger.warning(
                "telemetry_poison_message",
                extra={
                    "error_type": type(exc).__name__,
                    "message_id": message.message_id,
                },
            )
            routed = await self._publish_dlq(
                message=message,
                error_type=type(exc).__name__,
                reason="poison_message",
                retry_count=0,
            )
            if routed:
                await message.ack()
            else:
                await message.nack(requeue=True)
            return

        # 2. Persist idempotently in sync DB thread; commit must succeed BEFORE ack.
        try:
            inserted, persisted_json = await asyncio.to_thread(
                self._persist_fn,
                self._session_factory,
                sanitized_event,
            )
        except Exception as exc:
            error_type = type(exc).__name__
            logger.error(
                "telemetry_persist_failed",
                extra={
                    "event_id": str(sanitized_event.event_id),
                    "service_name": sanitized_event.service_name,
                    "retry_count": retry_count,
                    "error_type": error_type,
                },
            )
            if retry_count >= self._max_retries:
                routed = await self._publish_dlq(
                    message=message,
                    error_type=error_type,
                    reason="max_retries_exceeded",
                    retry_count=retry_count,
                )
            else:
                routed = await self._publish_retry(
                    message=message,
                    retry_count=retry_count,
                    error_type=error_type,
                )
            if routed:
                await message.ack()
            else:
                await message.nack(requeue=True)
            return

        # 3. DB commit succeeded -> manual ack.
        await message.ack()

        # 4. Duplicate deliveries do not re-broadcast.
        if not inserted or persisted_json is None:
            logger.info(
                "telemetry_duplicate_skipped",
                extra={"event_id": str(sanitized_event.event_id)},
            )
            return

        # 5. Best-effort live fanout broadcast (never fails event processing).
        await self._broadcast_live(persisted_json, event_id=str(sanitized_event.event_id))

    async def _publish_retry(
        self,
        *,
        message: AbstractIncomingMessage,
        retry_count: int,
        error_type: str,
    ) -> bool:
        if self._pub_topology is None:
            return False
        tiers = self._topology.retry_tiers_seconds
        tier_index = min(retry_count, len(tiers) - 1)
        base_delay = tiers[tier_index]
        jittered_delay = max(0.05, round(base_delay * random.uniform(0.8, 1.2), 3))
        next_retry = retry_count + 1

        headers: dict[str, Any] = {
            "x-retry-count": next_retry,
            "x-last-error-type": error_type,
        }
        if message.message_id:
            headers["x-original-message-id"] = message.message_id

        retry_msg = Message(
            body=message.body,
            delivery_mode=DeliveryMode.PERSISTENT,
            content_type=message.content_type or "application/json",
            message_id=message.message_id,
            expiration=jittered_delay,
            headers=headers,
        )
        try:
            await self._pub_topology.retry_exchange.publish(
                retry_msg,
                routing_key=self._topology.retry_routing_key(base_delay),
                mandatory=True,
                timeout=5.0,
            )
            logger.info(
                "telemetry_event_scheduled_retry",
                extra={
                    "message_id": message.message_id,
                    "next_retry": next_retry,
                    "tier_seconds": base_delay,
                    "expiration_seconds": jittered_delay,
                    "error_type": error_type,
                },
            )
            return True
        except Exception as exc:
            logger.error(
                "telemetry_retry_publish_failed",
                extra={"error_type": type(exc).__name__},
            )
            return False

    async def _publish_dlq(
        self,
        *,
        message: AbstractIncomingMessage,
        error_type: str,
        reason: str,
        retry_count: int,
    ) -> bool:
        if self._pub_topology is None:
            return False
        # DLQ headers carry exception class name only, never message content.
        headers: dict[str, Any] = {
            "x-error-type": error_type,
            "x-reason": reason,
            "x-retry-count": retry_count,
        }
        if message.message_id:
            headers["x-original-message-id"] = message.message_id

        dlq_msg = Message(
            body=message.body,
            delivery_mode=DeliveryMode.PERSISTENT,
            content_type=message.content_type or "application/json",
            message_id=message.message_id,
            headers=headers,
        )
        try:
            await self._pub_topology.dlq_exchange.publish(
                dlq_msg,
                routing_key=self._topology.dlq_routing_key,
                mandatory=True,
                timeout=5.0,
            )
            logger.warning(
                "telemetry_event_routed_to_dlq",
                extra={
                    "message_id": message.message_id,
                    "reason": reason,
                    "error_type": error_type,
                    "retry_count": retry_count,
                },
            )
            return True
        except Exception as exc:
            logger.error(
                "telemetry_dlq_publish_failed",
                extra={"error_type": type(exc).__name__},
            )
            return False

    async def _broadcast_live(self, payload_json: str, *, event_id: str) -> None:
        if self._pub_topology is None:
            return
        try:
            live_msg = Message(
                body=payload_json.encode("utf-8"),
                delivery_mode=DeliveryMode.NOT_PERSISTENT,
                content_type="application/json",
                message_id=event_id,
            )
            await self._pub_topology.live_exchange.publish(
                live_msg,
                routing_key="",
                mandatory=False,
                timeout=2.0,
            )
        except Exception as exc:
            logger.warning(
                "telemetry_live_broadcast_failed",
                extra={"event_id": event_id, "error_type": type(exc).__name__},
            )
