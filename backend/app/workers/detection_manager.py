"""Manual-ack incident signal consumer with confirmed retries and bounded tasks."""

from __future__ import annotations

import asyncio
import json
import logging
import random
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from aio_pika.abc import AbstractIncomingMessage, AbstractRobustConnection
from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, settings
from app.detection.clock import Clock
from app.incidents.repository import IncidentSignalInput
from app.incidents.service import IncidentService
from app.models.detection import Incident, IncidentSeverity
from app.messaging.connection import connect_robust_safe
from app.messaging.detection_topology import DetectionTopology, declare_detection_topology
from app.messaging.detection_transport import DetectionTransport
from app.workers.detection_evaluator import publish_status

logger = logging.getLogger(__name__)


def _retry_count(headers: dict[str, Any] | None) -> int:
    raw = (headers or {}).get("x-retry-count", 0)
    try:
        return max(0, min(10_000, int(raw)))
    except (TypeError, ValueError):
        return 0


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _parse_signal(body: bytes) -> IncidentSignalInput:
    raw = json.loads(body.decode("utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("signal payload must be an object")
    allowed = set(IncidentSignalInput.__dataclass_fields__)
    if set(raw) - allowed:
        raise ValueError("signal payload has unknown fields")
    raw["severity"] = IncidentSeverity(raw.get("severity"))
    raw["event_ids"] = tuple(UUID(str(value)) for value in raw.get("event_ids", ()))
    raw["affected_services"] = tuple(raw.get("affected_services", ()))
    return IncidentSignalInput(**raw)


def _safe_summary(
    session_factory: sessionmaker[Session],
    incident_id: int,
    *,
    action: str,
) -> dict[str, Any] | None:
    with session_factory() as db:
        incident = db.get(Incident, incident_id)
        if incident is None:
            return None
        return {
            "incident_id": incident.id,
            "incident_key": incident.incident_key,
            "service": incident.primary_service,
            "rule_id": incident.rule_id,
            "status": incident.status.value,
            "severity": incident.severity.value,
            "action": action,
            "last_seen_at": incident.last_seen_at.isoformat(),
        }


class DetectionManagerConsumer:
    def __init__(
        self,
        *,
        service: IncidentService,
        session_factory: sessionmaker[Session],
        transport: DetectionTransport,
        clock: Clock,
        cfg: Settings = settings,
        topology: DetectionTopology | None = None,
        concurrency: int = 8,
    ) -> None:
        self._service = service
        self._session_factory = session_factory
        self._transport = transport
        self._clock = clock
        self._cfg = cfg
        self._topology = topology or transport.topology
        self._concurrency = max(1, min(int(concurrency), 64))
        self._connection: AbstractRobustConnection | None = None
        self._channel = None
        self._queue = None
        self._consumer_tag: str | None = None
        self._in_flight: set[asyncio.Task[None]] = set()
        self._semaphore = asyncio.Semaphore(self._concurrency)

    @property
    def is_healthy(self) -> bool:
        return bool(
            self._connection is not None
            and not self._connection.is_closed
            and not getattr(self._connection, "reconnecting", False)
            and self._channel is not None
            and not self._channel.is_closed
            and self._consumer_tag is not None
        )

    async def start(self) -> None:
        if self.is_healthy:
            return
        if self._connection is not None:
            await self.stop(drain_timeout_seconds=0)
        self._connection = await connect_robust_safe(self._cfg.rabbitmq_url, timeout=5.0)
        self._channel = await self._connection.channel()
        await self._channel.set_qos(prefetch_count=self._concurrency)
        declared = await declare_detection_topology(self._channel, self._topology)
        self._queue = declared.manager_queue
        self._consumer_tag = await self._queue.consume(self._on_message, no_ack=False)

    async def health_probe(self) -> bool:
        try:
            if not self.is_healthy:
                return False
            assert self._channel is not None
            await self._channel.declare_queue(
                self._topology.manager_queue_name,
                durable=True,
                passive=True,
                timeout=2.0,
            )
            return self.is_healthy
        except Exception:
            return False

    async def _on_message(self, message: AbstractIncomingMessage) -> None:
        task = asyncio.create_task(self._process(message))
        self._in_flight.add(task)
        task.add_done_callback(self._in_flight.discard)

    async def _process(self, message: AbstractIncomingMessage) -> None:
        async with self._semaphore:
            retry_count = _retry_count(message.headers)
            try:
                signal = _parse_signal(message.body)
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError, TypeError, KeyError) as exc:
                routed = await self._to_dlq(message, retry_count=retry_count, error_class=type(exc).__name__)
                if routed:
                    await message.ack()
                    await self._record(rejected_count=1, dlq_count=1)
                else:
                    await message.nack(requeue=True)
                return

            try:
                result = await asyncio.to_thread(self._service.apply_signal, signal)
            except Exception as exc:
                error_class = type(exc).__name__
                logger.warning(
                    "detection_signal_persist_failed",
                    extra={"message_id": message.message_id, "error_class": error_class, "retry_count": retry_count},
                )
                if retry_count >= len(self._cfg.retry_delays_tuple):
                    routed = await self._to_dlq(message, retry_count=retry_count, error_class=error_class)
                    if routed:
                        await message.ack()
                        await self._record(rejected_count=1, dlq_count=1)
                    else:
                        await message.nack(requeue=True)
                    return
                routed = await self._to_retry(message, retry_count=retry_count, error_class=error_class)
                if routed:
                    await message.ack()
                else:
                    await message.nack(requeue=True)
                await self._record(rejected_count=1)
                return

            # IncidentService returns only after its transaction committed.
            # Fanout is post-commit and best-effort; failures never replay a
            # committed incident mutation.
            if result.duplicate_signal:
                action = None
            elif result.reopened:
                action = "reopened"
            elif result.severity_changed:
                action = "severity_changed"
            elif result.evidence_added:
                action = "evidence_added"
            elif result.created:
                action = "created"
            else:
                action = "updated"
            if action is not None:
                summary = await asyncio.to_thread(
                    _safe_summary, self._session_factory, result.incident_id, action=action
                )
                if summary is not None:
                    await self._transport.publish_incident_live(summary)

            try:
                await asyncio.to_thread(
                    publish_status,
                    self._session_factory,
                    clock=self._clock,
                    delta={
                        "signals_processed": 1,
                        "incidents_created": int(result.created),
                        "incidents_updated": int(result.updated),
                        "duplicate_matches": int(result.duplicate_signal),
                        "detection_latency_ms": _latency_ms(self._clock.now(), signal_time(signal)),
                    },
                )
            except Exception as exc:
                logger.warning("detection_status_update_failed", extra={"error_class": type(exc).__name__})
            # Explicit manual ack follows the committed DB transaction above.
            await message.ack()

    async def _to_retry(
        self,
        message: AbstractIncomingMessage,
        *,
        retry_count: int,
        error_class: str,
    ) -> bool:
        tiers = self._cfg.retry_delays_tuple
        tier = tiers[min(retry_count, len(tiers) - 1)]
        delay = max(0.05, round(tier * random.uniform(0.8, 1.2), 3))
        try:
            await self._transport.publish_retry(
                body=message.body,
                message_id=message.message_id,
                retry_count=retry_count + 1,
                error_class=error_class,
                tier_seconds=tier,
                delay_seconds=delay,
            )
            return True
        except Exception:
            logger.error("detection_retry_publish_failed", extra={"error_class": error_class})
            return False

    async def _to_dlq(
        self,
        message: AbstractIncomingMessage,
        *,
        retry_count: int,
        error_class: str,
    ) -> bool:
        try:
            await self._transport.publish_dead_letter(
                body=message.body,
                message_id=message.message_id,
                retry_count=retry_count,
                error_class=error_class,
            )
            return True
        except Exception:
            logger.error("detection_dlq_publish_failed", extra={"error_class": error_class})
            return False

    async def _record(self, **delta: int) -> None:
        try:
            await asyncio.to_thread(
                publish_status, self._session_factory, clock=self._clock, delta=delta
            )
        except Exception as exc:
            logger.warning("detection_status_update_failed", extra={"error_class": type(exc).__name__})

    async def stop(self, *, drain_timeout_seconds: float = 30.0) -> None:
        if self._queue is not None and self._consumer_tag is not None:
            try:
                await self._queue.cancel(self._consumer_tag)
            except Exception:
                pass
        self._consumer_tag = None
        if self._in_flight:
            _, pending = await asyncio.wait(self._in_flight, timeout=drain_timeout_seconds)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        self._queue = None
        if self._channel is not None and not self._channel.is_closed:
            await self._channel.close()
        self._channel = None
        if self._connection is not None and not self._connection.is_closed:
            await self._connection.close()
        self._connection = None


def signal_time(signal: IncidentSignalInput) -> datetime | None:
    """Extract the evaluator window end from its bounded evidence object."""
    value = signal.evidence.get("window_end")
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
        except ValueError:
            pass
    return None


def _latency_ms(now: datetime, started_at: datetime | None) -> float:
    if started_at is None:
        return 0.0
    return max(0.0, (_utc(now) - _utc(started_at)).total_seconds() * 1000.0)
