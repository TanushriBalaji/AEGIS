from contextvars import ContextVar
from datetime import datetime, timezone
import json
import logging
import queue
import sys
import threading
import time
import traceback
from typing import Any

import httpx
from opentelemetry import trace

correlation_id_ctx: ContextVar[str | None] = ContextVar("correlation_id", default=None)
request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)

_EXCLUDED_LOGGER_PREFIXES = ("httpx", "httpcore", "urllib3", "opentelemetry", "uvicorn.access")
_INFO_EVENT_TYPE_ALLOWLIST = frozenset({"http.request", "service.heartbeat"})


def current_trace_context() -> tuple[str | None, str | None]:
    span = trace.get_current_span()
    if span is None:
        return None, None
    ctx = span.get_span_context()
    if ctx is None or not ctx.is_valid:
        return None, None
    return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"


def build_telemetry_record(
    record: logging.LogRecord,
    *,
    service_name: str,
    environment: str,
) -> dict[str, Any]:
    trace_id, span_id = current_trace_context()
    exc_type: str | None = getattr(record, "exception_type", None)
    stack_trace: str | None = getattr(record, "stack_trace", None)

    if record.exc_info and record.exc_info[0] is not None:
        if exc_type is None:
            cls = record.exc_info[0]
            exc_type = f"{cls.__module__}.{cls.__qualname__}"
        if stack_trace is None:
            stack_trace = "".join(traceback.format_exception(*record.exc_info))

    metadata = getattr(record, "metadata", None)
    if not isinstance(metadata, dict):
        metadata = {}

    return {
        "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
        "service_name": service_name,
        "environment": environment,
        "severity": record.levelname,
        "message": record.getMessage(),
        "logger_name": record.name,
        "event_type": getattr(record, "event_type", "log"),
        "trace_id": trace_id,
        "span_id": span_id,
        "correlation_id": correlation_id_ctx.get(),
        "request_id": request_id_ctx.get(),
        "exception_type": exc_type,
        "stack_trace": stack_trace,
        "source": f"{record.module}.{record.funcName}",
        "metadata": metadata,
        "schema_version": "1",
    }


class StructuredJsonFormatter(logging.Formatter):
    def __init__(self, *, service_name: str, environment: str) -> None:
        super().__init__()
        self._service_name = service_name
        self._environment = environment

    def format(self, record: logging.LogRecord) -> str:
        payload = build_telemetry_record(
            record,
            service_name=self._service_name,
            environment=self._environment,
        )
        return json.dumps(payload, default=str, ensure_ascii=False)


class AegisLogShipperHandler(logging.Handler):
    """Non-blocking background batch log shipper to AEGIS ingestion API."""

    def __init__(
        self,
        *,
        ingest_url: str,
        api_key: str,
        service_name: str,
        environment: str,
        min_level: str = "WARNING",
        max_queue_size: int = 1000,
        max_batch_size: int = 50,
        flush_interval_seconds: float = 2.0,
        http_timeout_seconds: float = 3.0,
        client: httpx.Client | None = None,
    ) -> None:
        level_num = getattr(logging, min_level.upper(), logging.WARNING)
        # The handler must see INFO records to apply the narrow event allowlist.
        super().__init__(level=min(level_num, logging.INFO))
        self._min_level = level_num
        self._ingest_url = ingest_url
        self._api_key = api_key
        self._service_name = service_name
        self._environment = environment
        self._max_batch_size = max(1, min(max_batch_size, 50))
        self._flush_interval = flush_interval_seconds
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_queue_size)
        self._stop_event = threading.Event()
        self._local = threading.local()
        self._lock = threading.Lock()
        self._dropped_count = 0
        self._shipped_count = 0
        self._owns_client = client is None
        self._client = client if client is not None else httpx.Client(timeout=http_timeout_seconds)

        self._worker = threading.Thread(
            target=self._run,
            name="aegis-log-shipper",
            daemon=True,
        )
        self._worker.start()

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped_count

    @property
    def shipped_count(self) -> int:
        with self._lock:
            return self._shipped_count

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(self._local, "in_emit", False):
            return
        if record.name.startswith(_EXCLUDED_LOGGER_PREFIXES):
            return
        if record.levelno == logging.INFO:
            if getattr(record, "event_type", None) not in _INFO_EVENT_TYPE_ALLOWLIST:
                return
            if self._min_level > logging.WARNING:
                return
        elif record.levelno < self._min_level:
            return
        if not self._ingest_url or not self._api_key:
            return

        self._local.in_emit = True
        try:
            event = build_telemetry_record(
                record,
                service_name=self._service_name,
                environment=self._environment,
            )
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                with self._lock:
                    self._dropped_count += 1
        except Exception:
            # Never raise from logging handler or block application requests.
            pass
        finally:
            self._local.in_emit = False

    def _run(self) -> None:
        batch: list[dict[str, Any]] = []
        last_flush = time.monotonic()

        while not self._stop_event.is_set() or not self._queue.empty():
            remaining = max(0.05, self._flush_interval - (time.monotonic() - last_flush))
            try:
                item = self._queue.get(timeout=min(remaining, 0.25))
                batch.append(item)
                self._queue.task_done()
            except queue.Empty:
                pass

            now = time.monotonic()
            should_flush = (
                len(batch) >= self._max_batch_size
                or (batch and (now - last_flush) >= self._flush_interval)
                or (batch and self._stop_event.is_set() and self._queue.empty())
            )
            if should_flush:
                self._send_batch(batch)
                batch = []
                last_flush = time.monotonic()

        if batch:
            self._send_batch(batch)

    def _send_batch(self, batch: list[dict[str, Any]]) -> None:
        self._local.in_emit = True
        try:
            resp = self._client.post(
                self._ingest_url,
                headers={
                    "Content-Type": "application/json",
                    "X-API-Key": self._api_key,
                },
                json={"events": batch},
            )
            if 200 <= resp.status_code < 300:
                with self._lock:
                    self._shipped_count += len(batch)
        except Exception:
            # Never raise from background shipper thread.
            pass
        finally:
            self._local.in_emit = False

    def close(self) -> None:
        self._stop_event.set()
        if self._worker.is_alive():
            self._worker.join(timeout=3.0)
        if self._owns_client:
            try:
                self._client.close()
            except Exception:
                pass
        super().close()


def configure_demo_logging(
    *,
    service_name: str,
    environment: str,
    ingest_url: str,
    api_key: str,
    ship_min_level: str,
    enable_shipper: bool = True,
) -> AegisLogShipperHandler | None:
    app_logger = logging.getLogger("demo_app")
    app_logger.setLevel(logging.INFO)
    app_logger.propagate = False

    for old in list(app_logger.handlers):
        app_logger.removeHandler(old)
        try:
            old.close()
        except Exception:
            pass

    stdout_handler = logging.StreamHandler(sys.stdout)
    stdout_handler.setFormatter(
        StructuredJsonFormatter(service_name=service_name, environment=environment)
    )
    app_logger.addHandler(stdout_handler)

    shipper: AegisLogShipperHandler | None = None
    if enable_shipper and ingest_url and api_key:
        shipper = AegisLogShipperHandler(
            ingest_url=ingest_url,
            api_key=api_key,
            service_name=service_name,
            environment=environment,
            min_level=ship_min_level,
        )
        app_logger.addHandler(shipper)
    return shipper
