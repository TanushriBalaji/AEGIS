from collections.abc import Mapping, Sequence
import logging
from typing import Any

from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult

from app.core.config import get_settings
from app.core.logging import redact_query_string_params, sanitize_url_string

logger = logging.getLogger(__name__)

_URL_SPAN_ATTRIBUTE_KEYS = frozenset({"url.query", "url.full", "http.url", "http.target"})

_tracer_provider: TracerProvider | None = None
_instrumented_apps: set[int] = set()


def sanitize_span_attributes(attributes: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Redact sensitive query parameters and URL credentials from URL-related span attributes."""
    if attributes is None:
        return None
    sanitized: dict[str, Any] = {}
    changed = False
    for key, value in attributes.items():
        if key in _URL_SPAN_ATTRIBUTE_KEYS and isinstance(value, str):
            if key == "url.query":
                new_value = (
                    f"?{redact_query_string_params(value[1:])}"
                    if value.startswith("?")
                    else redact_query_string_params(value)
                )
            else:
                new_value = sanitize_url_string(value)
            if new_value != value:
                changed = True
            sanitized[key] = new_value
        else:
            sanitized[key] = value
    return sanitized if changed else dict(attributes)


class SanitizingSpanExporter(SpanExporter):
    """SpanExporter wrapper that sanitizes URL attributes before serialization/export."""

    def __init__(self, delegate: SpanExporter) -> None:
        self._delegate = delegate

    @staticmethod
    def _sanitize_span(span: ReadableSpan) -> ReadableSpan:
        orig_attrs = span.attributes
        sanitized_attrs = sanitize_span_attributes(orig_attrs)
        if sanitized_attrs is None or (orig_attrs is not None and sanitized_attrs == dict(orig_attrs)):
            return span
        return ReadableSpan(
            name=span.name,
            context=span.context,
            parent=span.parent,
            resource=span.resource,
            attributes=sanitized_attrs,
            events=span.events,
            links=span.links,
            kind=span.kind,
            status=span.status,
            start_time=span.start_time,
            end_time=span.end_time,
            instrumentation_scope=span.instrumentation_scope,
        )

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        sanitized_spans = [self._sanitize_span(span) for span in spans]
        return self._delegate.export(sanitized_spans)

    def shutdown(self) -> None:
        self._delegate.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._delegate.force_flush(timeout_millis)


def configure_tracing(app: FastAPI) -> TracerProvider | None:
    """Initialize OpenTelemetry SDK and instrument FastAPI when OTEL_ENABLED is true."""
    global _tracer_provider
    cfg = get_settings()

    if not cfg.otel_enabled or cfg.app_env.lower() == "test":
        logger.info("otel_tracing_disabled")
        return None

    resource = Resource.create(
        {
            "service.name": cfg.otel_service_name,
            "deployment.environment": cfg.app_env,
        }
    )
    provider = TracerProvider(resource=resource)
    exporter = SanitizingSpanExporter(
        OTLPSpanExporter(
            endpoint=cfg.otel_exporter_otlp_endpoint,
            timeout=3.0,
        )
    )
    processor = BatchSpanProcessor(
        exporter,
        schedule_delay_millis=1000,
        export_timeout_millis=3000,
    )
    provider.add_span_processor(processor)
    trace.set_tracer_provider(provider)
    _tracer_provider = provider

    if id(app) not in _instrumented_apps:
        FastAPIInstrumentor.instrument_app(
            app,
            tracer_provider=provider,
            excluded_urls="/health.*",
            http_capture_headers_server_request=[],
            http_capture_headers_server_response=[],
        )
        _instrumented_apps.add(id(app))

    logger.info(
        "otel_tracing_configured",
        extra={
            "service_name": cfg.otel_service_name,
            "endpoint": cfg.otel_exporter_otlp_endpoint,
        },
    )
    return provider


def shutdown_tracing() -> None:
    global _tracer_provider
    if _tracer_provider is not None:
        try:
            _tracer_provider.shutdown()
        except Exception as exc:
            logger.warning(
                "otel_tracing_shutdown_warning",
                extra={"error_type": type(exc).__name__},
            )
        finally:
            _tracer_provider = None
