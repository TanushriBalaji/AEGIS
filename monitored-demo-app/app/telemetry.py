import logging

from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from app.config import DemoAppConfig

logger = logging.getLogger("demo_app.telemetry")


def configure_demo_tracing(app: FastAPI, cfg: DemoAppConfig) -> TracerProvider | None:
    if not cfg.otel_enabled:
        return None

    resource = Resource.create(
        {
            "service.name": cfg.otel_service_name,
            "deployment.environment": cfg.env,
        }
    )
    provider = TracerProvider(resource=resource)
    exporter = OTLPSpanExporter(
        endpoint=cfg.otel_exporter_otlp_endpoint,
        timeout=3.0,
    )
    provider.add_span_processor(
        BatchSpanProcessor(
            exporter,
            schedule_delay_millis=1000,
            export_timeout_millis=3000,
        )
    )
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(
        app,
        tracer_provider=provider,
        excluded_urls="/health.*",
        http_capture_headers_server_request=[],
        http_capture_headers_server_response=[],
    )
    return provider
