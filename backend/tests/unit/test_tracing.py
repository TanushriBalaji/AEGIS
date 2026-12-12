from fastapi import FastAPI, WebSocket
from fastapi.testclient import TestClient
from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Status, StatusCode
import pytest

from app.core.config import get_settings
from app.telemetry.tracing import (
    SanitizingSpanExporter,
    configure_tracing,
    sanitize_span_attributes,
    shutdown_tracing,
)


def test_tracing_disabled_when_otel_enabled_false(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = get_settings()
    monkeypatch.setattr(cfg, "otel_enabled", False)
    monkeypatch.setattr(cfg, "app_env", "development")

    dummy_app = FastAPI()
    provider = configure_tracing(dummy_app)
    assert provider is None


def test_tracing_enabled_configures_sanitizing_exporter_and_shuts_down_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = get_settings()
    monkeypatch.setattr(cfg, "otel_enabled", True)
    monkeypatch.setattr(cfg, "app_env", "development")

    dummy_app = FastAPI()
    provider = configure_tracing(dummy_app)
    assert provider is not None
    processors = provider._active_span_processor._span_processors
    assert any(isinstance(getattr(p, "span_exporter", None), SanitizingSpanExporter) for p in processors)
    shutdown_tracing()


def test_sanitize_span_attributes_redacts_url_variants_and_preserves_safe_attrs() -> None:
    fake_opaque = "FAKE_OPAQUE_123"
    attrs = {
        "url.query": f"service_name=demo-app&token={fake_opaque};api%5Fkey=SECRET_KEY&limit=25",
        "url.full": f"https://user:DbPass99@aegis.local/api/v1/telemetry/stream?access_token={fake_opaque}&env=dev#frag",
        "http.url": f"ws://localhost:8000/api/v1/telemetry/stream?JWT={fake_opaque}",
        "http.target": f"/api/v1/telemetry/events?sig=SIGVAL&service_name=demo-app",
        "http.method": "GET",
        "http.status_code": 200,
    }
    sanitized = sanitize_span_attributes(attrs)
    assert sanitized is not None
    assert sanitized["url.query"] == "service_name=demo-app&token=[REDACTED];api%5Fkey=[REDACTED]&limit=25"
    assert sanitized["url.full"] == "https://[REDACTED]@aegis.local/api/v1/telemetry/stream?access_token=[REDACTED]&env=dev#frag"
    assert sanitized["http.url"] == "ws://localhost:8000/api/v1/telemetry/stream?JWT=[REDACTED]"
    assert sanitized["http.target"] == "/api/v1/telemetry/events?sig=[REDACTED]&service_name=demo-app"
    assert sanitized["http.method"] == "GET"
    assert sanitized["http.status_code"] == 200


def test_sanitizing_span_exporter_redacts_before_export_and_preserves_trace_context() -> None:
    fake_opaque = "FAKE_OPAQUE_123"
    fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sigpart123"

    memory_exporter = InMemorySpanExporter()
    sanitizing_exporter = SanitizingSpanExporter(memory_exporter)
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(sanitizing_exporter))
    tracer = provider.get_tracer("aegis.test.tracing")

    with tracer.start_as_current_span("parent_span") as parent:
        parent.set_attribute("url.full", f"http://localhost:8000/items?token={fake_opaque}&limit=50")
        parent.set_attribute("url.query", f"token={fake_opaque}&limit=50")
        parent.set_attribute("safe.tag", "kept")
        parent.set_status(Status(StatusCode.OK))
        parent_ctx = parent.get_span_context()

        with tracer.start_as_current_span("child_span") as child:
            child.set_attribute("http.url", f"ws://localhost:8000/api/v1/telemetry/stream?token={fake_jwt}")
            child.set_attribute("http.target", f"/api/v1/telemetry/stream?auth={fake_opaque};limit=10")
            child_ctx = child.get_span_context()

    provider.force_flush()
    exported = memory_exporter.get_finished_spans()
    assert len(exported) == 2

    by_name = {s.name: s for s in exported}
    child_exported = by_name["child_span"]
    parent_exported = by_name["parent_span"]

    # Relationships, IDs, status, and safe attributes preserved
    assert parent_exported.get_span_context().trace_id == parent_ctx.trace_id
    assert parent_exported.get_span_context().span_id == parent_ctx.span_id
    assert parent_exported.status.status_code == StatusCode.OK
    assert parent_exported.attributes["safe.tag"] == "kept"

    assert child_exported.get_span_context().trace_id == parent_ctx.trace_id
    assert child_exported.get_span_context().span_id == child_ctx.span_id
    assert child_exported.parent is not None
    assert child_exported.parent.span_id == parent_ctx.span_id

    # Sensitive URL attributes sanitized prior to export & protobuf encoding
    assert parent_exported.attributes["url.full"] == "http://localhost:8000/items?token=[REDACTED]&limit=50"
    assert parent_exported.attributes["url.query"] == "token=[REDACTED]&limit=50"
    assert child_exported.attributes["http.url"] == "ws://localhost:8000/api/v1/telemetry/stream?token=[REDACTED]"
    assert child_exported.attributes["http.target"] == "/api/v1/telemetry/stream?auth=[REDACTED];limit=10"

    encoded = encode_spans(exported).SerializePartialToString()
    assert fake_opaque.encode("utf-8") not in encoded
    assert fake_jwt.encode("utf-8") not in encoded
    assert b"limit=50" in encoded
    provider.shutdown()


def test_fastapi_instrumentation_sanitizes_websocket_and_http_query_secrets_before_export() -> None:
    fake_opaque = "FAKE_OPAQUE_123"
    memory_exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(SanitizingSpanExporter(memory_exporter)))

    test_app = FastAPI()

    @test_app.get("/api/v1/telemetry/events")
    def read_events() -> dict[str, str]:
        return {"status": "ok"}

    @test_app.websocket("/api/v1/telemetry/stream")
    async def ws_stream(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.close(code=1008)

    FastAPIInstrumentor.instrument_app(
        test_app,
        tracer_provider=provider,
        excluded_urls="/health.*",
        http_capture_headers_server_request=[],
        http_capture_headers_server_response=[],
    )

    with TestClient(test_app) as tc:
        assert tc.get(f"/api/v1/telemetry/events?token={fake_opaque}&service_name=demo-app").status_code == 200
        with tc.websocket_connect(f"/api/v1/telemetry/stream?token={fake_opaque}&service=demo"):
            pass

    provider.force_flush()
    exported = memory_exporter.get_finished_spans()
    assert len(exported) >= 2
    encoded = encode_spans(exported).SerializePartialToString()
    assert fake_opaque.encode("utf-8") not in encoded
    assert b"token=[REDACTED]" in encoded
    assert b"service_name=demo-app" in encoded
    provider.shutdown()
