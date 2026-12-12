import json
import logging
import os
import time

os.environ["OTEL_ENABLED"] = "false"

from fastapi.testclient import TestClient
import httpx
import pytest

from app.logging_shipper import AegisLogShipperHandler, StructuredJsonFormatter
from app.main import create_app


def test_core_endpoints_and_correlation_id() -> None:
    demo = create_app(demo_app_env="development", enable_shipper=False, enable_otel=False)
    with TestClient(demo) as client:
        h = client.get("/health", headers={"X-Correlation-ID": "corr-abc-123"})
        assert h.status_code == 200
        assert h.json()["status"] == "healthy"
        assert h.headers["x-correlation-id"] == "corr-abc-123"
        assert "x-request-id" in h.headers

        products = client.get("/products")
        assert products.status_code == 200
        assert len(products.json()) >= 3

        assert client.get("/products/1").status_code == 200
        assert client.get("/products/9999").status_code == 404

        bad_order = client.post("/orders", json={"product_id": 1, "quantity": 0})
        assert bad_order.status_code == 422

        created = client.post("/orders", json={"product_id": 1, "quantity": 2})
        assert created.status_code == 201
        order_id = created.json()["id"]
        assert client.get(f"/orders/{order_id}").status_code == 200
        assert client.get("/orders/999999").status_code == 404


@pytest.mark.parametrize(
    ("scenario", "expected_status"),
    [
        ("null_reference", 500),
        ("db_connection", 500),
        ("validation", 422),
        ("dependency_timeout", 504),
        ("http_500", 500),
        ("not_found", 404),
        ("unauthorized", 401),
    ],
)
def test_simulate_error_scenarios_in_development(scenario: str, expected_status: int) -> None:
    demo = create_app(demo_app_env="development", enable_shipper=False, enable_otel=False)
    with TestClient(demo, raise_server_exceptions=False) as client:
        resp = client.post(
            "/simulate/error",
            headers={"X-Correlation-ID": f"corr-{scenario}"},
            json={"scenario": scenario, "marker": f"m-{scenario}"},
        )
        assert resp.status_code == expected_status
        assert resp.headers.get("x-correlation-id") == f"corr-{scenario}"
        if expected_status == 401:
            assert resp.headers.get("www-authenticate") == "Bearer"
        # App stays healthy after simulated exceptions
        assert client.get("/health").status_code == 200


def test_simulate_slow_request_in_development() -> None:
    demo = create_app(demo_app_env="development", enable_shipper=False, enable_otel=False)
    with TestClient(demo) as client:
        resp = client.post("/simulate/slow-request", json={"delay_ms": 60})
        assert resp.status_code == 200
        assert resp.json()["delay_ms"] == 60


def test_simulate_routes_return_404_outside_development() -> None:
    for non_dev_env in ("production", "staging"):
        demo = create_app(demo_app_env=non_dev_env, enable_shipper=False, enable_otel=False)
        with TestClient(demo) as client:
            assert client.get("/health").status_code == 200
            assert client.post("/simulate/error", json={"scenario": "http_500"}).status_code == 404
            assert client.post("/simulate/slow-request", json={"delay_ms": 50}).status_code == 404


def test_structured_json_formatter_and_non_blocking_shipper() -> None:
    sent_batches: list[dict] = []

    def transport_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-api-key"] == "aegis_ing_prefix12_fakekeymaterial123456"
        sent_batches.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(202, json={"status": "accepted"})

    mock_client = httpx.Client(transport=httpx.MockTransport(transport_handler))
    handler = AegisLogShipperHandler(
        ingest_url="http://backend:8000/api/v1/telemetry/logs",
        api_key="aegis_ing_prefix12_fakekeymaterial123456",
        service_name="demo-app",
        environment="development",
        min_level="WARNING",
        max_queue_size=2,
        max_batch_size=50,
        flush_interval_seconds=0.1,
        client=mock_client,
    )
    test_logger = logging.getLogger("demo_app.shipper_test")
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False
    test_logger.addHandler(handler)
    try:
        # INFO ignored because min_level=WARNING
        test_logger.info("info message ignored")
        test_logger.warning("warning message shipped")
        test_logger.error("error message shipped")

        deadline = time.monotonic() + 3.0
        while handler.shipped_count < 2 and time.monotonic() < deadline:
            time.sleep(0.05)

        assert handler.shipped_count == 2
        total_events = sum(len(b["events"]) for b in sent_batches)
        assert total_events == 2

        # Verify StructuredJsonFormatter output shape
        fmt = StructuredJsonFormatter(service_name="demo-app", environment="development")
        rec = test_logger.makeRecord("demo_app.shipper_test", logging.ERROR, "f.py", 1, "boom", (), None)
        parsed = json.loads(fmt.format(rec))
        assert parsed["service_name"] == "demo-app"
        assert parsed["severity"] == "ERROR"
        assert parsed["schema_version"] == "1"
    finally:
        test_logger.removeHandler(handler)
        handler.close()
        mock_client.close()


def test_shipper_drops_on_overflow_and_never_raises_on_network_error() -> None:
    def failing_transport(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated outage")

    mock_client = httpx.Client(transport=httpx.MockTransport(failing_transport))
    handler = AegisLogShipperHandler(
        ingest_url="http://backend:8000/api/v1/telemetry/logs",
        api_key="aegis_ing_prefix12_fakekeymaterial123456",
        service_name="demo-app",
        environment="development",
        min_level="WARNING",
        max_queue_size=1,
        max_batch_size=50,
        flush_interval_seconds=5.0,
        client=mock_client,
    )
    rec_logger = logging.getLogger("demo_app.overflow_test")
    rec_logger.setLevel(logging.WARNING)
    rec_logger.propagate = False
    rec_logger.addHandler(handler)
    try:
        for i in range(20):
            rec_logger.error("burst %s", i)
        assert handler.dropped_count > 0
    finally:
        rec_logger.removeHandler(handler)
        handler.close()
        mock_client.close()
