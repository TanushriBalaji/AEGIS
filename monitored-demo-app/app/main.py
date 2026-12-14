import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import hmac
import logging
import time
import traceback
from typing import Literal
from uuid import uuid4

import httpx
from fastapi import APIRouter, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from opentelemetry import propagate, trace
from opentelemetry.trace import Status, StatusCode
from pydantic import BaseModel, Field

from app.config import load_config
from app.logging_shipper import (
    configure_demo_logging,
    correlation_id_ctx,
    request_id_ctx,
)
from app.store import InMemoryStore
from app.telemetry import configure_demo_tracing

logger = logging.getLogger("demo_app.api")

_EXPECTED_DEMO_INTERNAL_TOKEN = "demo-internal-service-token-not-supplied"


class OrderCreateIn(BaseModel):
    product_id: int = Field(..., gt=0)
    quantity: int = Field(..., gt=0, le=100)


class SimulateErrorIn(BaseModel):
    scenario: Literal[
        "null_reference",
        "db_connection",
        "validation",
        "dependency_timeout",
        "http_500",
        "not_found",
        "unauthorized",
    ]
    marker: str | None = Field(default=None, max_length=128)


class SimulateSlowRequestIn(BaseModel):
    delay_ms: int = Field(default=500, ge=50, le=5000)
    marker: str | None = Field(default=None, max_length=128)


async def _heartbeat_loop(stop_event: asyncio.Event, service_name: str) -> None:
    while not stop_event.is_set():
        logger.info(
            "Service heartbeat",
            extra={
                "event_type": "service.heartbeat",
                "metadata": {"service_name": service_name},
            },
        )
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=30.0)
        except TimeoutError:
            pass


def _verify_demo_auth_header(request: Request) -> None:
    provided = request.headers.get("x-demo-auth-token", "")
    if not provided or not hmac.compare_digest(provided, _EXPECTED_DEMO_INTERNAL_TOKEN):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were invalid or missing",
            headers={"WWW-Authenticate": "Bearer"},
        )


def create_app(
    *,
    demo_app_env: str | None = None,
    enable_shipper: bool = True,
    enable_otel: bool | None = None,
    inventory_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    cfg = load_config(env_override=demo_app_env)
    store = InMemoryStore()
    shipper = configure_demo_logging(
        service_name=cfg.service_name,
        environment=cfg.env,
        ingest_url=cfg.aegis_ingest_url,
        api_key=cfg.ingest_api_key,
        ship_min_level=cfg.ship_min_level,
        enable_shipper=enable_shipper,
    )
    heartbeat_stop = asyncio.Event()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        heartbeat_task = asyncio.create_task(_heartbeat_loop(heartbeat_stop, cfg.service_name))
        try:
            yield
        finally:
            heartbeat_stop.set()
            await heartbeat_task
            if shipper is not None:
                shipper.close()
            if tracer_provider is not None:
                try:
                    tracer_provider.shutdown()
                except Exception:
                    pass

    demo_app = FastAPI(
        title="AEGIS Monitored Demo App",
        version="0.1.0",
        lifespan=lifespan,
    )
    demo_app.state.store = store
    demo_app.state.config = cfg
    demo_app.state.shipper = shipper
    demo_app.state.inventory_transport = inventory_transport

    @demo_app.middleware("http")
    async def correlation_middleware(request: Request, call_next):
        corr_id = request.headers.get("x-correlation-id") or str(uuid4())
        req_id = str(uuid4())
        request.state.correlation_id = corr_id
        request.state.request_id = req_id
        t_corr = correlation_id_ctx.set(corr_id)
        t_req = request_id_ctx.set(req_id)
        started_at = time.perf_counter()
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
        try:
            response = await call_next(request)
            status_code = response.status_code
            response.headers["X-Correlation-ID"] = corr_id
            response.headers["X-Request-ID"] = req_id
            return response
        except Exception as exc:
            span = trace.get_current_span()
            if span is not None and span.is_recording():
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR))

            exc_type = f"{type(exc).__module__}.{type(exc).__qualname__}"
            tb_text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
            logger.error(
                "Unhandled exception on %s %s: %s",
                request.method,
                request.url.path,
                str(exc),
                extra={
                    "event_type": "unhandled_exception",
                    "exception_type": exc_type,
                    "stack_trace": tb_text,
                    "metadata": {
                        "method": request.method,
                        "path": request.url.path,
                        "marker": getattr(request.state, "marker", None),
                    },
                },
            )
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "detail": "Internal server error",
                    "correlation_id": corr_id,
                },
                headers={
                    "X-Correlation-ID": corr_id,
                    "X-Request-ID": req_id,
                },
            )
        finally:
            route = request.scope.get("route")
            route_path = getattr(route, "path", request.url.path)
            metadata: dict[str, object] = {
                "http_method": request.method,
                "http_route": route_path,
                "http_status_code": status_code,
                "duration_ms": round((time.perf_counter() - started_at) * 1000.0, 3),
            }
            peer_service = getattr(request.state, "peer_service", None)
            if peer_service:
                metadata["peer_service"] = peer_service
            logger.info(
                "HTTP request completed",
                extra={"event_type": "http.request", "metadata": metadata},
            )
            correlation_id_ctx.reset(t_corr)
            request_id_ctx.reset(t_req)

    @demo_app.get("/health", tags=["Health"])
    def health() -> dict[str, str]:
        return {
            "status": "healthy",
            "service": cfg.service_name,
            "environment": cfg.env,
        }

    @demo_app.get("/products", tags=["Catalog"])
    def list_products() -> list[dict[str, object]]:
        return [
            {
                "id": p.id,
                "sku": p.sku,
                "name": p.name,
                "price_cents": p.price_cents,
                "stock": p.stock,
            }
            for p in store.list_products()
        ]

    @demo_app.get("/products/{product_id}", tags=["Catalog"])
    def get_product(product_id: int) -> dict[str, object]:
        product = store.get_product(product_id)
        if product is None:
            logger.warning(
                "Product lookup missed for product_id=%s",
                product_id,
                extra={"event_type": "not_found", "metadata": {"product_id": product_id}},
            )
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Product not found")
        return {
            "id": product.id,
            "sku": product.sku,
            "name": product.name,
            "price_cents": product.price_cents,
            "stock": product.stock,
        }

    @demo_app.get("/inventory/check/{product_id}", tags=["Inventory"])
    def check_inventory(
        product_id: int,
        quantity: int = Query(default=1, gt=0, le=100),
    ) -> dict[str, object]:
        product = store.get_product(product_id)
        if product is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Product not found")
        return {
            "product_id": product_id,
            "requested_quantity": quantity,
            "available": product.stock >= quantity,
        }

    @demo_app.post("/orders", status_code=status.HTTP_201_CREATED, tags=["Orders"])
    async def create_order(body: OrderCreateIn, request: Request) -> dict[str, object]:
        if cfg.inventory_service_url:
            request.state.peer_service = "demo-inventory"
            headers: dict[str, str] = {}
            propagate.inject(headers)
            try:
                async with httpx.AsyncClient(
                    transport=inventory_transport,
                    timeout=2.0,
                ) as client:
                    response = await client.get(
                        f"{cfg.inventory_service_url}/inventory/check/{body.product_id}",
                        params={"quantity": body.quantity},
                        headers=headers,
                    )
                    response.raise_for_status()
                    inventory = response.json()
            except httpx.TimeoutException as exc:
                logger.error(
                    "Inventory dependency timed out",
                    extra={
                        "event_type": "dependency.timeout",
                        "exception_type": type(exc).__name__,
                        "metadata": {"peer_service": "demo-inventory"},
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                    detail="Inventory service timed out",
                ) from exc
            except httpx.HTTPError as exc:
                logger.error(
                    "Inventory dependency failed",
                    extra={
                        "event_type": "dependency.error",
                        "exception_type": type(exc).__name__,
                        "metadata": {"peer_service": "demo-inventory"},
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Inventory service failed",
                ) from exc
            if not inventory.get("available", False):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Requested quantity is not available",
                )

        order = store.create_order(product_id=body.product_id, quantity=body.quantity)
        if order is None:
            logger.warning(
                "Order creation failed: unknown product_id=%s",
                body.product_id,
                extra={"event_type": "validation_error", "metadata": {"product_id": body.product_id}},
            )
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Referenced product does not exist",
            )
        logger.info(
            "Order created order_id=%s product_id=%s quantity=%s",
            order.id,
            order.product_id,
            order.quantity,
            extra={"event_type": "order_created", "metadata": {"order_id": order.id}},
        )
        return {
            "id": order.id,
            "product_id": order.product_id,
            "quantity": order.quantity,
            "total_cents": order.total_cents,
            "status": order.status,
            "created_at": order.created_at.isoformat(),
        }

    @demo_app.get("/orders/{order_id}", tags=["Orders"])
    def get_order(order_id: int) -> dict[str, object]:
        order = store.get_order(order_id)
        if order is None:
            logger.warning(
                "Order lookup missed for order_id=%s",
                order_id,
                extra={"event_type": "not_found", "metadata": {"order_id": order_id}},
            )
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Order not found")
        return {
            "id": order.id,
            "product_id": order.product_id,
            "quantity": order.quantity,
            "total_cents": order.total_cents,
            "status": order.status,
            "created_at": order.created_at.isoformat(),
        }

    # Register simulation endpoints ONLY in development mode.
    if cfg.env == "development":
        sim_router = APIRouter(prefix="/simulate", tags=["Simulation"])

        @sim_router.post("/error")
        def simulate_error(body: SimulateErrorIn, request: Request) -> JSONResponse:
            request.state.marker = body.marker
            marker_suffix = f" marker={body.marker}" if body.marker else ""

            if body.scenario == "null_reference":
                missing_order = None
                # Deliberate AttributeError with realistic fake secret context in log prior to raise
                logger.warning(
                    "Simulating null_reference for customer fake.customer@example.com%s",
                    marker_suffix,
                    extra={
                        "event_type": "simulation_trigger",
                        "metadata": {"scenario": "null_reference", "marker": body.marker},
                    },
                )
                _ = missing_order.total_cents  # type: ignore[attr-defined]

            if body.scenario == "db_connection":
                logger.error(
                    "Database dependency failed",
                    extra={
                        "event_type": "db.error",
                        "exception_type": "ConnectionError",
                        "metadata": {"peer_service": "database", "scenario": "db_connection"},
                    },
                )
                raise ConnectionError(
                    f"Unable to reach upstream database postgresql://fakeuser:FAKEPASS@db:5432/x "
                    f"password=FAKE_PASSWORD_123{marker_suffix}"
                )

            if body.scenario == "validation":
                logger.warning(
                    "Simulated validation failure for fake.customer@example.com "
                    "password=FAKE_PASSWORD_123%s",
                    marker_suffix,
                    extra={
                        "event_type": "validation_error",
                        "exception_type": "ValueError",
                        "metadata": {"scenario": "validation", "marker": body.marker},
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Simulated validation failure",
                )

            if body.scenario == "dependency_timeout":
                try:
                    raise TimeoutError(
                        f"Upstream payment gateway timed out after 3000ms "
                        f"Authorization: Bearer FAKE.JWT.TOKEN{marker_suffix}"
                    )
                except TimeoutError as exc:
                    logger.error(
                        "Dependency timeout error: %s",
                        str(exc),
                        exc_info=True,
                        extra={
                            "event_type": "dependency.timeout",
                            "metadata": {
                                "scenario": "dependency_timeout",
                                "marker": body.marker,
                                "authorization": "Bearer FAKE.JWT.TOKEN",
                                "peer_service": "payment-gateway",
                            },
                        },
                    )
                    return JSONResponse(
                        status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                        content={"detail": "Upstream dependency timed out"},
                    )

            if body.scenario == "http_500":
                raise RuntimeError(
                    f"Simulated HTTP 500 failure{marker_suffix} "
                    "password=FAKE_PASSWORD_123 "
                    "Authorization: Bearer FAKE.JWT.TOKEN "
                    "postgresql://fakeuser:FAKEPASS@db:5432/x "
                    "contact=fake.customer@example.com"
                )

            if body.scenario == "not_found":
                logger.warning(
                    "Simulated resource not found for fake.customer@example.com%s",
                    marker_suffix,
                    extra={
                        "event_type": "not_found",
                        "metadata": {"scenario": "not_found", "marker": body.marker},
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Simulated resource not found",
                )

            if body.scenario == "unauthorized":
                try:
                    _verify_demo_auth_header(request)
                except HTTPException:
                    logger.warning(
                        "Real auth check failed: Authorization: Bearer FAKE.JWT.TOKEN "
                        "password=FAKE_PASSWORD_123%s",
                        marker_suffix,
                        extra={
                            "event_type": "auth_failure",
                            "exception_type": "HTTPException",
                            "metadata": {"scenario": "unauthorized", "marker": body.marker},
                        },
                    )
                    raise

            return JSONResponse(status_code=status.HTTP_200_OK, content={"status": "ok"})

        @sim_router.post("/slow-request")
        async def simulate_slow_request(body: SimulateSlowRequestIn) -> dict[str, object]:
            await asyncio.sleep(body.delay_ms / 1000.0)
            logger.warning(
                "Slow request completed in %sms marker=%s",
                body.delay_ms,
                body.marker or "none",
                extra={
                    "event_type": "slow_request",
                    "metadata": {"delay_ms": body.delay_ms, "marker": body.marker},
                },
            )
            return {"status": "completed", "delay_ms": body.delay_ms}

        demo_app.include_router(sim_router)

    otel_active = cfg.otel_enabled if enable_otel is None else enable_otel
    tracer_provider = configure_demo_tracing(demo_app, cfg) if otel_active else None
    return demo_app


app = create_app()
