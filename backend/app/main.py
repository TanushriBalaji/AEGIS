from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.detection_routes import router as detection_router
from app.api.github_routes import router as github_router
from app.api.github_webhook_routes import router as github_webhook_router
from app.api.investigation_routes import router as investigation_router
from app.api.remediation_routes import router as remediation_router
from app.api.routes import router
from app.api.stream_routes import stream_router
from app.api.telemetry_routes import telemetry_router
from app.api.validation_routes import router as validation_router
from app.core.config import settings
from app.core.logging import configure_logging
from app.ingestion.middleware import MaxBodySizeMiddleware
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.ingestion.service import sanitize_validation_errors
from app.messaging.github_topology import GitHubTransport
from app.messaging.investigation_topology import InvestigationTransport
from app.messaging.publisher import RabbitMQTelemetryPublisher
from app.messaging.remediation_topology import RemediationTransport
from app.messaging.validation_topology import ValidationTransport
from app.streaming.incident_live import IncidentLiveStream, incident_stream_router
from app.streaming.live_subscriber import LiveTelemetrySubscriber
from app.streaming.ws_manager import WebSocketStreamManager
from app.telemetry.tracing import configure_tracing, shutdown_tracing

configure_logging(level=logging.DEBUG if settings.debug else logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.ingest_rate_limiter = TokenBucketRateLimiter(
        requests_per_minute=settings.ingest_rate_limit_per_minute
    )
    app.state.user_mutation_rate_limiter = TokenBucketRateLimiter(
        requests_per_minute=settings.detection_mutation_rate_limit_per_minute
    )
    app.state.investigation_rate_limiter = TokenBucketRateLimiter(
        requests_per_minute=settings.investigation_rate_limit_per_minute
    )
    app.state.remediation_rate_limiter = TokenBucketRateLimiter(
        requests_per_minute=settings.remediation_rate_limit_per_minute
    )
    app.state.validation_rate_limiter = TokenBucketRateLimiter(
        requests_per_minute=settings.validation_rate_limit_per_minute
    )
    app.state.publish_rate_limiter = TokenBucketRateLimiter(
        requests_per_minute=settings.publish_rate_limit_per_minute
    )
    publisher = RabbitMQTelemetryPublisher()
    investigation_transport = InvestigationTransport()
    remediation_transport = RemediationTransport()
    validation_transport = ValidationTransport()
    github_transport = GitHubTransport()
    ws_manager = WebSocketStreamManager()
    live_subscriber = LiveTelemetrySubscriber(ws_manager)
    incident_live_stream = IncidentLiveStream()

    app.state.telemetry_publisher = publisher
    app.state.investigation_transport = (
        investigation_transport if settings.app_env.lower() != "test" else None
    )
    app.state.remediation_transport = (
        remediation_transport if settings.app_env.lower() != "test" else None
    )
    app.state.validation_transport = (
        validation_transport if settings.app_env.lower() != "test" else None
    )
    app.state.github_transport = (
        github_transport if settings.app_env.lower() != "test" else None
    )
    app.state.ws_manager = ws_manager
    app.state.live_subscriber = live_subscriber
    app.state.incident_live_stream = incident_live_stream

    if settings.app_env.lower() != "test":
        try:
            await publisher.connect(timeout=5.0)
        except Exception as exc:
            logger.warning(
                "rabbitmq_startup_connect_deferred",
                extra={"error_type": type(exc).__name__},
            )
        live_subscriber.start_background()
        incident_live_stream.start_background()
    try:
        yield
    finally:
        await live_subscriber.stop()
        await incident_live_stream.stop()
        await github_transport.close()
        await validation_transport.close()
        await remediation_transport.close()
        await investigation_transport.close()
        await publisher.close()
        shutdown_tracing()


app = FastAPI(
    title=settings.app_name,
    description="Autonomous Engineering and Guarded Incident System",
    version="0.1.0",
    debug=settings.debug,
    docs_url="/docs",
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def safe_request_validation_exception_handler(
    _request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": sanitize_validation_errors(list(exc.errors()))},
    )


app.add_middleware(MaxBodySizeMiddleware, path_prefix="/api/v1/telemetry/")
app.include_router(router)
app.include_router(detection_router)
app.include_router(investigation_router)
app.include_router(remediation_router)
app.include_router(validation_router)
app.include_router(github_router)
app.include_router(github_webhook_router)
app.include_router(telemetry_router)
app.include_router(stream_router)
app.include_router(incident_stream_router)

configure_tracing(app)
