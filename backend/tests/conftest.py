import os

# Preserve live environment URLs (e.g., inside Docker for integration/e2e tests)
# before overriding os.environ with safe dummy defaults for unit tests.
if "_AEGIS_ORIG_DATABASE_URL" not in os.environ and "DATABASE_URL" in os.environ:
    os.environ["_AEGIS_ORIG_DATABASE_URL"] = os.environ["DATABASE_URL"]
if "_AEGIS_ORIG_RABBITMQ_URL" not in os.environ and "RABBITMQ_URL" in os.environ:
    os.environ["_AEGIS_ORIG_RABBITMQ_URL"] = os.environ["RABBITMQ_URL"]
if "_AEGIS_ORIG_JWT_SECRET_KEY" not in os.environ and "JWT_SECRET_KEY" in os.environ:
    os.environ["_AEGIS_ORIG_JWT_SECRET_KEY"] = os.environ["JWT_SECRET_KEY"]
if "_AEGIS_ORIG_DEMO_API_KEY" not in os.environ and "DEMO_APP_INGEST_API_KEY" in os.environ:
    os.environ["_AEGIS_ORIG_DEMO_API_KEY"] = os.environ["DEMO_APP_INGEST_API_KEY"]
if "_AEGIS_ORIG_APP_ENV" not in os.environ and "APP_ENV" in os.environ:
    os.environ["_AEGIS_ORIG_APP_ENV"] = os.environ["APP_ENV"]
if "_AEGIS_ORIG_REMEDIATION_HANDOFF_SIGNING_KEY" not in os.environ and "REMEDIATION_HANDOFF_SIGNING_KEY" in os.environ:
    os.environ["_AEGIS_ORIG_REMEDIATION_HANDOFF_SIGNING_KEY"] = os.environ["REMEDIATION_HANDOFF_SIGNING_KEY"]

# Configure safe dummy environment variables before importing the application.
os.environ["APP_NAME"] = "AEGIS"
os.environ["APP_ENV"] = "test"
os.environ["DEBUG"] = "false"
os.environ["DATABASE_URL"] = "sqlite+pysqlite:///:memory:"
os.environ["JWT_SECRET_KEY"] = "test-only-jwt-secret-key-with-sufficient-length-32+"
os.environ["JWT_ALGORITHM"] = "HS256"
os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "30"
os.environ["RABBITMQ_USER"] = "test_mq_user"
os.environ["RABBITMQ_PASSWORD"] = "test_mq_password_placeholder"
os.environ["RABBITMQ_VHOST"] = "aegis_test"
os.environ["RABBITMQ_URL"] = "amqp://test_mq_user:test_mq_password_placeholder@localhost:5672/aegis_test"
os.environ["OTEL_ENABLED"] = "false"
os.environ["LLM_ENABLED"] = "false"
os.environ["LLM_PROVIDER"] = "none"
os.environ["LLM_MODEL"] = ""
os.environ["OPENAI_API_KEY"] = ""
os.environ["INVESTIGATION_REPO_ROOT"] = "/repos"
os.environ["QDRANT_URL"] = "http://qdrant:6333"
os.environ["REMEDIATION_HANDOFF_SIGNING_KEY"] = "test-only-remediation-handoff-signing-key-32-bytes+"

from collections.abc import Generator  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import Session, sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.database.base import Base  # noqa: E402
from app.database.connection import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import IngestionClient, TelemetryEvent, User  # noqa: E402, F401

test_engine = create_engine(
    "sqlite+pysqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(
    bind=test_engine,
    autoflush=False,
    expire_on_commit=False,
    class_=Session,
)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    Base.metadata.create_all(bind=test_engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def client(db_session: Session) -> Generator[TestClient, None, None]:
    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture(scope="session", autouse=True)
def _guard_no_sqlite_aegis_test_file() -> Generator[None, None, None]:
    """Fail loudly if any test creates a stray SQLite file at backend/aegis_test."""
    stray = Path(__file__).resolve().parents[1] / "aegis_test"
    yield
    if stray.exists():
        raise AssertionError(
            f"Stray SQLite file created at {stray}; integration tests must use "
            "tests.integration.conftest._resolve_test_db_url() against PostgreSQL aegis_test."
        )
