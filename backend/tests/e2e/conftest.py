from datetime import datetime, timedelta, timezone
import logging
import os

import jwt
import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.models.user import User

logger = logging.getLogger(__name__)


@pytest.fixture(scope="session", autouse=True)
def require_development_e2e_environment() -> None:
    """Fail closed unless the original runtime environment is explicitly development."""
    orig_env = os.environ.get("_AEGIS_ORIG_APP_ENV")
    if orig_env != "development":
        raise RuntimeError(
            "E2E tests must run against the development environment "
            f"(expected _AEGIS_ORIG_APP_ENV='development', got {orig_env!r})."
        )


@pytest.fixture(scope="session", autouse=True)
def disable_stray_e2e_rules_preflight(require_development_e2e_environment: None) -> None:
    """Pre-flight: disable any stray enabled e2e.* rules left by interrupted runs (disable only, never delete)."""
    db_url = os.environ.get("_AEGIS_ORIG_DATABASE_URL")
    if not db_url:
        return
    engine = create_engine(db_url, pool_pre_ping=True)
    try:
        with engine.begin() as conn:
            res = conn.execute(
                text(
                    "UPDATE detection_rules SET enabled = false "
                    "WHERE rule_id LIKE 'e2e.%' AND enabled = true "
                    "RETURNING rule_id"
                )
            )
            disabled = [row[0] for row in res.fetchall()]
        logger.info(
            "e2e_preflight_disabled_stray_rules",
            extra={"count": len(disabled), "rule_ids": disabled},
        )
    finally:
        engine.dispose()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="module")
def live_db_url() -> str:
    url = os.environ.get("_AEGIS_ORIG_DATABASE_URL")
    if not url:
        raise RuntimeError("E2E tests must run inside the backend container with live DATABASE_URL.")
    return url


@pytest.fixture(scope="module")
def live_rabbitmq_url() -> str:
    url = os.environ.get("_AEGIS_ORIG_RABBITMQ_URL")
    if not url:
        raise RuntimeError("E2E tests must run inside the backend container with live RABBITMQ_URL.")
    return url


@pytest.fixture(scope="module")
def live_demo_api_key() -> str:
    key = os.environ.get("_AEGIS_ORIG_DEMO_API_KEY")
    if not key:
        raise RuntimeError("DEMO_APP_INGEST_API_KEY must be provisioned in .env before running E2E tests.")
    return key


@pytest.fixture(scope="module")
def live_session_factory(live_db_url: str):
    engine = create_engine(live_db_url, pool_pre_ping=True)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, class_=Session)
    try:
        yield factory
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def live_user_jwt(live_session_factory: sessionmaker[Session]) -> str:
    secret = os.environ.get("_AEGIS_ORIG_JWT_SECRET_KEY")
    if not secret:
        raise RuntimeError("Live JWT_SECRET_KEY not available in backend container environment.")
    with live_session_factory() as db:
        user = db.scalar(select(User).where(User.is_active.is_(True)).order_by(User.id))
        if user is None:
            raise RuntimeError("At least one active Phase 1 user must exist in aegis_db for E2E tests.")
        user_id = user.id

    now = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": str(user_id), "iat": now, "exp": now + timedelta(minutes=15)},
        secret,
        algorithm="HS256",
    )
