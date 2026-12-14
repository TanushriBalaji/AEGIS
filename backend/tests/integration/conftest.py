from collections.abc import Generator
import os
from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker


def _resolve_test_db_url() -> str:
    explicit = os.environ.get("TEST_DATABASE_URL")
    orig_db = os.environ.get("_AEGIS_ORIG_DATABASE_URL")
    if explicit:
        url = make_url(explicit)
    elif orig_db:
        url = make_url(orig_db).set(database="aegis_test")
    else:
        raise RuntimeError(
            "Integration tests require live DATABASE_URL (run inside backend container) "
            "or TEST_DATABASE_URL."
        )

    db_name = url.database or ""
    if db_name != "aegis_test" or not db_name.endswith("_test"):
        raise RuntimeError(
            f"Refusing to run integration tests against '{db_name}'. "
            "Milestone integration tests require the exact aegis_test database."
        )
    return url.render_as_string(hide_password=False)


def _resolve_rabbitmq_url() -> str:
    url = os.environ.get("TEST_RABBITMQ_URL") or os.environ.get("_AEGIS_ORIG_RABBITMQ_URL")
    if not url:
        raise RuntimeError(
            "Integration tests require live RABBITMQ_URL (run inside backend container) "
            "or TEST_RABBITMQ_URL."
        )
    return url


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="module")
def integration_rabbitmq_url() -> str:
    return _resolve_rabbitmq_url()


@pytest.fixture(scope="module")
def integration_session_factory() -> Generator[sessionmaker[Session], None, None]:
    test_db_url = _resolve_test_db_url()
    db_name = make_url(test_db_url).database or ""
    assert db_name.endswith("_test"), f"Safety guard failed for DB {db_name}"

    # Apply Alembic migrations onto the dedicated _test database (no create_all).
    backend_dir = Path(__file__).resolve().parents[2]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    # Temporarily point settings/env for Alembic env.py to the _test DB.
    from app.core.config import get_settings

    old_db_url = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = test_db_url
    get_settings.cache_clear()
    try:
        # Update module-level settings reference if alembic env imports it.
        import app.core.config as cfg_mod

        prev_settings = cfg_mod.settings
        cfg_mod.settings = get_settings()
        try:
            command.upgrade(alembic_cfg, "head")
        finally:
            cfg_mod.settings = prev_settings
    finally:
        if old_db_url is not None:
            os.environ["DATABASE_URL"] = old_db_url
        get_settings.cache_clear()

    engine = create_engine(test_db_url, pool_pre_ping=True)
    with engine.connect() as conn:
        actual_db = conn.execute(text("SELECT current_database()")).scalar_one()
        if actual_db != "aegis_test":
            engine.dispose()
            raise RuntimeError(f"Refusing integration test connection to '{actual_db}'")
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, class_=Session)
    try:
        yield factory
    finally:
        with engine.begin() as conn:
            # The worker integration cases use unique test-prefixed services so
            # derived metrics and registry rows can be removed without touching
            # any non-test service data.
            conn.execute(text("DELETE FROM metric_exception_counts WHERE service_name LIKE 'test-integration-%'"))
            conn.execute(text("DELETE FROM metric_buckets WHERE service_name LIKE 'test-integration-%'"))
            conn.execute(text("DELETE FROM service_dependencies WHERE source_service LIKE 'test-integration-%'"))
            conn.execute(text("DELETE FROM service_dependencies WHERE target_service LIKE 'test-integration-%'"))
            conn.execute(text("DELETE FROM service_registry WHERE service_name LIKE 'test-integration-%'"))
            conn.execute(
                text(
                    "DELETE FROM incident_events WHERE incident_id IN "
                    "(SELECT id FROM incidents WHERE primary_service LIKE 'test-integration-%')"
                )
            )
            # New incident tables reference telemetry_events, so keep cleanup as a
            # test-service-scoped DELETE rather than truncating the parent table.
            # Incident/history rows remain as is_test audit records: history is
            # append-only and the integration suite must not bypass its trigger.
            conn.execute(
                text("DELETE FROM telemetry_events WHERE service_name LIKE 'test-integration-%'")
            )
        engine.dispose()
