from collections.abc import Generator
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session

from app.api.telemetry_routes import get_publisher, get_rate_limiter
from app.core.config import get_settings
from app.core.logging import SecretHygieneFilter
from app.core.security import create_access_token
from app.database.connection import get_db
from app.ingestion.auth import generate_ingestion_api_key
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.main import app
from app.messaging.publisher import PublishError
from app.models.ingestion_client import IngestionClient
from app.models.user import User
from app.processing.pipeline import SanitizedEvent
from app.scripts.create_ingestion_client import _write_env_var


class FakePublisher:
    def __init__(self, *, fail_after: int | None = None, healthy: bool = True) -> None:
        self.published: list[SanitizedEvent] = []
        self.fail_after = fail_after
        self.healthy = healthy

    async def publish_event(self, event: SanitizedEvent) -> None:
        if self.fail_after is not None and len(self.published) >= self.fail_after:
            raise PublishError("Simulated broker outage")
        self.published.append(event)

    async def is_healthy(self) -> bool:
        return self.healthy

    async def close(self) -> None:
        return None


def _create_client_record(
    db: Session,
    *,
    name: str = "demo-client",
    service_name: str = "demo-app",
    is_active: bool = True,
) -> tuple[IngestionClient, str]:
    raw_key, prefix, key_hash = generate_ingestion_api_key()
    record = IngestionClient(
        name=name,
        service_name=service_name,
        key_prefix=prefix,
        key_hash=key_hash,
        is_active=is_active,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record, raw_key


def _sample_event(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service_name": "demo-app",
        "environment": "development",
        "severity": "ERROR",
        "message": "Simulated crash with password=TOP_SECRET_INGEST_VALUE",
        "metadata": {"authorization": "Bearer FAKE.SUPER.SECRET"},
    }
    payload.update(overrides)
    return payload


@pytest.fixture
def ingest_setup(
    db_session: Session,
) -> Generator[tuple[TestClient, FakePublisher, IngestionClient, str], None, None]:
    fake_pub = FakePublisher()
    limiter = TokenBucketRateLimiter(requests_per_minute=600)
    client_row, raw_key = _create_client_record(db_session)

    def override_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_publisher] = lambda: fake_pub
    app.dependency_overrides[get_rate_limiter] = lambda: limiter
    try:
        with TestClient(app) as tc:
            yield tc, fake_pub, client_row, raw_key
    finally:
        app.dependency_overrides.clear()


def test_ingest_single_and_batch_redacts_secrets_from_broker_and_logs(
    ingest_setup: tuple[TestClient, FakePublisher, IngestionClient, str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    tc, fake_pub, _, raw_key = ingest_setup
    caplog.set_level(logging.INFO)
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, SecretHygieneFilter) for f in handler.filters):
            handler.addFilter(SecretHygieneFilter())

    # Single event via X-API-Key
    resp_single = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key},
        json=_sample_event(),
    )
    assert resp_single.status_code == 202
    body = resp_single.json()
    assert body["accepted_count"] == 1
    assert len(body["event_ids"]) == 1

    # Batch via Authorization: Bearer <ingestion_key>
    resp_batch = tc.post(
        "/api/v1/telemetry/logs",
        headers={"Authorization": f"Bearer {raw_key}"},
        json={"events": [_sample_event(), _sample_event(severity="WARNING")]},
    )
    assert resp_batch.status_code == 202
    assert resp_batch.json()["accepted_count"] == 2
    assert len(fake_pub.published) == 3

    # Secrets must be absent from published payloads and captured logs
    published_dump = "\n".join(ev.model_dump_json() for ev in fake_pub.published)
    assert "TOP_SECRET_INGEST_VALUE" not in published_dump
    assert "FAKE.SUPER.SECRET" not in published_dump
    assert raw_key not in published_dump

    logs_dump = "\n".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert "TOP_SECRET_INGEST_VALUE" not in logs_dump
    assert "FAKE.SUPER.SECRET" not in logs_dump
    assert raw_key not in logs_dump


def test_ingestion_auth_failures_and_token_type_separation(
    ingest_setup: tuple[TestClient, FakePublisher, IngestionClient, str],
    db_session: Session,
) -> None:
    tc, fake_pub, client_row, raw_key = ingest_setup

    # Missing key -> 401
    assert tc.post("/api/v1/telemetry/logs", json=_sample_event()).status_code == 401

    # Wrong secret for existing prefix -> 401
    bad_key = f"aegis_ing_{client_row.key_prefix}_WrongSecretMaterial1234567890"
    assert (
        tc.post(
            "/api/v1/telemetry/logs",
            headers={"X-API-Key": bad_key},
            json=_sample_event(),
        ).status_code
        == 401
    )

    # User JWT rejected on ingestion endpoint -> 401
    user = User(email="jwtuser@example.com", hashed_password="x", role="analyst", is_active=True)
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    user_jwt = create_access_token(subject=user.id)
    assert (
        tc.post(
            "/api/v1/telemetry/logs",
            headers={"Authorization": f"Bearer {user_jwt}"},
            json=_sample_event(),
        ).status_code
        == 401
    )

    # Ingestion API key rejected on Phase 1 user endpoint -> 401
    assert (
        tc.get("/auth/me", headers={"Authorization": f"Bearer {raw_key}"}).status_code == 401
    )

    # Inactive client -> 403
    _, inactive_key = _create_client_record(
        db_session,
        name="inactive-client",
        service_name="demo-app",
        is_active=False,
    )
    assert (
        tc.post(
            "/api/v1/telemetry/logs",
            headers={"X-API-Key": inactive_key},
            json=_sample_event(),
        ).status_code
        == 403
    )
    assert len(fake_pub.published) == 0


def test_service_mismatch_returns_403_without_publishing(
    ingest_setup: tuple[TestClient, FakePublisher, IngestionClient, str],
) -> None:
    tc, fake_pub, _, raw_key = ingest_setup
    resp = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key},
        json={"events": [_sample_event(), _sample_event(service_name="other-service")]},
    )
    assert resp.status_code == 403
    assert len(fake_pub.published) == 0


def test_status_codes_400_413_chunked_415_422_no_secret_echo(
    ingest_setup: tuple[TestClient, FakePublisher, IngestionClient, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tc, _, _, raw_key = ingest_setup

    # 415 Unsupported Media Type
    resp_415 = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key, "Content-Type": "text/plain"},
        content="plain text",
    )
    assert resp_415.status_code == 415

    # 400 Malformed JSON
    resp_400 = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key, "Content-Type": "application/json"},
        content="{broken json",
    )
    assert resp_400.status_code == 400

    # 422 must NOT echo submitted secret values
    secret_marker = "SECRET_NEVER_ECHO_422_VALUE"
    resp_422 = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key},
        json=_sample_event(severity=secret_marker, message=f"password={secret_marker}"),
    )
    assert resp_422.status_code == 422
    assert secret_marker not in resp_422.text
    for err in resp_422.json()["detail"]:
        assert "input" not in err
        assert "ctx" not in err

    # Also verify Phase 1 endpoint RequestValidationError strips submitted input
    resp_reg_422 = tc.post(
        "/auth/register",
        json={"email": "bad-email", "password": "SHORT_SECRET_PW"},
    )
    assert resp_reg_422.status_code == 422
    assert "SHORT_SECRET_PW" not in resp_reg_422.text

    # 413 via Content-Length and via chunked streaming (no Content-Length)
    monkeypatch.setattr(get_settings(), "ingest_max_body_bytes", 256)
    big_body = json.dumps(_sample_event(message="A" * 500)).encode("utf-8")

    resp_413_cl = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key, "Content-Type": "application/json"},
        content=big_body,
    )
    assert resp_413_cl.status_code == 413

    def chunk_gen() -> Generator[bytes, None, None]:
        for i in range(0, len(big_body), 64):
            yield big_body[i : i + 64]

    resp_413_chunked = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key, "Content-Type": "application/json"},
        content=chunk_gen(),
    )
    assert resp_413_chunked.status_code == 413


def test_rate_limit_429_and_publisher_outage_503_and_queue_health(
    db_session: Session,
) -> None:
    _, raw_key = _create_client_record(db_session, name="rl-client", service_name="demo-app")
    fake_pub = FakePublisher(fail_after=1, healthy=False)
    tight_limiter = TokenBucketRateLimiter(requests_per_minute=2)

    def override_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_publisher] = lambda: fake_pub
    app.dependency_overrides[get_rate_limiter] = lambda: tight_limiter
    try:
        with TestClient(app) as tc:
            # Queue health 503 when unhealthy
            assert tc.get("/health/queue").status_code == 503
            fake_pub.healthy = True
            assert tc.get("/health/queue").status_code == 200

            # Partial batch failure: 1st publishes, 2nd fails -> 503 with accepted_count=1 + Retry-After
            resp_503 = tc.post(
                "/api/v1/telemetry/logs",
                headers={"X-API-Key": raw_key},
                json={"events": [_sample_event(), _sample_event()]},
            )
            assert resp_503.status_code == 503
            assert "retry-after" in resp_503.headers
            assert resp_503.json()["accepted_count"] == 1

            # 2nd request consumes 2nd token (also fails publisher -> 503)
            resp_503_2 = tc.post(
                "/api/v1/telemetry/logs",
                headers={"X-API-Key": raw_key},
                json=_sample_event(),
            )
            assert resp_503_2.status_code == 503

            # 3rd request hits rate limiter -> 429 + Retry-After
            resp_429 = tc.post(
                "/api/v1/telemetry/logs",
                headers={"X-API-Key": raw_key},
                json=_sample_event(),
            )
            assert resp_429.status_code == 429
            assert int(resp_429.headers["retry-after"]) >= 1
    finally:
        app.dependency_overrides.clear()


def test_env_var_writer_refuses_overwrite_unless_rotate(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("EXISTING=value1\n", encoding="utf-8")

    with pytest.raises(ValueError):
        _write_env_var(env_file, "EXISTING", "value2", rotate=False)

    _write_env_var(env_file, "EXISTING", "value2", rotate=True)
    _write_env_var(env_file, "NEW_VAR", "value3", rotate=False)
    lines = env_file.read_text(encoding="utf-8").splitlines()
    assert "EXISTING=value2" in lines
    assert "NEW_VAR=value3" in lines


def test_ingestion_trace_and_span_id_acceptance_and_sanitized_422(
    ingest_setup: tuple[TestClient, FakePublisher, IngestionClient, str],
) -> None:
    tc, fake_pub, _, raw_key = ingest_setup

    # Valid identifiers still succeed cleanly with whitespace trimming + lowercase normalization
    resp_ok = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key},
        json=_sample_event(
            trace_id="  ABCDEF0123456789ABCDEF0123456789 ",
            span_id=" 0123456789ABCDEF ",
        ),
    )
    assert resp_ok.status_code == 202
    assert len(fake_pub.published) == 1
    assert fake_pub.published[0].trace_id == "abcdef0123456789abcdef0123456789"
    assert fake_pub.published[0].span_id == "0123456789abcdef"

    # All-zero or malformed trace/span IDs -> 422 without echoing submitted values
    bad_trace = "0" * 32
    bad_span = "0" * 16
    resp_zero = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key},
        json=_sample_event(trace_id=bad_trace, span_id=bad_span),
    )
    assert resp_zero.status_code == 422
    assert bad_trace not in resp_zero.text
    assert bad_span not in resp_zero.text
    for err in resp_zero.json()["detail"]:
        assert "input" not in err
        assert "ctx" not in err

    malformed_trace = "NOT-HEX-TRACE-ID-99999"
    malformed_span = "NOT-HEX-SPAN-99"
    resp_bad = tc.post(
        "/api/v1/telemetry/logs",
        headers={"X-API-Key": raw_key},
        json=_sample_event(trace_id=malformed_trace, span_id=malformed_span),
    )
    assert resp_bad.status_code == 422
    assert malformed_trace not in resp_bad.text
    assert malformed_span not in resp_bad.text
