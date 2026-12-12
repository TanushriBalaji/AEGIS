from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect

from app.core.config import get_settings
from app.core.security import create_access_token
from app.database.connection import get_db
from app.ingestion.auth import generate_ingestion_api_key
from app.ingestion.schemas import LogEventIn
from app.main import app
from app.models.user import User
from app.processing.pipeline import process_incoming
from app.repositories.telemetry_repository import insert_event_idempotent
from app.schemas.telemetry import TelemetryEventResponse
from app.streaming.ws_manager import WebSocketStreamManager


def _create_user(db: Session, *, email: str = "analyst@example.com", is_active: bool = True) -> User:
    user = User(email=email, hashed_password="not-used-in-jwt-test", role="analyst", is_active=is_active)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _seed_event(
    db: Session,
    *,
    service_name: str = "demo-app",
    severity: str = "ERROR",
    message: str = "Something failed",
    trace_id: str | None = None,
    ts_offset_seconds: int = 0,
) -> TelemetryEventResponse:
    event = process_incoming(
        LogEventIn(
            timestamp=datetime.now(timezone.utc) + timedelta(seconds=ts_offset_seconds),
            service_name=service_name,
            environment="development",
            severity=severity,
            message=message,
            trace_id=trace_id,
            exception_type="RuntimeError",
        )
    )
    inserted, row = insert_event_idempotent(db, event)
    assert inserted is True and row is not None
    return TelemetryEventResponse.model_validate(row)


def test_history_api_auth_filters_pagination_and_single_lookup(
    client: TestClient,
    db_session: Session,
) -> None:
    active_user = _create_user(db_session, email="reader@example.com", is_active=True)
    inactive_user = _create_user(db_session, email="disabled@example.com", is_active=False)
    valid_jwt = create_access_token(subject=active_user.id)
    expired_jwt = create_access_token(subject=active_user.id, expires_delta=timedelta(seconds=-5))
    inactive_jwt = create_access_token(subject=inactive_user.id)
    raw_ingest_key, _, _ = generate_ingestion_api_key()

    # Auth failures on historical API
    assert client.get("/api/v1/telemetry/events").status_code == 401
    assert client.get("/api/v1/telemetry/events", headers={"Authorization": "Bearer bad.jwt"}).status_code == 401
    assert client.get("/api/v1/telemetry/events", headers={"Authorization": f"Bearer {expired_jwt}"}).status_code == 401
    assert client.get("/api/v1/telemetry/events", headers={"Authorization": f"Bearer {inactive_jwt}"}).status_code == 401
    assert client.get("/api/v1/telemetry/events", headers={"Authorization": f"Bearer {raw_ingest_key}"}).status_code == 401

    e1 = _seed_event(db_session, service_name="demo-app", severity="ERROR", trace_id="a" * 32, ts_offset_seconds=-30)
    e2 = _seed_event(db_session, service_name="billing-api", severity="WARNING", trace_id="b" * 32, ts_offset_seconds=-10)
    e3 = _seed_event(db_session, service_name="demo-app", severity="CRITICAL", trace_id="c" * 32, ts_offset_seconds=-5)

    auth_headers = {"Authorization": f"Bearer {valid_jwt}"}

    # Pagination cap (>200 -> 422)
    assert client.get("/api/v1/telemetry/events?limit=201", headers=auth_headers).status_code == 422

    # Ordered by timestamp desc + has_more
    page1 = client.get("/api/v1/telemetry/events?limit=2&offset=0", headers=auth_headers)
    assert page1.status_code == 200
    data1 = page1.json()
    assert [i["event_id"] for i in data1["items"]] == [str(e3.event_id), str(e2.event_id)]
    assert data1["has_more"] is True

    page2 = client.get("/api/v1/telemetry/events?limit=2&offset=2", headers=auth_headers)
    assert page2.status_code == 200
    assert [i["event_id"] for i in page2.json()["items"]] == [str(e1.event_id)]
    assert page2.json()["has_more"] is False

    # Individual filters
    by_svc = client.get("/api/v1/telemetry/events?service_name=billing-api", headers=auth_headers).json()
    assert [i["event_id"] for i in by_svc["items"]] == [str(e2.event_id)]

    by_sev = client.get("/api/v1/telemetry/events?severity=CRITICAL", headers=auth_headers).json()
    assert [i["event_id"] for i in by_sev["items"]] == [str(e3.event_id)]

    by_fp = client.get(f"/api/v1/telemetry/events?fingerprint={e1.fingerprint}", headers=auth_headers).json()
    assert str(e1.event_id) in [i["event_id"] for i in by_fp["items"]]

    by_trace = client.get(f"/api/v1/telemetry/events?trace_id={'b' * 32}", headers=auth_headers).json()
    assert [i["event_id"] for i in by_trace["items"]] == [str(e2.event_id)]

    start_iso = (e2.timestamp - timedelta(seconds=1)).isoformat()
    end_iso = (e2.timestamp + timedelta(seconds=1)).isoformat()
    by_range = client.get(
        "/api/v1/telemetry/events",
        params={"start": start_iso, "end": end_iso},
        headers=auth_headers,
    ).json()
    assert [i["event_id"] for i in by_range["items"]] == [str(e2.event_id)]

    # Invalid start > end -> 422
    assert (
        client.get(
            "/api/v1/telemetry/events",
            params={"start": end_iso, "end": start_iso},
            headers=auth_headers,
        ).status_code
        == 422
    )

    # Single event lookup (200 & 404)
    single = client.get(f"/api/v1/telemetry/events/{e1.event_id}", headers=auth_headers)
    assert single.status_code == 200
    assert single.json()["event_id"] == str(e1.event_id)
    assert client.get(f"/api/v1/telemetry/events/{uuid4()}", headers=auth_headers).status_code == 404


def test_websocket_auth_failures(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    active_user = _create_user(db_session, email="ws@example.com", is_active=True)
    inactive_user = _create_user(db_session, email="wsinactive@example.com", is_active=False)
    valid_jwt = create_access_token(subject=active_user.id)
    expired_jwt = create_access_token(subject=active_user.id, expires_delta=timedelta(seconds=-5))
    inactive_jwt = create_access_token(subject=inactive_user.id)
    raw_ingest_key, _, _ = generate_ingestion_api_key()

    # 1. Query string token rejected (1008)
    with client.websocket_connect(f"/api/v1/telemetry/stream?token={valid_jwt}") as ws:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 1008

    # 2. Disallowed Origin rejected (1008)
    with client.websocket_connect(
        "/api/v1/telemetry/stream",
        headers={"Authorization": f"Bearer {valid_jwt}", "Origin": "https://evil.example"},
    ) as ws:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 1008

    # 3. Invalid JWT, expired JWT, inactive user, ingestion key -> 1008
    for bad_tok in ["garbage.token", expired_jwt, inactive_jwt, raw_ingest_key]:
        with client.websocket_connect(
            "/api/v1/telemetry/stream",
            headers={"Authorization": f"Bearer {bad_tok}"},
        ) as ws:
            with pytest.raises(WebSocketDisconnect) as exc_info:
                ws.receive_text()
            assert exc_info.value.code == 1008

    # 4. No token sent before auth timeout -> 1008
    monkeypatch.setattr(get_settings(), "ws_auth_timeout_seconds", 1)
    with client.websocket_connect("/api/v1/telemetry/stream") as ws:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 1008


def test_websocket_multiple_clients_filters_limits_and_slow_client(
    db_session: Session,
) -> None:
    user1 = _create_user(db_session, email="u1@example.com", is_active=True)
    user2 = _create_user(db_session, email="u2@example.com", is_active=True)
    jwt1 = create_access_token(subject=user1.id)
    jwt2 = create_access_token(subject=user2.id)

    def override_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as tc:
            # Configure tight limits (max 2 total, queue size 2) for deterministic testing
            manager = WebSocketStreamManager(
                max_connections=2,
                max_connections_per_user=2,
                client_queue_size=2,
            )
            app.state.ws_manager = manager

            with tc.websocket_connect(
                "/api/v1/telemetry/stream",
                headers={"Authorization": f"Bearer {jwt1}", "Origin": "http://localhost:3000"},
            ) as ws1:
                assert ws1.receive_json()["type"] == "auth_ok"

                # Second client uses first-message auth + sets a severity filter
                with tc.websocket_connect("/api/v1/telemetry/stream") as ws2:
                    ws2.send_json({"type": "auth", "token": jwt2})
                    assert ws2.receive_json()["type"] == "auth_ok"
                    ws2.send_json({"type": "filter", "service_name": "demo-app", "min_severity": "ERROR"})
                    assert ws2.receive_json()["type"] == "filter_ok"

                    # Third connection exceeds global limit (2) -> rejected with 1008
                    with tc.websocket_connect(
                        "/api/v1/telemetry/stream",
                        headers={"Authorization": f"Bearer {jwt1}"},
                    ) as ws3:
                        with pytest.raises(WebSocketDisconnect) as exc_info:
                            ws3.receive_text()
                        assert exc_info.value.code == 1008

                    # Broadcast a WARNING event: ws1 gets it, ws2 filters it out
                    warn_ev = _seed_event(db_session, service_name="demo-app", severity="WARNING")
                    err_ev = _seed_event(db_session, service_name="demo-app", severity="ERROR")

                    assert tc.portal is not None
                    tc.portal.call(manager.broadcast_event, warn_ev.model_dump(mode="json"))
                    tc.portal.call(manager.broadcast_event, err_ev.model_dump(mode="json"))

                    frame_ws1_a = ws1.receive_json()
                    frame_ws1_b = ws1.receive_json()
                    assert frame_ws1_a["event"]["event_id"] == str(warn_ev.event_id)
                    assert frame_ws1_b["event"]["event_id"] == str(err_ev.event_id)

                    frame_ws2 = ws2.receive_json()
                    assert frame_ws2["event"]["event_id"] == str(err_ev.event_id)
    finally:
        app.dependency_overrides.clear()


@pytest.mark.anyio
async def test_ws_manager_disconnects_slow_client_without_blocking_fast_client() -> None:
    manager = WebSocketStreamManager(max_connections=5, max_connections_per_user=5, client_queue_size=1)

    class DummySocket:
        pass

    slow_client = await manager.register(1, DummySocket())  # type: ignore[arg-type]
    fast_client = await manager.register(2, DummySocket())  # type: ignore[arg-type]
    assert slow_client is not None and fast_client is not None

    # Fill slow_client queue to capacity (1), drain fast_client
    await manager.broadcast_event({"service_name": "demo-app", "severity": "ERROR", "id": 1})
    _ = fast_client.queue.get_nowait()

    # Second broadcast overflows slow_client -> slow_client flagged & unregistered, fast_client still receives
    delivered = await manager.broadcast_event({"service_name": "demo-app", "severity": "ERROR", "id": 2})
    assert delivered == 1
    assert slow_client.slow_disconnect_event.is_set() is True
    assert manager.active_connections == 1
    assert not fast_client.queue.empty()
