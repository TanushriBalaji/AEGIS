from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect

from app.core.security import create_access_token
from app.ingestion.auth import generate_ingestion_api_key
from app.main import app
from app.models.detection import (
    CriticalityTier,
    DetectionRule,
    DetectionRuleVersion,
    DetectorType,
    Incident,
    IncidentEvent,
    IncidentLink,
    IncidentSeverity,
    IncidentStatus,
    CorrelationConfidence,
    ServiceRegistry,
)
from app.models.telemetry_event import TelemetryEvent
from app.models.user import User
from app.streaming.incident_live import IncidentLiveStream, IncidentStreamManager


def _user(db: Session, *, role: str = "analyst", active: bool = True, email: str | None = None) -> User:
    user = User(
        email=email or f"{role}-{uuid4().hex[:10]}@example.test",
        hashed_password="not-used-in-api-tests",
        role=role,
        is_active=active,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=user.id)}"}


def _seed_incident(
    db: Session,
    *,
    service: str = "demo-app",
    status: IncidentStatus = IncidentStatus.DETECTED,
    is_test: bool = False,
) -> Incident:
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == "test.api.rule"))
    if rule is None:
        rule = DetectionRule(
            rule_id="test.api.rule",
            name="Test API rule",
            description="Test fixture",
            detector_type=DetectorType.ERROR_RATE_SPIKE,
            enabled=True,
            applicable_services=["*"],
            window_minutes=1,
            params={"threshold": 0.1},
            severity_mapping={},
            cooldown_seconds=1,
            recovery_params={},
            version=1,
        )
        db.add(rule)
        db.flush()
    now = datetime.now(timezone.utc)
    incident = Incident(
        incident_key=uuid4().hex + uuid4().hex,
        rule_id=rule.rule_id,
        primary_service=service,
        scope="*",
        title=f"Failure on {service}",
        description="Test incident",
        detection_source="unit_test",
        affected_services=[service],
        evidence={"request_count": 12, "message": "never return raw log text"},
        status=status,
        severity=IncidentSeverity.SEV_3,
        severity_reason={"reason_factors": ["unit_test"]},
        is_test=is_test,
        event_count=0,
        occurrence_count=1,
        first_seen_at=now,
        last_seen_at=now,
        detected_at=now,
        resolved_at=now if status is IncidentStatus.RESOLVED else None,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def test_incident_read_rbac_filters_pagination_and_static_statistics(
    client: TestClient, db_session: Session
) -> None:
    analyst = _user(db_session)
    inactive = _user(db_session, role="analyst", active=False)
    incident = _seed_incident(db_session)
    _seed_incident(db_session, service="test-hidden", is_test=True)
    headers = _auth(analyst)
    _, _, ingestion_key = generate_ingestion_api_key()

    assert client.get("/api/v1/incidents").status_code == 401
    assert client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {ingestion_key}"}).status_code == 401
    assert client.get("/api/v1/incidents", headers=_auth(inactive)).status_code == 401
    assert client.get("/api/v1/incidents", headers=headers).json()["total"] == 1
    assert client.get("/api/v1/incidents?include_test=true", headers=headers).json()["total"] == 2
    assert client.get(f"/api/v1/incidents/{incident.id}", headers=headers).json()["id"] == incident.id
    assert client.get("/api/v1/incidents/statistics", headers=headers).status_code == 200
    assert client.get("/api/v1/incidents?page_size=201", headers=headers).status_code == 422
    assert client.get("/api/v1/incidents?sort_by=__dict__", headers=headers).status_code == 422
    filtered = client.get("/api/v1/incidents?service=demo-app&severity=SEV-3&status=DETECTED", headers=headers)
    assert filtered.status_code == 200 and filtered.json()["total"] == 1


def test_incident_mutation_rbac_transitions_audit_and_severity_reason(
    client: TestClient, db_session: Session
) -> None:
    analyst = _user(db_session, role="analyst")
    admin = _user(db_session, role="admin")
    resolved = _seed_incident(db_session, service="resolved-svc", status=IncidentStatus.RESOLVED)
    active = _seed_incident(db_session, service="active-svc")
    telemetry = TelemetryEvent(
        event_id=uuid4(), timestamp=datetime.now(timezone.utc), service_name="active-svc",
        environment="test", severity="ERROR", message="contact api-user@example.com failed",
        event_type="http.request", fingerprint="b" * 64, redaction_applied=False,
    )
    db_session.add(telemetry)
    db_session.flush()
    db_session.add(IncidentEvent(incident_id=active.id, event_id=telemetry.event_id))
    db_session.add(IncidentLink(
        incident_id=active.id,
        related_incident_id=resolved.id,
        confidence=CorrelationConfidence.STRONG,
        method="shared_trace",
        evidence={"trace_id": "f" * 32},
    ))
    db_session.commit()

    assert client.post(f"/api/v1/incidents/{active.id}/severity", headers=_auth(analyst), json={"severity": "SEV-2", "reason": "analyst cannot override"}).status_code == 403
    assert client.post(f"/api/v1/incidents/{active.id}/close", headers=_auth(analyst), json={"reason": "analyst cannot close"}).status_code == 403
    invalid = client.post(f"/api/v1/incidents/{resolved.id}/acknowledge", headers=_auth(analyst), json={})
    assert invalid.status_code == 409
    acknowledged = client.post(f"/api/v1/incidents/{active.id}/acknowledge", headers=_auth(analyst), json={})
    assert acknowledged.status_code == 200 and acknowledged.json()["status"] == "ACKNOWLEDGED"
    assigned = client.post(
        f"/api/v1/incidents/{active.id}/assign",
        headers=_auth(analyst),
        json={"assignee_id": analyst.id, "reason": "on-call accepted"},
    )
    assert assigned.status_code == 200 and assigned.json()["assignee_id"] == analyst.id

    changed = client.post(
        f"/api/v1/incidents/{active.id}/severity",
        headers=_auth(admin),
        json={"severity": "SEV-2", "reason": "reviewed service impact"},
    )
    assert changed.status_code == 200 and changed.json()["severity"] == "SEV-2"
    history = client.get(f"/api/v1/incidents/{active.id}/timeline", headers=_auth(admin)).json()["items"]
    assert any(row["action"] == "severity_changed" and row["reason"] == "reviewed service impact" for row in history)
    event_page = client.get(f"/api/v1/incidents/{active.id}/events", headers=_auth(analyst)).json()
    assert event_page["total"] == 1
    assert "api-user@example.com" not in event_page["items"][0]["excerpt"]
    related = client.get(f"/api/v1/incidents/{active.id}/related", headers=_auth(analyst)).json()
    assert related["total"] == 1
    closed = client.post(f"/api/v1/incidents/{resolved.id}/close", headers=_auth(admin), json={"reason": "verified complete"})
    assert closed.status_code == 200 and closed.json()["status"] == "CLOSED"


def test_service_rules_rbac_health_and_immutable_rule_versions(
    client: TestClient, db_session: Session
) -> None:
    analyst = _user(db_session, role="analyst")
    admin = _user(db_session, role="admin")
    now = datetime.now(timezone.utc)
    service = ServiceRegistry(
        service_name="api-service",
        criticality_tier=CriticalityTier.MEDIUM,
        expects_heartbeat=True,
        heartbeat_interval_seconds=30,
        first_seen_at=now,
        last_seen_at=now,
        is_test=False,
    )
    db_session.add(service)
    db_session.add(TelemetryEvent(
        event_id=uuid4(), timestamp=now, service_name="api-service", environment="test",
        severity="INFO", message="heartbeat", event_type="service.heartbeat", fingerprint="a" * 64,
        redaction_applied=True,
    ))
    db_session.commit()

    assert client.get("/api/v1/services", headers=_auth(analyst)).status_code == 200
    assert client.get("/api/v1/services/dependencies", headers=_auth(analyst)).status_code == 200
    assert client.get("/api/v1/services/api-service/health", headers=_auth(analyst)).json()["health"] == "healthy"
    assert client.get("/api/v1/services?page_size=201", headers=_auth(analyst)).status_code == 422
    db_session.query(TelemetryEvent).filter(TelemetryEvent.service_name == "api-service").update(
        {TelemetryEvent.timestamp: now - timedelta(minutes=10)}
    )
    db_session.commit()
    assert client.get("/api/v1/services/api-service/health", headers=_auth(analyst)).json()["health"] == "unknown"
    assert client.patch("/api/v1/services/api-service/tier", headers=_auth(analyst), json={"criticality_tier": "high"}).status_code == 403
    patched_service = client.patch("/api/v1/services/api-service/tier", headers=_auth(admin), json={"criticality_tier": "high"})
    assert patched_service.status_code == 200 and patched_service.json()["criticality_tier"] == "high"

    body = {
        "rule_id": "api.created.rule",
        "name": "API-created rule",
        "detector_type": "error_rate_spike",
        "window_minutes": 2,
        "params": {"threshold": 0.2, "min_requests": 10},
    }
    assert client.post("/api/v1/detection/rules", headers=_auth(analyst), json=body).status_code == 403
    invalid_rule = client.post("/api/v1/detection/rules", headers=_auth(admin), json={**body, "params": {"python": "arbitrary expression"}})
    assert invalid_rule.status_code == 422
    assert "arbitrary expression" not in invalid_rule.text
    assert client.post("/api/v1/detection/rules", headers=_auth(admin), json={**body, "params": {"stale_multiplier": 4}}).status_code == 422
    created = client.post("/api/v1/detection/rules", headers=_auth(admin), json=body)
    assert created.status_code == 201 and created.json()["version"] == 1
    assert client.patch("/api/v1/detection/rules/api.created.rule", headers=_auth(analyst), json={"enabled": False}).status_code == 403
    edited = client.patch("/api/v1/detection/rules/api.created.rule", headers=_auth(admin), json={"enabled": False})
    assert edited.status_code == 200 and edited.json()["version"] == 2
    versions = db_session.scalars(select(DetectionRuleVersion).where(DetectionRuleVersion.rule_id == "api.created.rule")).all()
    assert [version.version for version in versions] == [1, 2]
    assert client.get("/api/v1/detection/status", headers=_auth(analyst)).status_code == 200


def test_mutating_endpoints_apply_user_rate_limit(client: TestClient, db_session: Session) -> None:
    from app.ingestion.rate_limit import TokenBucketRateLimiter

    class DenyLimiter(TokenBucketRateLimiter):
        def allow(self, _key: str) -> tuple[bool, int]:
            return False, 19

    analyst = _user(db_session)
    incident = _seed_incident(db_session)
    client.app.state.user_mutation_rate_limiter = DenyLimiter(requests_per_minute=1)
    response = client.post(f"/api/v1/incidents/{incident.id}/acknowledge", headers=_auth(analyst), json={})
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "19"


@pytest.mark.anyio
async def test_incident_live_subscriber_sanitizes_and_fans_out() -> None:
    class Socket:
        async def close(self, **_kwargs: Any) -> None:
            return None

    manager = IncidentStreamManager(max_connections=4, max_connections_per_user=2, client_queue_size=2)
    client = await manager.register(7, Socket(), service_filter="demo-app", min_severity_rank=4)  # type: ignore[arg-type]
    assert client is not None

    class Message:
        body = json.dumps({
            "incident_id": 7, "incident_key": "a" * 64, "service": "demo-app",
            "status": "DETECTED", "severity": "SEV-2", "action": "created",
            "message": "must not pass through",
        }).encode()
        acked = False

        async def ack(self) -> None:
            self.acked = True

    stream = IncidentLiveStream(manager=manager, url="amqp://unit.test")
    message = Message()
    await stream._on_message(message)
    frame = json.loads(client.queue.get_nowait())
    assert message.acked is True
    assert frame["type"] == "incident_event"
    assert frame["event"]["incident_id"] == 7
    assert "message" not in frame["event"]


@pytest.mark.anyio
async def test_incident_manager_enforces_limits_filters_and_drops_slow_clients() -> None:
    class Socket:
        async def close(self, **_kwargs: Any) -> None:
            return None

    manager = IncidentStreamManager(max_connections=1, max_connections_per_user=1, client_queue_size=1)
    slow = await manager.register(9, Socket(), service_filter="demo-app", min_severity_rank=2)  # type: ignore[arg-type]
    assert slow is not None
    assert await manager.register(10, Socket()) is None
    event = {"incident_id": 1, "service": "demo-app", "status": "DETECTED", "severity": "SEV-4", "action": "created"}
    assert await manager.broadcast_incident(event) == 1
    assert await manager.broadcast_incident({**event, "incident_id": 2}) == 0
    assert slow.slow_disconnect_event.is_set()
    assert manager.active_connections == 0


def test_incident_websocket_header_first_message_and_query_token_rejection(
    client: TestClient, db_session: Session
) -> None:
    analyst = _user(db_session, role="analyst")
    token = create_access_token(subject=analyst.id)
    client.app.state.incident_live_stream = IncidentLiveStream(
        manager=IncidentStreamManager(max_connections=2, max_connections_per_user=1, client_queue_size=2),
        url="amqp://unit.test",
    )

    with client.websocket_connect("/api/v1/incidents/stream", headers={"Authorization": f"Bearer {token}"}) as ws:
        assert ws.receive_json()["type"] == "auth_ok"
    with client.websocket_connect("/api/v1/incidents/stream") as ws:
        ws.send_json({"type": "auth", "token": token})
        assert ws.receive_json()["type"] == "auth_ok"
    with client.websocket_connect(f"/api/v1/incidents/stream?token={token}") as ws:
        with pytest.raises(WebSocketDisconnect) as denied:
            ws.receive_text()
    assert denied.value.code == 1008

    inactive = _user(db_session, role="analyst", active=False)
    with client.websocket_connect("/api/v1/incidents/stream", headers=_auth(inactive)) as ws:
        with pytest.raises(WebSocketDisconnect) as inactive_denied:
            ws.receive_text()
    assert inactive_denied.value.code == 1008
    _, _, ingestion_key = generate_ingestion_api_key()
    with client.websocket_connect(
        "/api/v1/incidents/stream", headers={"Authorization": f"Bearer {ingestion_key}"}
    ) as ws:
        with pytest.raises(WebSocketDisconnect) as key_denied:
            ws.receive_text()
    assert key_denied.value.code == 1008

    with client.websocket_connect(f"/api/v1/incidents/stream?access_token={token}") as ws:
        with pytest.raises(WebSocketDisconnect) as access_token_denied:
            ws.receive_text()
    assert access_token_denied.value.code == 1008

    with client.websocket_connect(
        "/api/v1/incidents/stream",
        headers={"Authorization": f"Bearer {token}", "Origin": "https://evil.example.com"},
    ) as ws:
        with pytest.raises(WebSocketDisconnect) as origin_denied:
            ws.receive_text()
    assert origin_denied.value.code == 1008

    with client.websocket_connect(
        "/api/v1/incidents/stream?min_severity=NOT_A_SEVERITY",
        headers={"Authorization": f"Bearer {token}"},
    ) as ws:
        with pytest.raises(WebSocketDisconnect) as bad_sev_denied:
            ws.receive_text()
    assert bad_sev_denied.value.code == 1008

    with client.websocket_connect("/api/v1/incidents/stream", headers=_auth(analyst)) as ws1:
        assert ws1.receive_json()["type"] == "auth_ok"
        ws1.send_json({"type": "ping"})
        assert ws1.receive_json()["type"] == "pong"
        with client.websocket_connect("/api/v1/incidents/stream", headers=_auth(analyst)) as ws2:
            with pytest.raises(WebSocketDisconnect) as limit_denied:
                ws2.receive_text()
        assert limit_denied.value.code == 1008


def test_every_endpoint_rejects_missing_token_ingestion_key_and_inactive_user(
    client: TestClient, db_session: Session
) -> None:
    inactive = _user(db_session, role="admin", active=False)
    incident = _seed_incident(db_session, service="rbac-svc")
    now = datetime.now(timezone.utc)
    db_session.add(
        ServiceRegistry(
            service_name="rbac-svc",
            criticality_tier=CriticalityTier.MEDIUM,
            expects_heartbeat=False,
            heartbeat_interval_seconds=30,
            first_seen_at=now,
            last_seen_at=now,
            is_test=False,
        )
    )
    db_session.commit()
    _, _, ingestion_key = generate_ingestion_api_key()
    rule_payload = {
        "rule_id": "rbac.matrix.rule",
        "name": "RBAC matrix rule",
        "detector_type": "error_rate_spike",
        "window_minutes": 5,
        "params": {"threshold": 0.1, "min_requests": 10},
    }

    endpoints: list[tuple[str, str, dict[str, Any] | None]] = [
        ("GET", "/api/v1/incidents", None),
        ("GET", "/api/v1/incidents/statistics", None),
        ("GET", f"/api/v1/incidents/{incident.id}", None),
        ("GET", f"/api/v1/incidents/{incident.id}/events", None),
        ("GET", f"/api/v1/incidents/{incident.id}/timeline", None),
        ("GET", f"/api/v1/incidents/{incident.id}/related", None),
        ("POST", f"/api/v1/incidents/{incident.id}/acknowledge", {}),
        ("POST", f"/api/v1/incidents/{incident.id}/assign", {"assignee_id": inactive.id}),
        ("POST", f"/api/v1/incidents/{incident.id}/resolve", {}),
        ("POST", f"/api/v1/incidents/{incident.id}/close", {"reason": "closing"}),
        ("POST", f"/api/v1/incidents/{incident.id}/severity", {"severity": "SEV-2", "reason": "override"}),
        ("GET", "/api/v1/services", None),
        ("GET", "/api/v1/services/dependencies", None),
        ("GET", "/api/v1/services/rbac-svc/health", None),
        ("PATCH", "/api/v1/services/rbac-svc/tier", {"criticality_tier": "high"}),
        ("GET", "/api/v1/detection/status", None),
        ("GET", "/api/v1/detection/rules", None),
        ("POST", "/api/v1/detection/rules", rule_payload),
        ("PATCH", "/api/v1/detection/rules/test.api.rule", {"enabled": False}),
    ]

    for method, path, payload in endpoints:
        no_auth = client.request(method, path, json=payload)
        assert no_auth.status_code == 401, f"expected 401 without token on {method} {path}"
        ingest_resp = client.request(
            method, path, headers={"Authorization": f"Bearer {ingestion_key}"}, json=payload
        )
        assert ingest_resp.status_code == 401, f"expected 401 for ingestion key on {method} {path}"
        inactive_resp = client.request(method, path, headers=_auth(inactive), json=payload)
        assert inactive_resp.status_code == 401, f"expected 401 for inactive user on {method} {path}"


def test_admin_only_endpoints_return_403_for_analyst_and_edge_cases(
    client: TestClient, db_session: Session
) -> None:
    analyst = _user(db_session, role="analyst")
    admin = _user(db_session, role="admin")
    incident = _seed_incident(db_session, service="demo-app")
    _seed_incident(db_session, service="demo-app-2")
    now = datetime.now(timezone.utc)
    db_session.add(
        ServiceRegistry(
            service_name="demo-app",
            criticality_tier=CriticalityTier.MEDIUM,
            expects_heartbeat=False,
            heartbeat_interval_seconds=30,
            first_seen_at=now,
            last_seen_at=now,
            is_test=False,
        )
    )
    db_session.commit()

    # Exact service filter should not match demo-app-2 when querying demo-app.
    filtered = client.get("/api/v1/incidents?service=demo-app", headers=_auth(analyst))
    assert filtered.status_code == 200
    assert [item["primary_service"] for item in filtered.json()["items"]] == ["demo-app"]

    # Analyst can resolve with empty body; admin-only close requires a non-blank reason.
    resolved = client.post(f"/api/v1/incidents/{incident.id}/resolve", headers=_auth(analyst))
    assert resolved.status_code == 200 and resolved.json()["status"] == "RESOLVED"
    assert client.post(f"/api/v1/incidents/{incident.id}/close", headers=_auth(admin), json={}).status_code == 422
    assert client.post(
        f"/api/v1/incidents/{incident.id}/severity", headers=_auth(admin), json={"severity": "SEV-2"}
    ).status_code == 422

    # All 5 admin-only endpoints return 403 for analysts.
    admin_only: list[tuple[str, str, dict[str, Any]]] = [
        ("POST", f"/api/v1/incidents/{incident.id}/close", {"reason": "done"}),
        ("POST", f"/api/v1/incidents/{incident.id}/severity", {"severity": "SEV-2", "reason": "bump"}),
        ("PATCH", "/api/v1/services/demo-app/tier", {"criticality_tier": "critical"}),
        (
            "POST",
            "/api/v1/detection/rules",
            {
                "rule_id": "admin.only.rule",
                "name": "Admin only rule",
                "detector_type": "error_rate_spike",
                "window_minutes": 5,
                "params": {"threshold": 0.1, "min_requests": 10},
            },
        ),
        ("PATCH", "/api/v1/detection/rules/test.api.rule", {"enabled": False}),
    ]
    for method, path, payload in admin_only:
        resp = client.request(method, path, headers=_auth(analyst), json=payload)
        assert resp.status_code == 403, f"expected 403 for analyst on {method} {path}"

    # Duplicate rule creation returns 409.
    dup = client.post(
        "/api/v1/detection/rules",
        headers=_auth(admin),
        json={
            "rule_id": "test.api.rule",
            "name": "Duplicate rule",
            "detector_type": "error_rate_spike",
            "window_minutes": 5,
            "params": {"threshold": 0.1, "min_requests": 10},
        },
    )
    assert dup.status_code == 409


def test_rule_window_minutes_enforces_1_to_60_bounds(
    client: TestClient, db_session: Session
) -> None:
    admin = _user(db_session, role="admin")
    headers = _auth(admin)

    for bad_window in (0, 61, 120):
        resp = client.post(
            "/api/v1/detection/rules",
            headers=headers,
            json={
                "rule_id": f"bounds.bad.{bad_window}",
                "name": "Invalid window rule",
                "detector_type": "http_5xx_spike",
                "window_minutes": bad_window,
                "params": {"threshold": 0.05, "min_requests": 20},
            },
        )
        assert resp.status_code == 422, f"POST should reject window_minutes={bad_window}"

    created = client.post(
        "/api/v1/detection/rules",
        headers=headers,
        json={
            "rule_id": "bounds.valid.rule",
            "name": "Valid window rule",
            "detector_type": "http_5xx_spike",
            "window_minutes": 1,
            "params": {"threshold": 0.05, "min_requests": 20},
        },
    )
    assert created.status_code == 201
    assert created.json()["window_minutes"] == 1

    for bad_window in (0, 61, 1440):
        patch_bad = client.patch(
            "/api/v1/detection/rules/bounds.valid.rule",
            headers=headers,
            json={"window_minutes": bad_window},
        )
        assert patch_bad.status_code == 422, f"PATCH should reject window_minutes={bad_window}"

    patch_ok = client.patch(
        "/api/v1/detection/rules/bounds.valid.rule",
        headers=headers,
        json={"window_minutes": 60},
    )
    assert patch_ok.status_code == 200
    assert patch_ok.json()["window_minutes"] == 60


