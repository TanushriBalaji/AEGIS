"""Milestone 8 API tests: parametrized RBAC matrix, rate limits, daily cap, 409, cancel, feedback, handoff, repo allowlist."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session

from app.core.security import create_access_token, hash_password
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.models.detection import (
    DetectionRule,
    DetectorType,
    Incident,
    IncidentSeverity,
    IncidentStatus,
)
from app.models.investigation import (
    Investigation,
    InvestigationConfidence,
    InvestigationEvidence,
    InvestigationEvidenceType,
    InvestigationFeedback,
    InvestigationHypothesis,
    InvestigationStatus,
    Repository,
    RepositoryIndexRun,
    RepositoryIndexStatus,
)
from app.models.user import User


def _create_user(db: Session, *, email: str, role: str, is_active: bool = True) -> tuple[User, dict[str, str]]:
    user = User(
        email=email,
        hashed_password=hash_password("StrongPass!12345"),
        role=role,
        is_active=is_active,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    token = create_access_token(subject=str(user.id))
    return user, {"Authorization": f"Bearer {token}"}


def _seed_incident(db: Session) -> tuple[Incident, DetectionRule]:
    now = datetime(2026, 12, 17, 16, 0, tzinfo=timezone.utc)
    rule_id = f"test.api.rule.{uuid4().hex[:6]}"
    rule = DetectionRule(
        rule_id=rule_id,
        name="API Test Rule",
        detector_type=DetectorType.EXCEPTION_FREQUENCY,
        window_minutes=5,
        params={"threshold": 5},
        severity_mapping={"default": "SEV-2"},
        recovery_params={"streak": 2},
    )
    db.add(rule)
    inc = Incident(
        incident_key=hashlib.sha256(f"api-inc-{uuid4().hex}".encode()).hexdigest(),
        rule_id=rule_id,
        primary_service="demo-shop",
        title="API test incident",
        description="Test incident for M8 API verification",
        detection_source="detector.exception_frequency",
        affected_services=["demo-shop"],
        status=IncidentStatus.DETECTED,
        severity=IncidentSeverity.SEV_2,
        is_test=True,
        detected_at=now,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    db.refresh(rule)
    return inc, rule


def _seed_completed_investigation(
    db: Session,
    *,
    incident: Incident,
    triggered_by: int,
    repo: Repository | None = None,
) -> tuple[Investigation, InvestigationHypothesis]:
    inv = Investigation(
        incident_id=incident.id,
        repository_id=repo.id if repo else None,
        status=InvestigationStatus.COMPLETED,
        completed_without_llm=True,
        triggered_by=triggered_by,
        confidence=InvestigationConfidence.MEDIUM,
        summary="Deterministic root cause summary\x00\x07",
        report={"unknowns": ["DB pool state"], "security_notes": ["No tools used"]},
        is_test=True,
    )
    db.add(inv)
    db.flush()

    ev = InvestigationEvidence(
        investigation_id=inv.id,
        evidence_id="EVID-001",
        evidence_type=InvestigationEvidenceType.SOURCE_CODE,
        source_reference="code_chunk:abc",
        repository_id=repo.id if repo else None,
        file_path="app/pricing.py",
        start_line=27,
        end_line=35,
        relevance_score=0.9,
        provenance_hash="a" * 64,
        explanation="Mapped function calculate_order_discount",
        evidence_metadata={
            "symbol_name": "calculate_order_discount",
            "commit_hash": "b764118" + "0" * 33,
            "excerpt": "def calculate_order_discount():\x00 " + ("z" * 1000),
        },
    )
    db.add(ev)

    hyp = InvestigationHypothesis(
        investigation_id=inv.id,
        rank=1,
        title="Null customer dereference",
        summary="customer is None in calculate_order_discount",
        confidence=InvestigationConfidence.MEDIUM,
        confidence_score=0.68,
        confidence_breakdown={"independent_evidence_types": 0.2},
        supporting_evidence_ids=["EVID-001"],
        contradicting_evidence_ids=[],
        code_references=[
            {
                "path": "app/pricing.py",
                "start_line": 27,
                "end_line": 35,
                "symbol_name": "calculate_order_discount",
                "commit_hash": "b764118" + "0" * 33,
            }
        ],
        commit_hashes=["b764118" + "0" * 33],
        recommended_actions=["Check customer is None"],
        recommended_tests=["Add guest checkout unit test"],
    )
    db.add(hyp)
    db.commit()
    db.refresh(inv)
    db.refresh(hyp)
    return inv, hyp


# --- Parametrized RBAC Matrix: 14 endpoints x 5 roles = 70 explicit test cases ---

_RBAC_ENDPOINTS = [
    ("POST", "/api/v1/incidents/{inc_id}/investigate", {"trigger_reason": "manual"}, 202, 202),
    ("GET", "/api/v1/investigations", None, 200, 200),
    ("GET", "/api/v1/investigations/{inv_id}", None, 200, 200),
    ("GET", "/api/v1/investigations/{inv_id}/hypotheses", None, 200, 200),
    ("GET", "/api/v1/investigations/{inv_id}/evidence", None, 200, 200),
    ("GET", "/api/v1/investigations/{inv_id}/report", None, 200, 200),
    ("GET", "/api/v1/investigations/{inv_id}/handoff", None, 200, 200),
    ("POST", "/api/v1/investigations/{inv_id}/feedback", {"feedback_type": "USEFUL"}, 201, 201),
    ("POST", "/api/v1/investigations/{inv_id}/cancel", None, 200, 200),
    ("GET", "/api/v1/repositories", None, 200, 200),
    ("POST", "/api/v1/repositories", {"name": "demo-shop"}, 403, 201),
    ("GET", "/api/v1/repositories/{repo_id}", None, 200, 200),
    ("POST", "/api/v1/repositories/{repo_id}/index", None, 403, 202),
    ("GET", "/api/v1/repositories/{repo_id}/index-status", None, 200, 200),
]

_RBAC_CASES = [
    pytest.param(
        method,
        path_tpl,
        payload,
        role_kind,
        (
            401
            if role_kind in {"no_token", "inactive", "ingestion_key"}
            else (analyst_code if role_kind == "analyst" else admin_code)
        ),
        id=f"{method}_{path_tpl.replace('/', '_').strip('_')}__{role_kind}",
    )
    for method, path_tpl, payload, analyst_code, admin_code in _RBAC_ENDPOINTS
    for role_kind in ("no_token", "analyst", "admin", "inactive", "ingestion_key")
]


@pytest.mark.parametrize("method,path_tpl,payload,role_kind,expected_status", _RBAC_CASES)
def test_rbac_matrix_endpoint_and_role(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    path_tpl: str,
    payload: dict | None,
    role_kind: str,
    expected_status: int,
) -> None:
    analyst, analyst_hdr = _create_user(db_session, email=f"an-{uuid4().hex[:6]}@aegis.test", role="analyst")
    admin, admin_hdr = _create_user(db_session, email=f"ad-{uuid4().hex[:6]}@aegis.test", role="admin")
    _, inactive_hdr = _create_user(
        db_session, email=f"in-{uuid4().hex[:6]}@aegis.test", role="admin", is_active=False
    )
    headers_map = {
        "no_token": {},
        "analyst": analyst_hdr,
        "admin": admin_hdr,
        "inactive": inactive_hdr,
        "ingestion_key": {"X-API-Key": "aegis_fake_ingestion_key_for_rbac_test"},
    }

    incident, _ = _seed_incident(db_session)
    # Use a distinct repo name if testing POST /repositories so admin gets 201 (not 409).
    seed_repo_name = "seeded-shop" if (method == "POST" and path_tpl == "/api/v1/repositories") else "demo-shop"
    repo = Repository(
        name=seed_repo_name,
        indexed_commit="e0ba96c" + "0" * 33,
        index_status=RepositoryIndexStatus.READY,
        created_by=admin.id,
    )
    db_session.add(repo)
    db_session.commit()
    db_session.refresh(repo)

    # Seed investigation owned by analyst so analyst cancel succeeds on own investigation.
    inv, _ = _seed_completed_investigation(db_session, incident=incident, triggered_by=analyst.id, repo=repo)

    # Avoid real background indexing DB touch during RBAC matrix check.
    monkeypatch.setattr("app.api.investigation_routes._run_repository_index_task", lambda *_a, **_kw: None)
    if method == "POST" and path_tpl == "/api/v1/repositories/{repo_id}/index":
        monkeypatch.setattr(
            "app.api.investigation_routes.LocalGitProvider.get_head_commit",
            lambda _self, _name: "e0ba96c" + "0" * 33,
        )
    if method == "POST" and path_tpl == "/api/v1/repositories" and role_kind == "admin":
        monkeypatch.setattr(
            "app.api.investigation_routes.LocalGitProvider.resolve_repo_path",
            lambda _self, _name: Path("/repos/demo-shop"),
        )

    path = path_tpl.format(inc_id=incident.id, inv_id=inv.id, repo_id=repo.id)
    resp = client.request(method, path, json=payload, headers=headers_map[role_kind])
    assert resp.status_code == expected_status


def test_analyst_cannot_cancel_another_analysts_investigation_while_admin_can(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst_a, _ = _create_user(db_session, email="analyst_a@aegis.test", role="analyst")
    _, analyst_b_hdr = _create_user(db_session, email="analyst_b@aegis.test", role="analyst")
    _, admin_hdr = _create_user(db_session, email="admin_cancel@aegis.test", role="admin")

    inc, _ = _seed_incident(db_session)
    queued = Investigation(
        incident_id=inc.id,
        status=InvestigationStatus.QUEUED,
        triggered_by=analyst_a.id,
        is_test=True,
    )
    db_session.add(queued)
    db_session.commit()
    db_session.refresh(queued)

    r_b = client.post(f"/api/v1/investigations/{queued.id}/cancel", headers=analyst_b_hdr)
    assert r_b.status_code == 403
    db_session.refresh(queued)
    assert queued.status == InvestigationStatus.QUEUED
    assert queued.cancel_requested is False

    r_admin = client.post(f"/api/v1/investigations/{queued.id}/cancel", headers=admin_hdr)
    assert r_admin.status_code == 200
    assert r_admin.json()["status"] == "CANCELLED"
    db_session.refresh(queued)
    assert queued.status == InvestigationStatus.CANCELLED
    assert queued.cancel_requested is True


def test_feedback_never_changes_incident_status_severity_or_detection_rules(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst, analyst_hdr = _create_user(db_session, email="fb_analyst@aegis.test", role="analyst")
    inc, rule = _seed_incident(db_session)
    inv, hyp = _seed_completed_investigation(db_session, incident=inc, triggered_by=analyst.id)

    before_inc = (inc.status, inc.severity, inc.event_count, inc.title)
    before_rule = (rule.enabled, rule.version, dict(rule.params), dict(rule.severity_mapping))

    for fb_type in ("CONFIRM_ROOT_CAUSE", "INCORRECT", "USEFUL", "NEEDS_MORE_INVESTIGATION"):
        r = client.post(
            f"/api/v1/investigations/{inv.id}/feedback",
            json={"feedback_type": fb_type, "hypothesis_id": hyp.id, "comment": f"note-{fb_type}"},
            headers=analyst_hdr,
        )
        assert r.status_code == 201

    assert db_session.query(InvestigationFeedback).filter_by(investigation_id=inv.id).count() == 4
    db_session.refresh(inc)
    db_session.refresh(rule)
    assert (inc.status, inc.severity, inc.event_count, inc.title) == before_inc
    assert (rule.enabled, rule.version, dict(rule.params), dict(rule.severity_mapping)) == before_rule


def test_repository_index_creates_run_row_and_runs_asynchronously(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin, admin_hdr = _create_user(db_session, email="idx_admin@aegis.test", role="admin")
    repo = Repository(
        name="demo-shop",
        indexed_commit="e0ba96c" + "0" * 33,
        index_status=RepositoryIndexStatus.PENDING,
        created_by=admin.id,
    )
    db_session.add(repo)
    db_session.commit()
    db_session.refresh(repo)

    scheduled_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        "app.api.investigation_routes._run_repository_index_task",
        lambda repo_id, run_id: scheduled_calls.append((repo_id, run_id)),
    )
    monkeypatch.setattr(
        "app.api.investigation_routes.LocalGitProvider.get_head_commit",
        lambda _self, _name: "e0ba96c" + "0" * 33,
    )

    r_idx = client.post(f"/api/v1/repositories/{repo.id}/index", headers=admin_hdr)
    assert r_idx.status_code == 202
    body = r_idx.json()
    run_id = body["index_run_id"]
    assert body["status"] == "QUEUED"

    # Row exists in repository_index_runs and background task was scheduled asynchronously.
    run_row = db_session.get(RepositoryIndexRun, run_id)
    assert run_row is not None
    assert run_row.repository_id == repo.id
    assert run_row.commit_hash == "e0ba96c" + "0" * 33
    assert scheduled_calls == [(repo.id, run_id)]

    r_st = client.get(f"/api/v1/repositories/{repo.id}/index-status", headers=admin_hdr)
    assert r_st.status_code == 200
    assert r_st.json()["latest_run"]["id"] == run_id


def test_handoff_lists_only_files_and_commits_in_validated_evidence(
    client: TestClient,
    db_session: Session,
) -> None:
    analyst, analyst_hdr = _create_user(db_session, email="ho_analyst@aegis.test", role="analyst")
    inc, _ = _seed_incident(db_session)
    repo = Repository(name="demo-shop", indexed_commit="e0ba96c" + "0" * 33, index_status=RepositoryIndexStatus.READY)
    db_session.add(repo)
    db_session.commit()
    db_session.refresh(repo)

    inv, hyp = _seed_completed_investigation(db_session, incident=inc, triggered_by=analyst.id, repo=repo)
    # Inject an unvalidated file and unvalidated commit into the hypothesis row directly to prove
    # /handoff filters them out because they are absent from InvestigationEvidence!
    hyp.code_references = list(hyp.code_references) + [
        {
            "path": "app/unvalidated_ghost.py",
            "start_line": 1,
            "end_line": 10,
            "symbol_name": "ghost_fn",
            "commit_hash": "deadbeef" + "0" * 32,
        }
    ]
    hyp.commit_hashes = list(hyp.commit_hashes) + ["deadbeef" + "0" * 32]
    db_session.commit()

    r_ho = client.get(f"/api/v1/investigations/{inv.id}/handoff", headers=analyst_hdr)
    assert r_ho.status_code == 200
    ho = r_ho.json()
    assert ho["read_only"] is True
    assert ho["phase5_execution_enabled"] is False
    assert ho["files"] == ["app/pricing.py"]
    assert "app/unvalidated_ghost.py" not in ho["files"]
    assert ho["commits"] == ["b764118" + "0" * 33]
    assert "deadbeef" + "0" * 32 not in ho["commits"]
    assert len(ho["excerpts"][0]["excerpt"]) <= 600
    assert "\x00" not in ho["excerpts"][0]["excerpt"]


def test_investigate_202_duplicate_409_rate_limit_429_and_daily_cap_429(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, analyst_hdr = _create_user(db_session, email="rl@aegis.test", role="analyst")
    inc1, _ = _seed_incident(db_session)
    inc2, _ = _seed_incident(db_session)
    inc3, _ = _seed_incident(db_session)

    mock_transport = SimpleNamespace(publish_investigation=AsyncMock())
    client.app.state.investigation_transport = mock_transport  # type: ignore[attr-defined]
    try:
        r1 = client.post(f"/api/v1/incidents/{inc1.id}/investigate", json={"trigger_reason": "manual"}, headers=analyst_hdr)
        assert r1.status_code == 202
        assert r1.json()["status"] == "QUEUED"
        assert mock_transport.publish_investigation.await_count == 1

        assert client.post(f"/api/v1/incidents/{inc1.id}/investigate", headers=analyst_hdr).status_code == 409

        monkeypatch.setattr("app.api.investigation_routes.settings.investigation_daily_cap_per_user", 1)
        r_cap = client.post(f"/api/v1/incidents/{inc2.id}/investigate", headers=analyst_hdr)
        assert r_cap.status_code == 429

        monkeypatch.setattr("app.api.investigation_routes.settings.investigation_daily_cap_per_user", 50)
        client.app.state.investigation_rate_limiter = TokenBucketRateLimiter(requests_per_minute=1)  # type: ignore[attr-defined]
        assert client.post(f"/api/v1/incidents/{inc2.id}/investigate", headers=analyst_hdr).status_code == 202
        r_rl = client.post(f"/api/v1/incidents/{inc3.id}/investigate", headers=analyst_hdr)
        assert r_rl.status_code == 429
        assert "Retry-After" in r_rl.headers
    finally:
        client.app.state.investigation_transport = None  # type: ignore[attr-defined]


def test_repository_registration_rejects_traversal_and_validation_no_echo(
    client: TestClient,
    db_session: Session,
) -> None:
    _, admin_hdr = _create_user(db_session, email="repoadmin@aegis.test", role="admin")
    for bad_name in ("../etc", "/etc/passwd", "demo-shop/../../secret", "nonexistent-repo-xyz"):
        resp = client.post("/api/v1/repositories", json={"name": bad_name}, headers=admin_hdr)
        assert resp.status_code in {400, 422}

    resp_pm = client.post(
        "/api/v1/repositories",
        json={"name": "demo-shop", "path_mappings": {"/app": "../../etc"}},
        headers=admin_hdr,
    )
    assert resp_pm.status_code == 422

    secret_marker = "DO_NOT_ECHO_THIS_VALUE_98765"
    r_bad = client.post(
        "/api/v1/investigations/999999/feedback",
        json={"feedback_type": secret_marker},
        headers=admin_hdr,
    )
    assert r_bad.status_code == 422
    assert secret_marker not in r_bad.text
    assert client.get("/api/v1/investigations?limit=201", headers=admin_hdr).status_code == 422
