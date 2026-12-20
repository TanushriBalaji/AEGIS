"""PostgreSQL integration test in aegis_test for Phase 5 constraints and append-only triggers.

Verifies against real PostgreSQL 16.16 (with exact-name guard current_database() == 'aegis_test'):
1. Duplicate active proposal rejected by uq_remediation_proposals_active_scope (incl. NULLS NOT DISTINCT).
2. New PatchVersion row and parent RemediationProposal.current_version_number committed in one transaction.
3. UPDATE and DELETE on patch_versions rejected by trg_patch_versions_append_only.
"""

from __future__ import annotations

import hashlib
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session, sessionmaker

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
    InvestigationHypothesis,
    InvestigationStatus,
)
from app.models.remediation import (
    PatchVersion,
    ProposalStatus,
    RemediationProposal,
    RemediationRiskLevel,
)
from app.models.user import User


def _aegis_test_session_factory() -> sessionmaker[Session]:
    orig_url = os.environ.get("_AEGIS_ORIG_DATABASE_URL") or os.environ.get("DATABASE_URL")
    assert orig_url, "DATABASE_URL must be available for integration tests"
    url = make_url(orig_url).set(database="aegis_test")
    assert url.database == "aegis_test"
    eng = create_engine(url)
    with eng.connect() as conn:
        db_name = conn.execute(text("SELECT current_database()")).scalar_one()
        assert db_name == "aegis_test", f"Refusing to run integration test against {db_name}"
    return sessionmaker(bind=eng, autoflush=False, expire_on_commit=False, class_=Session)


@pytest.mark.integration
def test_postgres_phase5_unique_index_atomic_version_and_append_only_triggers() -> None:
    sf = _aegis_test_session_factory()
    tag = uuid4().hex[:8]
    sha = hashlib.sha256(f"p5-int-{tag}".encode()).hexdigest()
    commit = "b76411889f6a615538e44ca14bb6cececa8bb9ee"

    with sf() as db:
        user = User(email=f"p5-int-{tag}@example.com", hashed_password="h", role="admin", is_active=True)
        db.add(user)
        db.flush()

        rule = DetectionRule(
            rule_id=f"p5.int.{tag}",
            name=f"P5 Int Rule {tag}",
            detector_type=DetectorType.EXCEPTION_FREQUENCY,
            window_minutes=5,
            params={},
            recovery_params={},
        )
        db.add(rule)
        db.flush()

        inc = Incident(
            incident_key=sha,
            rule_id=rule.rule_id,
            primary_service=f"p5-int-{tag}",
            title="P5 Postgres Integration",
            description="desc",
            detection_source="exception_frequency",
            status=IncidentStatus.DETECTED,
            severity=IncidentSeverity.SEV_2,
            is_test=True,
        )
        db.add(inc)
        db.flush()

        inv = Investigation(
            incident_id=inc.id,
            status=InvestigationStatus.COMPLETED,
            confidence=InvestigationConfidence.HIGH,
            triggered_by=user.id,
            is_test=True,
        )
        db.add(inv)
        db.flush()

        hyp = InvestigationHypothesis(
            investigation_id=inv.id,
            rank=1,
            title="Null ref",
            summary="summary",
            confidence=InvestigationConfidence.HIGH,
            confidence_score=0.9,
        )
        db.add(hyp)
        db.flush()

        # 1. Active proposal created; duplicate active proposal rejected by PostgreSQL partial unique index
        p1 = RemediationProposal(
            incident_id=inc.id,
            investigation_id=inv.id,
            hypothesis_id=hyp.id,
            base_commit_hash=commit,
            status=ProposalStatus.REQUESTED,
            requested_by=user.id,
            is_test=True,
        )
        db.add(p1)
        db.commit()

        p_dup = RemediationProposal(
            incident_id=inc.id,
            investigation_id=inv.id,
            hypothesis_id=hyp.id,
            base_commit_hash=commit,
            status=ProposalStatus.PLANNING,
            requested_by=user.id,
            is_test=True,
        )
        db.add(p_dup)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # 2. Atomic transaction: insert PatchVersion v1 and update parent current_version_number together
        p1_reloaded = db.get(RemediationProposal, p1.id)
        assert p1_reloaded is not None
        ver = PatchVersion(
            proposal_id=p1_reloaded.id,
            version_number=1,
            base_commit_hash=commit,
            provider_name="fake",
            model_name="fake-model",
            prompt_version="phase5-remediation-v1",
            structured_edits=[],
            unified_diff="--- a/app/pricing.py\n+++ b/app/pricing.py\n",
            diff_sha256=sha,
            changed_files=["app/pricing.py"],
            changed_lines_count=2,
            patch_bytes=42,
            risk_level=RemediationRiskLevel.LOW,
            risk_score=0.1,
            risk_assessment={},
            uncertainties=[],
            expected_behavior="guard null",
            validation_passed=True,
            version_sha256=sha,
            created_by=user.id,
        )
        db.add(ver)
        p1_reloaded.current_version_number = 1
        p1_reloaded.status = ProposalStatus.REVIEW_REQUIRED
        db.commit()

        # Verify committed state in fresh read
        db.expire_all()
        refreshed = db.get(RemediationProposal, p1.id)
        assert refreshed is not None and refreshed.current_version_number == 1

        # 3. UPDATE and DELETE on patch_versions rejected by append-only trigger
        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(text("UPDATE patch_versions SET expected_behavior = 'tampered' WHERE id = :vid"), {"vid": ver.id})
        db.rollback()

        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(text("DELETE FROM patch_versions WHERE id = :vid"), {"vid": ver.id})
        db.rollback()
