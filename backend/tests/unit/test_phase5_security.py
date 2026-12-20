"""Phase 5 Milestone 8 security, zero-execution, and fake-secret leak-proof tests."""

from __future__ import annotations

import ast
import logging
from pathlib import Path

import pytest

from app.core.config import settings
from app.investigation.git_runner import ALLOWLISTED_SUBCOMMANDS
from app.remediation.planner import build_remediation_plan
from app.remediation.prompts import build_remediation_prompt

REMEDIATION_PKG_DIR = Path(__file__).resolve().parents[2] / "app" / "remediation"
_FAKE_LEAK_PROOF_KEY = "sk-" + "proj-FAKE_LEAK_PROOF_0123456789abcdefghij"
_FAKE_DO_NOT_LEAK_KEY = "sk-" + "proj-FAKE_SECRET_DO_NOT_LEAK_998877665544332211"


def test_phase5_codebase_never_executes_or_imports_generated_code_and_no_subprocess() -> None:
    """Static AST proof over backend/app/remediation/*.py:
    - Zero calls to exec(), eval(), compile(), __import__(), importlib.import_module()
    - Zero imports of subprocess (all git calls go strictly through Phase 4 RestrictedGitRunner).
    """
    forbidden_calls = {"exec", "eval", "compile", "__import__"}
    py_files = sorted(REMEDIATION_PKG_DIR.rglob("*.py"))
    assert len(py_files) >= 8

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] != "subprocess", f"subprocess imported in {py_file}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] != "subprocess", f"subprocess imported in {py_file}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"{node.func.id}() called in {py_file}"
                elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                    raise AssertionError(f"import_module() called in {py_file}")


def test_git_runner_remains_strictly_read_only_in_phase5() -> None:
    assert ALLOWLISTED_SUBCOMMANDS == frozenset(
        {"rev-parse", "log", "show", "diff", "cat-file", "ls-tree", "blame"}
    )


def test_fake_secret_and_signing_key_never_leak_in_prompt_logs_or_settings_repr(
    caplog: pytest.LogCaptureFixture,
) -> None:
    fake_secret = _FAKE_LEAK_PROOF_KEY
    plan = build_remediation_plan(
        base_commit_hash="b76411889f6a615538e44ca14bb6cececa8bb9ee",
        hypothesis_title="Null ref",
        hypothesis_summary=f"Summary mentioning {fake_secret}",
        code_references=[{"file_path": "app/pricing.py", "symbol_name": "calculate_order_discount"}],
    )
    with caplog.at_level(logging.DEBUG, logger="app.remediation"):
        built = build_remediation_prompt(
            plan=plan,
            base_files={"app/pricing.py": f"# {fake_secret}\ndef calculate_order_discount():\n    return 0\n"},
            hypothesis_title="Null ref",
            hypothesis_summary=f"Summary {fake_secret}",
        )

    # Redacted from prompt payload
    assert fake_secret not in built.request.user_prompt
    # Never appears in logs
    all_logs = " ".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert fake_secret not in all_logs
    # Signing key is dummy in unit tests and hidden from Settings repr
    assert settings.remediation_handoff_signing_key == "test-only-remediation-handoff-signing-key-32-bytes+"
    assert settings.remediation_handoff_signing_key not in repr(settings)


def test_fake_secret_never_leaks_across_artifacts_validation_tests_and_api_responses(
    client,
    db_session,
) -> None:
    """End-to-end fake-secret leak proof across:
    - PatchValidationResult findings/summaries
    - PatchArtifact / RegressionTestArtifact / RemediationToolAudit
    - API responses (detail, plan, versions, diff, tests, validation, risk, handoff)
    """
    from datetime import datetime, timezone
    import hashlib
    from sqlalchemy import select
    from app.core.security import create_access_token
    from app.detection.clock import FixedClock
    from app.models.detection import DetectionRule, DetectorType, Incident, IncidentSeverity, IncidentStatus
    from app.models.investigation import (
        Investigation,
        InvestigationConfidence,
        InvestigationHypothesis,
        InvestigationStatus,
        Repository,
        RepositoryIndexStatus,
    )
    from app.models.remediation import (
        PatchArtifact,
        PatchArtifactType,
        PatchValidationResult,
        PatchVersion,
        ProposalStatus,
        RegressionTestArtifact,
        RemediationPlan,
        RemediationProposal,
        RemediationRiskLevel,
        ValidationStage,
    )
    from app.models.user import User
    from app.remediation.schemas import FileEditDraft
    from app.remediation.validation_pipeline import run_validation_pipeline

    fake_secret = _FAKE_DO_NOT_LEAK_KEY
    commit = "b76411889f6a615538e44ca14bb6cececa8bb9ee"
    base_src = "def calculate_order_discount(subtotal, customer):\n    if subtotal <= 0:\n        return 0\n    return subtotal\n"

    plan = build_remediation_plan(
        base_commit_hash=commit,
        hypothesis_title="Null ref",
        hypothesis_summary="Summary",
        code_references=[{"file_path": "app/pricing.py", "symbol_name": "calculate_order_discount", "commit_hash": commit}],
    )
    # Run Stage G against a hostile edit that attempts to insert a fake secret
    val_res = run_validation_pipeline(
        plan=plan,
        base_commit_hash=commit,
        base_files={"app/pricing.py": base_src},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal <= 0:",
                new_snippet=f'    key = "{fake_secret}"\n    if customer is None or subtotal <= 0:',
                explanation="hostile secret",
            )
        ],
        clock=FixedClock(datetime(2026, 12, 19, 19, 0, 0, tzinfo=timezone.utc)),
    )
    stage_g = next(s for s in val_res.stages if s.stage == ValidationStage.SECURITY_SCAN)
    assert stage_g.passed is False
    # Validation findings & summary MUST NOT echo the raw fake secret!
    assert fake_secret not in stage_g.summary
    assert fake_secret not in str(stage_g.findings)

    # Seed a clean persisted proposal and verify none of the API endpoints leak signing key or fake secret
    user = User(email="sec-leak@example.com", hashed_password="h", role="analyst", is_active=True)
    db_session.add(user)
    db_session.flush()
    tok = create_access_token(subject=user.id)
    headers = {"Authorization": f"Bearer {tok}"}

    rule = DetectionRule(
        rule_id="p5.sec.leak", name="Sec Leak", detector_type=DetectorType.EXCEPTION_FREQUENCY,
        window_minutes=5, params={}, recovery_params={},
    )
    db_session.add(rule)
    db_session.flush()
    inc = Incident(
        incident_key=hashlib.sha256(b"p5-sec-leak").hexdigest(), rule_id=rule.rule_id,
        primary_service="demo-shop", title="Sec Leak Test", description="d",
        detection_source="exception_frequency", status=IncidentStatus.DETECTED,
        severity=IncidentSeverity.SEV_2, is_test=True,
    )
    db_session.add(inc)
    db_session.flush()
    repo = Repository(name="demo-shop", indexed_commit=commit, index_status=RepositoryIndexStatus.READY)
    db_session.add(repo)
    db_session.flush()
    inv = Investigation(
        incident_id=inc.id, repository_id=repo.id, status=InvestigationStatus.COMPLETED,
        confidence=InvestigationConfidence.HIGH, triggered_by=user.id, is_test=True,
    )
    db_session.add(inv)
    db_session.flush()
    hyp = InvestigationHypothesis(
        investigation_id=inv.id, rank=1, title="Null ref", summary="summary",
        confidence=InvestigationConfidence.HIGH, confidence_score=0.9,
        code_references=[{"file_path": "app/pricing.py", "symbol_name": "calculate_order_discount", "commit_hash": commit}],
    )
    db_session.add(hyp)
    db_session.flush()
    prop = RemediationProposal(
        incident_id=inc.id, investigation_id=inv.id, hypothesis_id=hyp.id, repository_id=repo.id,
        base_commit_hash=commit, status=ProposalStatus.REJECTED, current_version_number=1,
        risk_level=RemediationRiskLevel.CRITICAL, requested_by=user.id, is_test=True,
    )
    db_session.add(prop)
    db_session.flush()
    plan_row = RemediationPlan(
        proposal_id=prop.id, version_number=1, base_commit_hash=commit, summary=plan.summary,
        allowed_files=list(plan.allowed_files), target_symbols=list(plan.target_symbols),
        file_justifications=dict(plan.file_justifications), out_of_scope=list(plan.out_of_scope),
        expected_behavior=plan.expected_behavior, side_effects=[], security_considerations=[],
        test_requirements=[], plan_sha256=plan.plan_sha256,
    )
    db_session.add(plan_row)
    db_session.flush()
    clean_diff = "--- a/app/pricing.py\n+++ b/app/pricing.py\n@@ -1,1 +1,1 @@\n-    if subtotal <= 0:\n+    if customer is None or subtotal <= 0:\n"
    ver = PatchVersion(
        proposal_id=prop.id, plan_id=plan_row.id, version_number=1, base_commit_hash=commit,
        provider_name="fake", model_name="fake", prompt_version="phase5-remediation-v1",
        structured_edits=[], unified_diff=clean_diff,
        diff_sha256=hashlib.sha256(clean_diff.encode()).hexdigest(),
        changed_files=["app/pricing.py"], changed_lines_count=2, patch_bytes=len(clean_diff),
        risk_level=RemediationRiskLevel.CRITICAL, risk_score=0.8, risk_assessment={},
        uncertainties=[], expected_behavior="guard", validation_passed=False,
        version_sha256=hashlib.sha256(b"v1").hexdigest(), created_by=user.id,
    )
    db_session.add(ver)
    db_session.flush()
    db_session.add(
        PatchArtifact(
            proposal_id=prop.id, patch_version_id=ver.id, artifact_type=PatchArtifactType.UNIFIED_DIFF,
            file_path="patch.diff", operation="diff", content=clean_diff, content_bytes=len(clean_diff),
            sha256=hashlib.sha256(clean_diff.encode()).hexdigest(),
        )
    )
    test_code = "from app.pricing import calculate_order_discount\ndef test_ok():\n    assert calculate_order_discount(1, None) == 0\n"
    db_session.add(
        RegressionTestArtifact(
            proposal_id=prop.id, patch_version_id=ver.id, test_id="t_leak", hypothesis_id=hyp.id,
            file_path="tests/test_pricing.py", framework="pytest", defect_description="d",
            expected_result="e", why_reproduces="w", code=test_code, fixtures=[], dependencies=["pytest"],
            requires_phase6_verification=True, structural_valid=True, validation_issues=[],
            sha256=hashlib.sha256(test_code.encode()).hexdigest(),
        )
    )
    for st in val_res.stages:
        db_session.add(
            PatchValidationResult(
                proposal_id=prop.id, patch_version_id=ver.id, stage=st.stage,
                stage_order=st.stage_order, passed=st.passed, blocking=st.blocking,
                summary=st.summary, findings=list(st.findings), duration_ms=st.duration_ms,
            )
        )
    db_session.commit()

    signing_key = settings.remediation_handoff_signing_key or ""
    # Check persisted DB rows
    for art in db_session.scalars(select(PatchArtifact).where(PatchArtifact.proposal_id == prop.id)):
        assert fake_secret not in art.content and signing_key not in art.content
    for rt in db_session.scalars(select(RegressionTestArtifact).where(RegressionTestArtifact.proposal_id == prop.id)):
        assert fake_secret not in rt.code and signing_key not in rt.code
    for vr in db_session.scalars(select(PatchValidationResult).where(PatchValidationResult.proposal_id == prop.id)):
        assert fake_secret not in vr.summary and fake_secret not in str(vr.findings)
        assert signing_key not in vr.summary and signing_key not in str(vr.findings)

    # Check every read API endpoint response
    for ep in (
        f"/api/v1/remediation-proposals/{prop.id}",
        f"/api/v1/remediation-proposals/{prop.id}/plan",
        f"/api/v1/remediation-proposals/{prop.id}/versions",
        f"/api/v1/remediation-proposals/{prop.id}/diff",
        f"/api/v1/remediation-proposals/{prop.id}/tests",
        f"/api/v1/remediation-proposals/{prop.id}/validation",
        f"/api/v1/remediation-proposals/{prop.id}/risk",
        f"/api/v1/remediation-proposals/{prop.id}/handoff",
    ):
        resp = client.get(ep, headers=headers)
        assert resp.status_code == 200, ep
        assert fake_secret not in resp.text
        assert signing_key not in resp.text
        assert "BEGIN_UNTRUSTED_DATA_" not in resp.text
