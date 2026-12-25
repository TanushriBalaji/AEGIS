"""Phase 7 Milestone G3 pure-logic unit tests (no network, no Docker, injected Clock).

Covers:
- D4 deterministic eligibility engine (all outcomes, reason codes, VERIFIED_WITH_WARNINGS matrix)
- D5 fact-bound authorization, invalidation on any changed fact, expiry, revocation, separation of duties
- D6 exhaustive 14x14 publication lifecycle transition matrix
- Branch-name generator & malicious branch-name rejection (including publication_key requirement)
- D9 fixed-template PR body builder with hostile inputs & runtime-built fake secrets
- Static guard confirming zero datetime.now() calls in G3 pure modules
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.github.authorization import (
    AuthorizationRecord,
    BoundPublicationFacts,
    validate_approval_request,
    verify_active_authorization,
)
from app.github.branch_policy import (
    BranchNameError,
    generate_branch_name,
    validate_branch_name,
)
from app.github.eligibility import (
    EligibilityInput,
    EligibilityPolicy,
    evaluate_publication_eligibility,
)
from app.github.lifecycle import (
    ALLOWED_PUBLICATION_TRANSITIONS,
    InvalidPublicationTransitionError,
    is_valid_publication_transition,
    validate_publication_transition,
)
from app.github.pr_body import PrBodyInput, build_pr_body
from app.models.github import (
    AuthorizationDecision,
    GitHubInstallationStatus,
    PublicationEligibilityOutcome,
    PublicationStatus,
)
from app.models.validation import ValidationLifecycleStatus, ValidationOutcome
from app.sandbox.handoff_phase7 import build_phase7_signed_handoff
from app.sandbox.report_builder import _canonical_json_bytes
import hashlib

_NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
_CLOCK = lambda: _NOW
_SIGNING_KEY = "test-only-phase7-g3-signing-key-32-bytes-minimum!!"
_BASE_SHA = "b76411889f6a615538e44ca14bb6cececa8bb9ee"
_PATCH_SHA = "a" * 64


def _make_valid_eligibility_input(
    *,
    outcome: ValidationOutcome = ValidationOutcome.VERIFIED_WITH_WARNINGS,
    dev_only: bool = True,
    finished_at: datetime | None = None,
    **overrides,
) -> EligibilityInput:
    iso_mode = "docker_hardened_dev" if dev_only else "gvisor"
    report_payload = {
        "report_version": "phase6-report-v1",
        "outcome": outcome.value,
        "isolation_mode": iso_mode,
        "development_only_isolation": dev_only,
    }
    report_sha = hashlib.sha256(_canonical_json_bytes(report_payload)).hexdigest()
    handoff = (
        build_phase7_signed_handoff(
            validation_run_id=10,
            proposal_id=5,
            patch_version_id=7,
            incident_id=3,
            investigation_id=4,
            repository_id=1,
            base_commit_hash=_BASE_SHA,
            outcome=outcome,
            isolation_mode=iso_mode,
            development_only_isolation=dev_only,
            validated_patch_sha256=_PATCH_SHA,
            checkout_manifest_sha256="b" * 64,
            report_sha256=report_sha,
            findings_summary={"new": 0},
            warnings=[],
            executed_scanners=["semgrep", "gitleaks", "trivy"],
            skipped_scanners={"pip-audit": "not run (requires network)"},
            signing_key=_SIGNING_KEY,
            generated_at=_NOW,
        )
        if outcome in (ValidationOutcome.VERIFIED, ValidationOutcome.VERIFIED_WITH_WARNINGS)
        else None
    )
    kwargs = dict(
        installation_status=GitHubInstallationStatus.ACTIVE,
        repository_active=True,
        repository_archived=False,
        has_other_active_publication=False,
        validation_status=ValidationLifecycleStatus.COMPLETED,
        validation_outcome=outcome,
        validation_finished_at=finished_at if finished_at is not None else (_NOW - timedelta(hours=1)),
        development_only_isolation=dev_only,
        isolation_mode=iso_mode,
        report_payload=report_payload,
        report_sha256=report_sha,
        phase6_handoff_manifest=handoff,
        handoff_signing_key=_SIGNING_KEY,
        proposal_base_commit_sha=_BASE_SHA,
        patch_version_base_commit_sha=_BASE_SHA,
        validation_base_commit_sha=_BASE_SHA,
        patch_version_diff_sha256=_PATCH_SHA,
        validation_patched_diff_sha256=_PATCH_SHA,
        changed_files=("app/pricing.py",),
        plan_allowed_files=("app/pricing.py", "app/store.py"),
        remote_base_commit_sha=_BASE_SHA,
    )
    kwargs.update(overrides)
    return EligibilityInput(**kwargs)


# --- 1. D4 Eligibility Tests ---


def test_eligibility_verified_plain_is_eligible() -> None:
    inp = _make_valid_eligibility_input(outcome=ValidationOutcome.VERIFIED, dev_only=False)
    res = evaluate_publication_eligibility(inp, policy=EligibilityPolicy(allow_warnings=False), clock=_CLOCK)
    assert res.outcome == PublicationEligibilityOutcome.ELIGIBLE
    assert res.requires_dev_isolation_ack is False


def test_eligibility_verified_with_warnings_policy_matrix() -> None:
    inp_dev = _make_valid_eligibility_input(outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS, dev_only=True)

    # Setting OFF -> INELIGIBLE
    res_off = evaluate_publication_eligibility(inp_dev, policy=EligibilityPolicy(allow_warnings=False), clock=_CLOCK)
    assert res_off.outcome == PublicationEligibilityOutcome.INELIGIBLE
    assert "WARNINGS_DISALLOWED_BY_POLICY" in res_off.reason_codes

    # Setting ON + dev-only -> REQUIRES_ADDITIONAL_APPROVAL with dev-isolation ack required
    res_on = evaluate_publication_eligibility(inp_dev, policy=EligibilityPolicy(allow_warnings=True), clock=_CLOCK)
    assert res_on.outcome == PublicationEligibilityOutcome.REQUIRES_ADDITIONAL_APPROVAL
    assert res_on.requires_admin_approval is True
    assert res_on.requires_dev_isolation_ack is True
    assert "DEV_ISOLATION_ACK_REQUIRED" in res_on.reason_codes

    # Setting ON + non-dev-only -> REQUIRES_ADDITIONAL_APPROVAL without dev-isolation ack
    inp_gvisor = _make_valid_eligibility_input(outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS, dev_only=False)
    res_gv = evaluate_publication_eligibility(inp_gvisor, policy=EligibilityPolicy(allow_warnings=True), clock=_CLOCK)
    assert res_gv.outcome == PublicationEligibilityOutcome.REQUIRES_ADDITIONAL_APPROVAL
    assert res_gv.requires_dev_isolation_ack is False


@pytest.mark.parametrize(
    "bad_outcome",
    [
        ValidationOutcome.FAILED,
        ValidationOutcome.BLOCKED,
        ValidationOutcome.INCONCLUSIVE,
        ValidationOutcome.CANCELLED,
        ValidationOutcome.ENVIRONMENT_FAILURE,
    ],
)
def test_eligibility_blocks_all_non_verified_outcomes(bad_outcome: ValidationOutcome) -> None:
    # Even if a valid handoff were supplied from elsewhere, non-verified outcomes are INELIGIBLE
    valid_ho = _make_valid_eligibility_input(outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS).phase6_handoff_manifest
    inp = _make_valid_eligibility_input(
        outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS,
        validation_outcome=bad_outcome,
        phase6_handoff_manifest=valid_ho,
    )
    res = evaluate_publication_eligibility(inp, policy=EligibilityPolicy(allow_warnings=True), clock=_CLOCK)
    assert res.outcome == PublicationEligibilityOutcome.INELIGIBLE


def test_eligibility_repository_and_installation_unavailable() -> None:
    for overrides in (
        {"installation_status": GitHubInstallationStatus.REVOKED},
        {"installation_status": GitHubInstallationStatus.SUSPENDED},
        {"repository_active": False},
        {"repository_archived": True},
    ):
        inp = _make_valid_eligibility_input(**overrides)
        res = evaluate_publication_eligibility(inp, policy=EligibilityPolicy(allow_warnings=True), clock=_CLOCK)
        assert res.outcome == PublicationEligibilityOutcome.REPOSITORY_UNAVAILABLE


def test_eligibility_tampered_handoff_report_hash_patch_hash_and_scope() -> None:
    base = _make_valid_eligibility_input()

    # 1. Tampered Phase 6 handoff
    tampered_ho = copy.deepcopy(base.phase6_handoff_manifest)
    assert tampered_ho is not None
    tampered_ho["payload"]["validated_patch_sha256"] = "f" * 64
    res_ho = evaluate_publication_eligibility(
        _make_valid_eligibility_input(phase6_handoff_manifest=tampered_ho),
        policy=EligibilityPolicy(allow_warnings=True),
        clock=_CLOCK,
    )
    assert res_ho.outcome == PublicationEligibilityOutcome.INTEGRITY_FAILURE
    assert "PHASE6_HANDOFF_INVALID" in res_ho.reason_codes

    # 2. Tampered report hash
    res_rep = evaluate_publication_eligibility(
        _make_valid_eligibility_input(report_sha256="0" * 64),
        policy=EligibilityPolicy(allow_warnings=True),
        clock=_CLOCK,
    )
    assert res_rep.outcome == PublicationEligibilityOutcome.INTEGRITY_FAILURE
    assert "REPORT_HASH_MISMATCH" in res_rep.reason_codes

    # 3. Tampered patch hash
    res_patch = evaluate_publication_eligibility(
        _make_valid_eligibility_input(validation_patched_diff_sha256="9" * 64),
        policy=EligibilityPolicy(allow_warnings=True),
        clock=_CLOCK,
    )
    assert res_patch.outcome == PublicationEligibilityOutcome.INTEGRITY_FAILURE
    assert "PATCH_HASH_MISMATCH" in res_patch.reason_codes

    # 4. Changed files outside plan scope
    res_scope = evaluate_publication_eligibility(
        _make_valid_eligibility_input(changed_files=("app/pricing.py", ".github/workflows/ci.yml")),
        policy=EligibilityPolicy(allow_warnings=True),
        clock=_CLOCK,
    )
    assert res_scope.outcome == PublicationEligibilityOutcome.INTEGRITY_FAILURE
    assert "CHANGED_FILES_OUTSIDE_PLAN_SCOPE" in res_scope.reason_codes


def test_eligibility_stale_validation_moved_base_and_duplicate_active() -> None:
    # Stale validation (> 24h)
    stale_inp = _make_valid_eligibility_input(validation_finished_at=_NOW - timedelta(hours=25))
    res_stale = evaluate_publication_eligibility(stale_inp, policy=EligibilityPolicy(allow_warnings=True, max_validation_age_hours=24), clock=_CLOCK)
    assert res_stale.outcome == PublicationEligibilityOutcome.STALE_VALIDATION
    assert "VALIDATION_EXPIRED" in res_stale.reason_codes

    # Moved remote base branch
    moved_inp = _make_valid_eligibility_input(remote_base_commit_sha="1" * 40)
    res_moved = evaluate_publication_eligibility(moved_inp, policy=EligibilityPolicy(allow_warnings=True), clock=_CLOCK)
    assert res_moved.outcome == PublicationEligibilityOutcome.STALE_VALIDATION
    assert "BASE_BRANCH_MOVED" in res_moved.reason_codes

    # Duplicate active publication
    dup_inp = _make_valid_eligibility_input(has_other_active_publication=True)
    res_dup = evaluate_publication_eligibility(dup_inp, policy=EligibilityPolicy(allow_warnings=True), clock=_CLOCK)
    assert res_dup.outcome == PublicationEligibilityOutcome.INELIGIBLE
    assert "ACTIVE_PUBLICATION_EXISTS" in res_dup.reason_codes


# --- 2. D5 Authorization Binding, Separation of Duties, Expiry & Revocation ---


def test_approval_request_policy_and_separation_of_duties() -> None:
    base_kw = dict(
        approver_user_id=30,
        approver_role="admin",
        proposal_requester_id=10,
        publication_requester_id=11,
        phase5_reviewer_id=20,
        require_separate_phase5_reviewer=True,
        validation_outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS.value,
        development_only_isolation=True,
        allow_warnings=True,
        dev_isolation_acknowledged=True,
    )
    assert validate_approval_request(**base_kw).valid is True

    # Non-admin approver rejected
    r_role = validate_approval_request(**{**base_kw, "approver_role": "analyst"})
    assert not r_role.valid and "APPROVER_MUST_BE_ADMIN" in r_role.reason_codes

    # Approver is proposal requester rejected
    r_req = validate_approval_request(**{**base_kw, "approver_user_id": 10})
    assert not r_req.valid and "APPROVER_CANNOT_BE_PROPOSAL_REQUESTER" in r_req.reason_codes

    # Approver is publication requester rejected
    r_preq = validate_approval_request(**{**base_kw, "approver_user_id": 11})
    assert not r_preq.valid and "APPROVER_CANNOT_BE_PUBLICATION_REQUESTER" in r_preq.reason_codes

    # Approver is Phase 5 reviewer rejected when configured
    r_p5 = validate_approval_request(**{**base_kw, "approver_user_id": 20})
    assert not r_p5.valid and "APPROVER_CANNOT_BE_PHASE5_REVIEWER" in r_p5.reason_codes

    # Missing dev-isolation ack rejected
    r_ack = validate_approval_request(**{**base_kw, "dev_isolation_acknowledged": False})
    assert not r_ack.valid and "DEV_ISOLATION_ACK_REQUIRED" in r_ack.reason_codes

    # allow_warnings=False rejected
    r_warn = validate_approval_request(**{**base_kw, "allow_warnings": False})
    assert not r_warn.valid and "WARNINGS_DISALLOWED_BY_POLICY" in r_warn.reason_codes


@pytest.mark.parametrize(
    "mutated_field,new_val",
    [
        ("github_repo_id", 999999),
        ("base_commit_sha", "1" * 40),
        ("patch_version_id", 99),
        ("patch_sha256", "9" * 64),
        ("validation_run_id", 88),
        ("report_sha256", "8" * 64),
        ("validation_outcome", ValidationOutcome.FAILED.value),
        ("development_only_isolation", False),
    ],
)
def test_authorization_invalidated_when_any_bound_fact_changes(mutated_field: str, new_val) -> None:
    facts = BoundPublicationFacts(
        github_repo_id=777001,
        base_commit_sha=_BASE_SHA,
        patch_version_id=7,
        patch_sha256=_PATCH_SHA,
        validation_run_id=10,
        report_sha256="c" * 64,
        validation_outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS.value,
        development_only_isolation=True,
    )
    approved = AuthorizationRecord(
        decision=AuthorizationDecision.APPROVED,
        bound_facts=facts,
        dev_isolation_acknowledged=True,
        actor_user_id=30,
        actor_role="admin",
        expires_at=_NOW + timedelta(hours=12),
        created_at=_NOW - timedelta(minutes=5),
    )
    assert verify_active_authorization([approved], current_facts=facts, clock=_CLOCK).valid is True

    changed = BoundPublicationFacts(**{**facts.__dict__, mutated_field: new_val})
    res = verify_active_authorization([approved], current_facts=changed, clock=_CLOCK)
    assert res.valid is False
    assert f"BOUND_FACT_MISMATCH:{mutated_field}" in res.reason_codes


def test_authorization_expiry_and_revocation() -> None:
    facts = BoundPublicationFacts(
        github_repo_id=777001,
        base_commit_sha=_BASE_SHA,
        patch_version_id=7,
        patch_sha256=_PATCH_SHA,
        validation_run_id=10,
        report_sha256="c" * 64,
        validation_outcome=ValidationOutcome.VERIFIED_WITH_WARNINGS.value,
        development_only_isolation=True,
    )
    approved = AuthorizationRecord(
        decision=AuthorizationDecision.APPROVED,
        bound_facts=facts,
        dev_isolation_acknowledged=True,
        actor_user_id=30,
        actor_role="admin",
        expires_at=_NOW + timedelta(hours=1),
        created_at=_NOW - timedelta(minutes=5),
    )

    # Expired when clock advances past expires_at
    res_exp = verify_active_authorization(
        [approved],
        current_facts=facts,
        clock=lambda: _NOW + timedelta(hours=2),
    )
    assert not res_exp.valid and "AUTHORIZATION_EXPIRED" in res_exp.reason_codes

    # Revoked after approval
    revoked = AuthorizationRecord(
        decision=AuthorizationDecision.REVOKED,
        bound_facts=facts,
        dev_isolation_acknowledged=True,
        actor_user_id=30,
        actor_role="admin",
        expires_at=None,
        created_at=_NOW - timedelta(minutes=1),
    )
    res_rev = verify_active_authorization([approved, revoked], current_facts=facts, clock=_CLOCK)
    assert not res_rev.valid and "AUTHORIZATION_REVOKED" in res_rev.reason_codes


# --- 3. D6 Exhaustive 14x14 Publication Lifecycle Transition Matrix ---


def test_publication_lifecycle_exhaustive_transition_matrix() -> None:
    all_states = list(PublicationStatus)
    assert len(all_states) == 14
    for src in all_states:
        allowed = ALLOWED_PUBLICATION_TRANSITIONS[src]
        for dst in all_states:
            if dst in allowed:
                assert is_valid_publication_transition(src, dst) is True
                validate_publication_transition(src, dst)
            else:
                assert is_valid_publication_transition(src, dst) is False
                with pytest.raises(InvalidPublicationTransitionError):
                    validate_publication_transition(src, dst)


# --- 4. Branch-Name Generator & Malicious Branch-Name Rejection ---


def test_branch_name_generator_and_malicious_inputs_rejected() -> None:
    pub_key = "pub-a1b2c3d4"
    branch = generate_branch_name(prefix="aegis/fix", publication_key=pub_key, incident_id=42)
    assert pub_key in branch
    assert validate_branch_name(branch, publication_key=pub_key, required_prefix="aegis/fix") == branch

    malicious = [
        "",
        f"aegis/fix/../{pub_key}",
        f"refs/heads/{pub_key}",
        "main",
        "master",
        "HEAD",
        f"aegis/fix/{pub_key} --force",
        f"aegis/fix/{pub_key}\x00evil",
        f"aegis/fix/{pub_key}\nnewline",
        f"aegis/fix/@{{{pub_key}}}",
        f"aegis/fix/{pub_key}.lock",
        f"aegis/fix//{pub_key}",
        "aegis/fix/missing-key-entirely",
        "aegis/fix/" + ("a" * 130) + pub_key,
    ]
    for bad in malicious:
        with pytest.raises(BranchNameError):
            validate_branch_name(bad, publication_key=pub_key)


# --- 5. D9 PR Body Builder with Hostile Input & Runtime-Built Fake Secrets ---


def test_pr_body_builder_sanitizes_hostile_input_and_redacts_secrets() -> None:
    fake_openai = "sk-" + "proj-G3PrBodySecretSentinel0123456789abcd"
    fake_gh = "ghp_" + "G3PrBodyGitHubToken0123456789abcdef"
    huge_hostile = (
        f"<script>alert(1)</script> <img src=x onerror=pwn> "
        f"Hey @octocat and @admin please see #123 and #999! "
        f"[click here](https://evil.example/phish) https://evil.example/raw "
        f"secret={fake_openai} gh={fake_gh} " + ("A" * 100_000)
    )
    body = build_pr_body(
        PrBodyInput(
            publication_key="pub-g3-001",
            incident_id=12,
            incident_title=huge_hostile,
            primary_service="demo-shop",
            investigation_id=34,
            root_cause_summary=huge_hostile,
            proposal_id=56,
            patch_version_id=78,
            patch_version_number=1,
            remediation_summary=huge_hostile,
            risk_level="LOW",
            changed_files=("app/pricing.py",),
            validation_run_id=90,
            validation_outcome="VERIFIED_WITH_WARNINGS",
            isolation_mode="docker_hardened_dev",
            development_only_isolation=True,
            validation_warnings=(huge_hostile,),
            base_branch="main",
            base_commit_sha=_BASE_SHA,
            published_commit_sha="2" * 40,
            patch_sha256=_PATCH_SHA,
            report_sha256="c" * 64,
        )
    )
    assert len(body) <= 32_768
    assert "<script>" not in body
    assert "<img " not in body
    assert "@octocat" not in body
    assert "@admin" not in body
    assert "#123" not in body
    assert "#999" not in body
    assert "https://evil.example" not in body
    assert fake_openai not in body
    assert fake_gh not in body
    assert "Development-Only Isolation Notice" in body
    assert "HUMAN_DEV_ISOLATION_ACK" in body
    assert "never** merges, approves, or deploys" in body
    assert "pub-g3-001" in body
    assert _PATCH_SHA in body


# --- 6. Static Guard: Zero datetime.now() Calls in G3 Pure Modules ---


def test_g3_pure_modules_never_call_datetime_now() -> None:
    github_dir = Path(__file__).resolve().parents[2] / "app" / "github"
    for name in ("eligibility.py", "authorization.py", "lifecycle.py", "branch_policy.py", "pr_body.py"):
        src = (github_dir / name).read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("now", "utcnow"):
                raise AssertionError(f"Forbidden datetime.{node.attr}() call in pure module {name}")
