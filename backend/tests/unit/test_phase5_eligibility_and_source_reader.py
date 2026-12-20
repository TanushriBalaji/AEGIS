"""Phase 5 Milestone 3 unit tests: eligibility policy, fail-closed base-commit derivation,
sensitive-area matcher, and safe base-commit source reader (D2/D3).
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess

import pytest

from app.code_intelligence.provider import LocalGitProvider
from app.detection.clock import FixedClock
from app.investigation.git_runner import RestrictedGitRunner
from app.models.investigation import (
    InvestigationConfidence,
    InvestigationStatus,
    RepositoryIndexStatus,
)
from app.models.remediation import EligibilityStatus
from app.remediation.eligibility import (
    BaseCommitDerivation,
    EligibilityInput,
    derive_base_commit,
    evaluate_eligibility,
)
from app.remediation.sensitive_policy import PolicyConfig, evaluate_sensitive_areas
from app.remediation.source_reader import (
    BaseCommitSourceReader,
    SourceReadError,
    SourceReadSecurityError,
    VersionVerificationResult,
    compute_directory_sha256_manifest,
    validate_safe_repo_path,
)

FIXED_NOW = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
CLOCK = FixedClock(FIXED_NOW)
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40


def _git(repo_dir: Path, args: list[str]) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "test@aegis.local",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "test@aegis.local",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        shell=False,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def _make_git_repo(tmp_path: Path, name: str = "sample-repo") -> tuple[Path, dict[str, str]]:
    repo_dir = tmp_path / name
    repo_dir.mkdir(parents=True)
    _git(repo_dir, ["init", "-b", "main"])
    _git(repo_dir, ["config", "user.name", "Test Bot"])
    _git(repo_dir, ["config", "user.email", "test@aegis.local"])
    _git(repo_dir, ["config", "core.autocrlf", "false"])

    (repo_dir / "app").mkdir()
    (repo_dir / "app" / "pricing.py").write_text(
        "def calculate_order_discount(subtotal, customer):\n    return subtotal * customer.discount_bps\n",
        encoding="utf-8",
    )
    (repo_dir / "app" / "helper.py").write_text("def fmt(x):\n    return str(x)\n", encoding="utf-8")
    _git(repo_dir, ["add", "."])
    _git(repo_dir, ["commit", "-m", "initial commit"])
    c1 = _git(repo_dir, ["rev-parse", "HEAD"])

    # Commit 2: modifies only app/helper.py (leaves app/pricing.py byte-identical to c1)
    (repo_dir / "app" / "helper.py").write_text("def fmt(x):\n    return f'[{x}]'\n", encoding="utf-8")
    _git(repo_dir, ["add", "app/helper.py"])
    _git(repo_dir, ["commit", "-m", "touch helper only"])
    c2 = _git(repo_dir, ["rev-parse", "HEAD"])

    # Commit 3: modifies app/pricing.py (makes c1 stale for app/pricing.py)
    (repo_dir / "app" / "pricing.py").write_text(
        "def calculate_order_discount(subtotal, customer):\n    if customer is None:\n        return 0\n    return subtotal * customer.discount_bps\n",
        encoding="utf-8",
    )
    _git(repo_dir, ["add", "app/pricing.py"])
    _git(repo_dir, ["commit", "-m", "modify pricing"])
    c3 = _git(repo_dir, ["rev-parse", "HEAD"])

    # Commit 4: adds a binary file and an oversized file
    (repo_dir / "app" / "blob.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    (repo_dir / "app" / "big.txt").write_text("x" * 2048, encoding="utf-8")
    _git(repo_dir, ["add", "."])
    _git(repo_dir, ["commit", "-m", "add binary and large file"])
    c4 = _git(repo_dir, ["rev-parse", "HEAD"])

    return repo_dir, {"c1": c1, "c2": c2, "c3": c3, "c4": c4}


def _eligible_input(**overrides: object) -> EligibilityInput:
    base = EligibilityInput(
        incident_id=10,
        investigation_id=20,
        investigation_incident_id=10,
        investigation_status=InvestigationStatus.COMPLETED,
        hypothesis_id=30,
        hypothesis_confidence=InvestigationConfidence.HIGH,
        has_confirm_root_cause_feedback=False,
        repository_id=1,
        repository_index_status=RepositoryIndexStatus.READY,
        repository_indexed_commit=COMMIT_A,
        cited_files=("app/pricing.py",),
        cited_symbols=("calculate_order_discount",),
        base_commit_derivation=BaseCommitDerivation(commit_hash=COMMIT_A, distinct_commits=(COMMIT_A,)),
        version_verification=VersionVerificationResult(
            verified=True,
            reason="ok",
            base_commit=COMMIT_A,
            indexed_commit=COMMIT_A,
            is_exact_match=True,
            is_verified_ancestor=True,
        ),
        has_admin_security_override=False,
    )
    return EligibilityInput(**{**base.__dict__, **overrides})


# --- Fail-closed base-commit derivation ---


def test_derive_base_commit_succeeds_when_all_citations_agree() -> None:
    res = derive_base_commit(
        hypothesis_code_references=[
            {"file_path": "app/pricing.py", "commit_hash": COMMIT_A},
            {"file_path": "app/store.py", "commit_hash": COMMIT_A},
        ],
        source_code_evidence_commits=[COMMIT_A, COMMIT_A],
    )
    assert res.ok is True
    assert res.commit_hash == COMMIT_A


def test_derive_base_commit_fails_closed_on_disagreement() -> None:
    res = derive_base_commit(
        hypothesis_code_references=[{"file_path": "app/pricing.py", "commit_hash": COMMIT_A}],
        source_code_evidence_commits=[COMMIT_B],
    )
    assert res.ok is False
    assert res.commit_hash is None
    assert "disagree" in (res.error or "").lower()

    decision = evaluate_eligibility(_eligible_input(base_commit_derivation=res), clock=CLOCK)
    assert decision.eligible is False
    assert decision.status == EligibilityStatus.REPOSITORY_VERSION_MISMATCH


def test_derive_base_commit_fails_closed_on_missing_or_invalid_hash() -> None:
    missing = derive_base_commit(hypothesis_code_references=[{"file_path": "app/pricing.py"}])
    assert missing.ok is False
    assert evaluate_eligibility(_eligible_input(base_commit_derivation=missing), clock=CLOCK).status == (
        EligibilityStatus.REPOSITORY_VERSION_MISMATCH
    )

    invalid = derive_base_commit(hypothesis_code_references=[{"commit_hash": "not-a-hex-sha"}])
    assert invalid.ok is False
    assert evaluate_eligibility(_eligible_input(base_commit_derivation=invalid), clock=CLOCK).status == (
        EligibilityStatus.REPOSITORY_VERSION_MISMATCH
    )


# --- Every EligibilityStatus state & confidence/security rules ---


def test_eligibility_all_states() -> None:
    # 1. ELIGIBLE
    ok = evaluate_eligibility(_eligible_input(), clock=CLOCK)
    assert ok.eligible is True
    assert ok.status == EligibilityStatus.ELIGIBLE
    assert ok.evaluated_at == FIXED_NOW

    # 2. REJECTED (incident mismatch)
    mismatch = evaluate_eligibility(_eligible_input(investigation_incident_id=999), clock=CLOCK)
    assert mismatch.eligible is False
    assert mismatch.status == EligibilityStatus.REJECTED

    # 3. INVESTIGATION_INCOMPLETE
    incomplete = evaluate_eligibility(
        _eligible_input(investigation_status=InvestigationStatus.RUNNING), clock=CLOCK
    )
    assert incomplete.eligible is False
    assert incomplete.status == EligibilityStatus.INVESTIGATION_INCOMPLETE

    # 4. NEEDS_MORE_EVIDENCE (no hypothesis or no cited files)
    no_hyp = evaluate_eligibility(
        _eligible_input(hypothesis_id=None, hypothesis_confidence=None), clock=CLOCK
    )
    assert no_hyp.status == EligibilityStatus.NEEDS_MORE_EVIDENCE
    no_files = evaluate_eligibility(_eligible_input(cited_files=()), clock=CLOCK)
    assert no_files.status == EligibilityStatus.NEEDS_MORE_EVIDENCE

    # 5. INSUFFICIENT_CONFIDENCE (LOW, INSUFFICIENT, and MEDIUM without CONFIRM_ROOT_CAUSE)
    assert (
        evaluate_eligibility(
            _eligible_input(hypothesis_confidence=InvestigationConfidence.LOW), clock=CLOCK
        ).status
        == EligibilityStatus.INSUFFICIENT_CONFIDENCE
    )
    assert (
        evaluate_eligibility(
            _eligible_input(hypothesis_confidence=InvestigationConfidence.INSUFFICIENT), clock=CLOCK
        ).status
        == EligibilityStatus.INSUFFICIENT_CONFIDENCE
    )
    med_unconfirmed = evaluate_eligibility(
        _eligible_input(
            hypothesis_confidence=InvestigationConfidence.MEDIUM,
            has_confirm_root_cause_feedback=False,
        ),
        clock=CLOCK,
    )
    assert med_unconfirmed.eligible is False
    assert med_unconfirmed.status == EligibilityStatus.INSUFFICIENT_CONFIDENCE

    # MEDIUM WITH human CONFIRM_ROOT_CAUSE -> ELIGIBLE
    med_confirmed = evaluate_eligibility(
        _eligible_input(
            hypothesis_confidence=InvestigationConfidence.MEDIUM,
            has_confirm_root_cause_feedback=True,
        ),
        clock=CLOCK,
    )
    assert med_confirmed.eligible is True
    assert med_confirmed.status == EligibilityStatus.ELIGIBLE

    # 6. REPOSITORY_VERSION_MISMATCH (repo not READY or version verification failed)
    not_ready = evaluate_eligibility(
        _eligible_input(repository_index_status=RepositoryIndexStatus.INDEXING), clock=CLOCK
    )
    assert not_ready.status == EligibilityStatus.REPOSITORY_VERSION_MISMATCH
    stale = evaluate_eligibility(
        _eligible_input(
            version_verification=VersionVerificationResult(
                verified=False,
                reason="Repository moved ahead and modified app/pricing.py",
                base_commit=COMMIT_A,
                indexed_commit=COMMIT_B,
                is_exact_match=False,
                is_verified_ancestor=True,
                modified_cited_files=("app/pricing.py",),
            )
        ),
        clock=CLOCK,
    )
    assert stale.status == EligibilityStatus.REPOSITORY_VERSION_MISMATCH

    # 7. SECURITY_RESTRICTED (sensitive path or symbol; admin override unlocks)
    sec_path = evaluate_eligibility(_eligible_input(cited_files=("app/auth.py",)), clock=CLOCK)
    assert sec_path.eligible is False
    assert sec_path.status == EligibilityStatus.SECURITY_RESTRICTED

    sec_sym = evaluate_eligibility(_eligible_input(cited_symbols=("verify_access_token",)), clock=CLOCK)
    assert sec_sym.eligible is False
    assert sec_sym.status == EligibilityStatus.SECURITY_RESTRICTED

    sec_overridden = evaluate_eligibility(
        _eligible_input(
            cited_files=("app/auth.py",),
            cited_symbols=("verify_access_token",),
            has_admin_security_override=True,
        ),
        clock=CLOCK,
    )
    assert sec_overridden.eligible is True
    assert sec_overridden.status == EligibilityStatus.ELIGIBLE

    # Forbidden paths (CI, .env, lockfiles, migrations) are always REJECTED even with override
    forbidden = evaluate_eligibility(
        _eligible_input(
            cited_files=(".github/workflows/ci.yml",),
            has_admin_security_override=True,
        ),
        clock=CLOCK,
    )
    assert forbidden.eligible is False
    assert forbidden.status == EligibilityStatus.REJECTED


def test_eligibility_input_has_no_llm_self_certainty_field() -> None:
    """D3: The LLM's own certainty is never an input to eligibility."""
    assert "model_self_certainty" not in EligibilityInput.__dataclass_fields__
    assert "llm_certainty" not in EligibilityInput.__dataclass_fields__


def test_sensitive_policy_covers_forbidden_and_sensitive_categories() -> None:
    policy = PolicyConfig.from_settings()
    for forbidden_target in (
        ".github/workflows/deploy.yml",
        ".env",
        "certs/server.key",
        "backend/requirements.txt",
        "backend/alembic/versions/001_init.py",
        "k8s/deployment.yaml",
    ):
        ev = evaluate_sensitive_areas(paths=[forbidden_target], policy=policy)
        assert ev.has_forbidden_paths is True, f"Expected forbidden: {forbidden_target}"

    for sensitive_target in ("app/auth.py", "auth/login.py", "app/crypto_utils.py", "services/payment_handler.py"):
        ev = evaluate_sensitive_areas(paths=[sensitive_target], policy=policy)
        assert ev.is_restricted is True
        assert ev.has_forbidden_paths is False


def test_sensitive_path_matcher_false_positives_and_strict_overmatches() -> None:
    """Documented matcher behavior: token-boundary matching avoids 'pricing'/'design' FPs,
    while prefix matching (len >= 4) intentionally over-matches 'tokenizer.py' (strict mode).
    """
    policy = PolicyConfig.from_settings()

    # True negatives (false positives avoided by token-boundary matching)
    for benign_path in ("app/pricing.py", "app/design.py", "app/store.py", "services/order_service.py"):
        ev = evaluate_sensitive_areas(paths=[benign_path], policy=policy)
        assert ev.is_restricted is False, f"Unexpected restriction on benign path: {benign_path}"

    # Documented strict over-match: 'tokenizer.py' starts with sensitive token prefix 'token' (len >= 4)
    ev_tok = evaluate_sensitive_areas(paths=["app/tokenizer.py"], policy=policy)
    assert ev_tok.is_restricted is True
    assert ev_tok.has_forbidden_paths is False
    assert any(m.pattern == "token" for m in ev_tok.matches)

    # True positives
    for sensitive_path in ("auth/login.py", "app/auth.py", "security/jwt_utils.py", "billing/payments.py"):
        ev = evaluate_sensitive_areas(paths=[sensitive_path], policy=policy)
        assert ev.is_restricted is True
        assert ev.has_forbidden_paths is False


# --- Safe base-commit source reader & version verification (D2/D3) ---


@pytest.mark.parametrize(
    "bad_path",
    [
        "../secret.py",
        "app/../../etc/passwd",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "app/file\x00.py",
        ".git/config",
        "sub/.git/HEAD",
        "-flag",
        "",
    ],
)
def test_validate_safe_repo_path_rejects_unsafe_paths(bad_path: str) -> None:
    with pytest.raises(SourceReadSecurityError):
        validate_safe_repo_path(bad_path)


def test_source_reader_verifies_versions_symbols_and_keeps_repo_byte_identical(tmp_path: Path) -> None:
    repo_dir, commits = _make_git_repo(tmp_path, "sample-repo")
    before_manifest = compute_directory_sha256_manifest(repo_dir)

    provider = LocalGitProvider(repo_root=tmp_path)
    runner = RestrictedGitRunner(provider=provider)
    reader = BaseCommitSourceReader(git_runner=runner, max_file_bytes=1024)

    # Exact commit match + symbol present
    res_exact = reader.verify_repository_version_and_symbols(
        repo_name="sample-repo",
        base_commit=commits["c1"],
        indexed_commit=commits["c1"],
        cited_files=["app/pricing.py"],
        cited_file_symbols={"app/pricing.py": ["calculate_order_discount"]},
    )
    assert res_exact.verified is True
    assert res_exact.is_exact_match is True

    # Verified ancestor where cited file is byte-identical (c1 -> c2 only touched helper.py)
    res_anc_ok = reader.verify_repository_version_and_symbols(
        repo_name="sample-repo",
        base_commit=commits["c1"],
        indexed_commit=commits["c2"],
        cited_files=["app/pricing.py"],
        cited_file_symbols={"app/pricing.py": ["calculate_order_discount"]},
    )
    assert res_anc_ok.verified is True
    assert res_anc_ok.is_exact_match is False
    assert res_anc_ok.is_verified_ancestor is True

    # Stale repository: c1 -> c3 modified app/pricing.py -> rejected
    res_stale = reader.verify_repository_version_and_symbols(
        repo_name="sample-repo",
        base_commit=commits["c1"],
        indexed_commit=commits["c3"],
        cited_files=["app/pricing.py"],
    )
    assert res_stale.verified is False
    assert "app/pricing.py" in res_stale.modified_cited_files

    # Missing file at base commit -> rejected
    res_missing_file = reader.verify_repository_version_and_symbols(
        repo_name="sample-repo",
        base_commit=commits["c1"],
        indexed_commit=commits["c1"],
        cited_files=["app/does_not_exist.py"],
    )
    assert res_missing_file.verified is False
    assert "app/does_not_exist.py" in res_missing_file.missing_files

    # Missing symbol at base commit -> rejected
    res_missing_sym = reader.verify_repository_version_and_symbols(
        repo_name="sample-repo",
        base_commit=commits["c1"],
        indexed_commit=commits["c1"],
        cited_files=["app/pricing.py"],
        cited_file_symbols={"app/pricing.py": ["nonexistent_function"]},
    )
    assert res_missing_sym.verified is False
    assert "app/pricing.py:nonexistent_function" in res_missing_sym.missing_symbols

    # Binary file refused
    with pytest.raises(SourceReadSecurityError, match="Binary"):
        reader.read_file("sample-repo", commits["c4"], "app/blob.bin")

    # Oversized file refused (> 1024 bytes)
    with pytest.raises(SourceReadSecurityError, match="exceeds limit"):
        reader.read_file("sample-repo", commits["c4"], "app/big.txt")

    # Missing file read raises SourceReadError
    with pytest.raises(SourceReadError):
        reader.read_file("sample-repo", commits["c1"], "app/missing.py")

    # D2: Repository files and .git MUST remain byte-identical after all reads
    after_manifest = compute_directory_sha256_manifest(repo_dir)
    assert after_manifest == before_manifest
