"""Milestone S6 real-container offline scanner tests inside ``aegis-sandbox-scanner:1.0.0``.

Executed inside ``sandbox-worker``:
    docker compose exec -T sandbox-worker pytest -m sandbox -v
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.models.validation import (
    FindingComparisonStatus,
    RegressionClassification,
    ValidationOutcome,
)
from app.sandbox.container_runtime import SandboxContainerRuntime, probe_docker_proxy
from app.sandbox.decision_engine import DecisionInput, evaluate_validation_decision
from app.sandbox.profiles import build_scanner_profile
from app.sandbox.scanner_runner import run_baseline_and_patched_scans, scan_tree_offline

pytestmark = pytest.mark.sandbox


def _scanner_runtime_and_profile():
    caps = probe_docker_proxy()
    profile = build_scanner_profile(capabilities=caps)
    return SandboxContainerRuntime(), profile


def _assert_zero_leftovers(runtime: SandboxContainerRuntime) -> None:
    ctrs, vols = runtime.list_aegis_sandbox_resources()
    assert ctrs == []
    assert vols == []


def test_s6_patch_adding_fake_secret_detected_and_masked() -> None:
    runtime, profile = _scanner_runtime_and_profile()
    # Runtime-built fake secret (never a whole literal in source)
    fake_ghp = "ghp_" + "FAKE0123456789abcdefghijklmnopqrstuvwxyz"
    base_files = {"app/config.py": b"API_URL = 'https://example.invalid'\n"}
    patched_files = {
        "app/config.py": (
            f"API_URL = 'https://example.invalid'\n"
            f"TOKEN = '{fake_ghp}'\n"
        ).encode("utf-8")
    }

    now = datetime.now(timezone.utc)
    cmp = run_baseline_and_patched_scans(
        runtime,
        profile,
        base_files=base_files,
        patched_files=patched_files,
        clock=lambda: now,
        execution_id_prefix="s6-sec",
    )
    assert cmp.scanner_crashed is False
    assert cmp.scanner_manifest.get("tools", {}).get("gitleaks")
    assert cmp.scanner_manifest.get("artifacts", {}).get("trivy_db_sha256")
    assert cmp.freshness.is_expired_failure is False

    new_gitleaks = [
        f
        for f in cmp.compared_findings
        if f.scanner == "gitleaks" and f.comparison_status == FindingComparisonStatus.NEW
    ]
    assert len(new_gitleaks) >= 1
    # Raw secret MUST NEVER appear anywhere in normalized findings
    for f in cmp.compared_findings:
        combined = f"{f.rule_id} {f.file_path} {f.description} {f.fingerprint}"
        assert fake_ghp not in combined

    # Decision engine MUST block a patch introducing a new secret
    decision = evaluate_validation_decision(
        DecisionInput(
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            security_findings=cmp.compared_findings,
            scanner_crashed=cmp.scanner_crashed,
            scanner_db_updated_at=cmp.patched.db_updated_at,
        ),
        clock=lambda: now,
    )
    assert decision.outcome == ValidationOutcome.BLOCKED
    _assert_zero_leftovers(runtime)


def test_s6_patch_adding_vulnerable_dependency_pin_detected_offline_by_trivy() -> None:
    runtime, profile = _scanner_runtime_and_profile()
    base_files = {"app/main.py": b"def ok():\n    return 1\n"}
    patched_files = {
        **base_files,
        # Historically known vulnerable pin caught by Trivy's offline DB (zero network)
        "requirements.txt": b"urllib3==1.24.1\n",
    }

    now = datetime.now(timezone.utc)
    cmp = run_baseline_and_patched_scans(
        runtime,
        profile,
        base_files=base_files,
        patched_files=patched_files,
        clock=lambda: now,
        execution_id_prefix="s6-dep",
    )
    assert cmp.scanner_crashed is False
    new_trivy = [
        f
        for f in cmp.compared_findings
        if f.scanner == "trivy" and f.comparison_status == FindingComparisonStatus.NEW
    ]
    assert len(new_trivy) >= 1
    assert any("urllib3" in f.rule_id or "urllib3" in f.description for f in new_trivy)
    _assert_zero_leftovers(runtime)


def test_s6_patch_adding_dangerous_pattern_detected_by_semgrep() -> None:
    runtime, profile = _scanner_runtime_and_profile()
    base_files = {"app/calc.py": b"def compute(x):\n    return int(x)\n"}
    patched_files = {"app/calc.py": b"def compute(x):\n    return eval(x)\n"}

    now = datetime.now(timezone.utc)
    cmp = run_baseline_and_patched_scans(
        runtime,
        profile,
        base_files=base_files,
        patched_files=patched_files,
        clock=lambda: now,
        execution_id_prefix="s6-sg",
    )
    assert cmp.scanner_crashed is False
    new_sg = [
        f
        for f in cmp.compared_findings
        if f.scanner == "semgrep" and f.comparison_status == FindingComparisonStatus.NEW
    ]
    assert any("eval-usage" in f.rule_id for f in new_sg)
    _assert_zero_leftovers(runtime)


def test_s6_existing_findings_not_blamed_and_resolved_findings_tracked() -> None:
    runtime, profile = _scanner_runtime_and_profile()
    base_files = {
        "app/legacy.py": (
            "import hashlib\n"
            "def old_hash(v):\n"
            "    return hashlib.md5(v).hexdigest()\n"
            "def unsafe_eval(s):\n"
            "    return eval(s)\n"
        ).encode("utf-8")
    }
    # Patch removes eval(s) (RESOLVED) while leaving pre-existing hashlib.md5 (EXISTING)
    patched_files = {
        "app/legacy.py": (
            "import hashlib\n"
            "def old_hash(v):\n"
            "    return hashlib.md5(v).hexdigest()\n"
            "def unsafe_eval(s):\n"
            "    return str(s)\n"
        ).encode("utf-8")
    }

    now = datetime.now(timezone.utc)
    cmp = run_baseline_and_patched_scans(
        runtime,
        profile,
        base_files=base_files,
        patched_files=patched_files,
        clock=lambda: now,
        execution_id_prefix="s6-diff",
    )
    assert cmp.scanner_crashed is False
    existing = [f for f in cmp.compared_findings if f.comparison_status == FindingComparisonStatus.EXISTING]
    resolved = [f for f in cmp.compared_findings if f.comparison_status == FindingComparisonStatus.RESOLVED]
    new = [f for f in cmp.compared_findings if f.comparison_status == FindingComparisonStatus.NEW]
    assert any("weak-hash" in f.rule_id for f in existing)
    assert any("eval-usage" in f.rule_id for f in resolved)
    assert new == []

    # Pre-existing findings must NOT fail or block the patch
    decision = evaluate_validation_decision(
        DecisionInput(
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            security_findings=cmp.compared_findings,
            scanner_crashed=cmp.scanner_crashed,
            scanner_db_updated_at=cmp.patched.db_updated_at,
        ),
        clock=lambda: now,
    )
    assert decision.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS
    _assert_zero_leftovers(runtime)


def test_s6_scanner_crash_marks_environment_failure_never_pass() -> None:
    runtime, profile = _scanner_runtime_and_profile()
    res = scan_tree_offline(
        runtime,
        profile,
        tree_files={"app/ok.py": b"x = 1\n"},
        execution_id="s6-crash",
        override_command=["python", "-c", "import sys; sys.exit(13)"],
    )
    assert res.scanner_crashed is True
    assert len(res.scanner_errors) >= 1

    now = datetime.now(timezone.utc)
    decision = evaluate_validation_decision(
        DecisionInput(
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            scanner_crashed=res.scanner_crashed,
            scanner_db_updated_at=now,
        ),
        clock=lambda: now,
    )
    assert decision.outcome == ValidationOutcome.ENVIRONMENT_FAILURE
    _assert_zero_leftovers(runtime)
