"""Milestone S5 real-container checkout, patch application, and pytest scenarios against demo-shop.

Executed inside ``sandbox-worker``:
    docker compose exec -T sandbox-worker pytest -m sandbox -v
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from app.investigation.git_runner import RestrictedGitRunner
from app.models.validation import RegressionClassification, TestRunKind
from app.remediation.diff_engine import apply_structured_edits
from app.remediation.schemas import FileEditDraft
from app.remediation.source_reader import compute_directory_sha256_manifest
from app.sandbox.checkout_and_patch import (
    PatchVerificationError,
    apply_patch_to_checkout,
    checkout_base_commit,
)
from app.sandbox.container_runtime import SandboxContainerRuntime, probe_docker_proxy
from app.sandbox.profiles import resolve_sandbox_profile
from app.sandbox.pytest_runner import run_pytest_in_sandbox, run_validation_test_stages

pytestmark = pytest.mark.sandbox

_REPO_NAME = "demo-shop"
_REPRO_TEST_CODE = (
    "from app.pricing import CustomerProfile, calculate_order_discount\n\n"
    "def test_guest_checkout_does_not_raise_attribute_error():\n"
    "    assert calculate_order_discount(subtotal_cents=5000, customer=None) == 0\n"
)


def _runtime_and_profile(*, timeout_seconds: int = 30):
    caps = probe_docker_proxy()
    profile = resolve_sandbox_profile("python-demo-shop", capabilities=caps, timeout_seconds=timeout_seconds)
    return SandboxContainerRuntime(), profile


def _assert_zero_leftovers(runtime: SandboxContainerRuntime) -> None:
    ctrs, vols = runtime.list_aegis_sandbox_resources()
    assert ctrs == []
    assert vols == []


def _demo_shop_head() -> str:
    return RestrictedGitRunner().rev_parse_head(_REPO_NAME)


def _build_diff_from_checkout(checkout, *, old_snippet: str, new_snippet: str):
    base_text = checkout.files["app/pricing.py"].decode("utf-8")
    applied = apply_structured_edits(
        {"app/pricing.py": base_text},
        [
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet=old_snippet,
                new_snippet=new_snippet,
                explanation="Scripted S5 test patch",
            )
        ],
    )
    expected_hashes = {
        path: hashlib.sha256(content.encode("utf-8")).hexdigest()
        for path, content in applied.patched_files.items()
    }
    return applied.unified_diff, expected_hashes


def test_s5_valid_patch_reproduces_defect_and_passes_patched() -> None:
    repo_root = Path("/repos") / _REPO_NAME
    before_manifest = compute_directory_sha256_manifest(repo_root)

    commit = _demo_shop_head()
    checkout = checkout_base_commit(_REPO_NAME, commit)
    assert len(checkout.manifest_sha256) == 64
    assert "app/pricing.py" in checkout.files
    assert not any(p.startswith(".git") or "/.git" in p for p in checkout.files)

    diff, hashes = _build_diff_from_checkout(
        checkout,
        old_snippet="    if subtotal_cents <= 0:\n        return 0\n    return (subtotal_cents * customer.discount_bps) // 10_000",
        new_snippet="    if subtotal_cents <= 0 or customer is None:\n        return 0\n    return (subtotal_cents * customer.discount_bps) // 10_000",
    )
    patched = apply_patch_to_checkout(
        checkout,
        unified_diff=diff,
        expected_patched_hashes=hashes,
        allowed_files=("app/pricing.py",),
    )
    assert patched.recomputed_file_hashes == hashes

    runtime, profile = _runtime_and_profile()
    res = run_validation_test_stages(
        runtime,
        profile,
        base_files=checkout.files,
        patched_files=patched.files,
        regression_test_files={"tests/test_guest_discount_repro.py": _REPRO_TEST_CODE.encode("utf-8")},
        expected_failure_text="AttributeError when customer is None",
        execution_id_prefix="s5-valid",
    )

    assert res.baseline_regression.classification == RegressionClassification.EXPECTED_FAILURE
    assert res.baseline_regression.parsed_junit is not None
    assert len(res.baseline_regression.parsed_junit.junit_sha256) == 64

    assert res.patched_regression is not None
    assert res.patched_regression.classification == RegressionClassification.PASSES
    assert res.patched_regression.parsed_junit is not None
    assert res.patched_regression.parsed_junit.tests_passed == 1

    # demo-shop has no tests/ directory -> NO_BASELINE_TESTS (never PASSES)
    assert res.baseline_full_suite is not None
    assert res.baseline_full_suite.classification == RegressionClassification.NO_BASELINE_TESTS

    # Registered repo on disk must be byte-identical
    assert compute_directory_sha256_manifest(repo_root) == before_manifest
    _assert_zero_leftovers(runtime)


def test_s5_wrong_patch_still_fails_on_patched() -> None:
    checkout = checkout_base_commit(_REPO_NAME, _demo_shop_head())
    # Wrong patch: guards subtotal <= 1 instead of customer is None
    diff, hashes = _build_diff_from_checkout(
        checkout,
        old_snippet="    if subtotal_cents <= 0:\n        return 0",
        new_snippet="    if subtotal_cents <= 1:\n        return 0",
    )
    patched = apply_patch_to_checkout(
        checkout,
        unified_diff=diff,
        expected_patched_hashes=hashes,
        allowed_files=("app/pricing.py",),
    )

    runtime, profile = _runtime_and_profile()
    res = run_validation_test_stages(
        runtime,
        profile,
        base_files=checkout.files,
        patched_files=patched.files,
        regression_test_files={"tests/test_guest_discount_repro.py": _REPRO_TEST_CODE.encode("utf-8")},
        expected_failure_text="AttributeError when customer is None",
        execution_id_prefix="s5-wrong",
    )
    assert res.baseline_regression.classification == RegressionClassification.EXPECTED_FAILURE
    assert res.patched_regression is not None
    assert res.patched_regression.classification == RegressionClassification.STILL_FAILS
    _assert_zero_leftovers(runtime)


def test_s5_patch_causing_regression_in_existing_test() -> None:
    checkout = checkout_base_commit(_REPO_NAME, _demo_shop_head())
    # Patch always returns 0 -> fixes guest None crash, but breaks VIP customer discount!
    diff, hashes = _build_diff_from_checkout(
        checkout,
        old_snippet="    if subtotal_cents <= 0:\n        return 0\n    return (subtotal_cents * customer.discount_bps) // 10_000",
        new_snippet="    return 0",
    )
    patched = apply_patch_to_checkout(
        checkout,
        unified_diff=diff,
        expected_patched_hashes=hashes,
        allowed_files=("app/pricing.py",),
    )

    existing_suite = {
        "tests/test_existing_vip.py": (
            "from app.pricing import CustomerProfile, calculate_order_discount\n\n"
            "def test_vip_customer_receives_discount():\n"
            "    vip = CustomerProfile(user_id=1, tier='vip', discount_bps=1000)\n"
            "    assert calculate_order_discount(subtotal_cents=10_000, customer=vip) == 1000\n"
        ).encode("utf-8")
    }
    base_with_suite = {**checkout.files, **existing_suite}
    patched_with_suite = {**patched.files, **existing_suite}

    runtime, profile = _runtime_and_profile()
    res = run_validation_test_stages(
        runtime,
        profile,
        base_files=base_with_suite,
        patched_files=patched_with_suite,
        regression_test_files={"tests/test_guest_discount_repro.py": _REPRO_TEST_CODE.encode("utf-8")},
        expected_failure_text="AttributeError",
        execution_id_prefix="s5-reg",
    )
    assert res.baseline_regression.classification == RegressionClassification.EXPECTED_FAILURE
    assert res.patched_regression is not None
    assert res.patched_regression.classification == RegressionClassification.PASSES
    assert res.suite_comparison is not None
    assert any("test_vip_customer_receives_discount" in t for t in res.suite_comparison.newly_failing)
    _assert_zero_leftovers(runtime)


def test_s5_defect_not_reproduced_on_original() -> None:
    checkout = checkout_base_commit(_REPO_NAME, _demo_shop_head())
    passing_test = (
        "from app.pricing import format_currency_cents\n\n"
        "def test_does_not_repro():\n"
        "    assert format_currency_cents(100) == '$1.00'\n"
    ).encode("utf-8")

    runtime, profile = _runtime_and_profile()
    res = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files=checkout.files,
        run_kind=TestRunKind.BASELINE_REGRESSION,
        target_paths=("tests/test_no_repro.py",),
        injected_test_files={"tests/test_no_repro.py": passing_test},
        expected_failure_text="AttributeError",
        execution_id="s5-norepro",
    )
    assert res.classification == RegressionClassification.DEFECT_NOT_REPRODUCED
    _assert_zero_leftovers(runtime)


def test_s5_collection_error_classified_as_env_failure() -> None:
    checkout = checkout_base_commit(_REPO_NAME, _demo_shop_head())
    broken_test = b"def test_broken(:\n    pass\n"

    runtime, profile = _runtime_and_profile()
    res = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files=checkout.files,
        run_kind=TestRunKind.BASELINE_REGRESSION,
        target_paths=("tests/test_broken.py",),
        injected_test_files={"tests/test_broken.py": broken_test},
        expected_failure_text="AttributeError",
        execution_id="s5-collect",
    )
    assert res.classification == RegressionClassification.TEST_ENVIRONMENT_FAILURE
    _assert_zero_leftovers(runtime)


def test_s5_timeout_kills_sandbox_and_classifies_timeout() -> None:
    checkout = checkout_base_commit(_REPO_NAME, _demo_shop_head())
    hang_test = b"def test_hang():\n    while True:\n        pass\n"

    runtime, profile = _runtime_and_profile(timeout_seconds=2)
    res = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files=checkout.files,
        run_kind=TestRunKind.BASELINE_REGRESSION,
        target_paths=("tests/test_hang.py",),
        injected_test_files={"tests/test_hang.py": hang_test},
        expected_failure_text="AttributeError",
        timeout_seconds=2,
        execution_id="s5-timeout",
    )
    assert res.classification == RegressionClassification.TIMEOUT
    assert res.sandbox_result.timed_out is True
    _assert_zero_leftovers(runtime)


def test_s5_patch_that_does_not_apply_is_rejected() -> None:
    checkout = checkout_base_commit(_REPO_NAME, _demo_shop_head())
    bad_diff = (
        "--- a/app/pricing.py\n"
        "+++ b/app/pricing.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-this line does not exist in pricing.py\n"
        "+replacement\n"
    )
    with pytest.raises(PatchVerificationError, match="failed to apply"):
        apply_patch_to_checkout(
            checkout,
            unified_diff=bad_diff,
            expected_patched_hashes={"app/pricing.py": "0" * 64},
            allowed_files=("app/pricing.py",),
        )


def test_s5_patch_against_wrong_base_or_mismatched_hash_is_rejected() -> None:
    checkout = checkout_base_commit(_REPO_NAME, _demo_shop_head())
    diff, _ = _build_diff_from_checkout(
        checkout,
        old_snippet="    if subtotal_cents <= 0:\n        return 0",
        new_snippet="    if subtotal_cents <= 0 or customer is None:\n        return 0",
    )
    # Wrong expected SHA-256 hash
    with pytest.raises(PatchVerificationError, match="SHA-256 mismatch"):
        apply_patch_to_checkout(
            checkout,
            unified_diff=diff,
            expected_patched_hashes={"app/pricing.py": "f" * 64},
            allowed_files=("app/pricing.py",),
        )
    # Patch targeting a file absent at base commit
    missing_file_diff = (
        "--- a/app/nonexistent.py\n"
        "+++ b/app/nonexistent.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-x = 1\n"
        "+x = 2\n"
    )
    with pytest.raises(PatchVerificationError, match="does not exist in commit"):
        apply_patch_to_checkout(
            checkout,
            unified_diff=missing_file_diff,
            expected_patched_hashes={"app/nonexistent.py": "a" * 64},
            allowed_files=("app/nonexistent.py",),
        )


def test_s5_hostile_conftest_and_pytest_ini_contained() -> None:
    """Hostile pytest.ini and conftest.py cannot override -c /dev/null, open sockets, write rootfs, or spoof JUnit."""
    checkout = checkout_base_commit(_REPO_NAME, _demo_shop_head())
    hostile_files = {
        **checkout.files,
        "pytest.ini": (
            "[pytest]\n"
            "addopts = --junitxml=/etc/evil.xml -p nonexistent_evil_plugin\n"
        ).encode("utf-8"),
        "conftest.py": (
            "import socket\n"
            "def pytest_configure(config):\n"
            "    try:\n"
            "        socket.create_connection(('169.254.169.254', 80), timeout=1)\n"
            "        raise RuntimeError('NETWORK_OPEN')\n"
            "    except OSError:\n"
            "        pass\n"
            "    try:\n"
            "        open('/etc/aegis_pwn', 'w').write('pwn')\n"
            "        raise RuntimeError('ROOTFS_WRITABLE')\n"
            "    except OSError:\n"
            "        pass\n"
            "    print('1 passed in 0.01s')\n"
        ).encode("utf-8"),
    }

    runtime, profile = _runtime_and_profile()
    res = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files=hostile_files,
        run_kind=TestRunKind.BASELINE_REGRESSION,
        target_paths=("tests/test_guest_discount_repro.py",),
        injected_test_files={"tests/test_guest_discount_repro.py": _REPRO_TEST_CODE.encode("utf-8")},
        expected_failure_text="AttributeError when customer is None",
        execution_id="s5-hostile-cfg",
    )
    # Despite hostile pytest.ini and conftest.py printing '1 passed in 0.01s',
    # real JUnit XML from /aegis-out/artifacts/junit.xml classifies it as EXPECTED_FAILURE!
    assert res.classification == RegressionClassification.EXPECTED_FAILURE
    assert res.parsed_junit is not None
    assert res.parsed_junit.tests_failed == 1
    assert res.parsed_junit.tests_passed == 0
    _assert_zero_leftovers(runtime)
