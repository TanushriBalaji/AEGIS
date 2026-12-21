"""Milestone S3 comprehensive pure-logic unit tests (no Docker required)."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import tarfile

import pytest

from app.models.remediation import ProposalStatus
from app.models.validation import (
    FindingComparisonStatus,
    FindingSeverity,
    RegressionClassification,
    TestCaseOutcome,
    ValidationLifecycleStatus,
    ValidationOutcome,
)
from app.remediation.handoff import build_signed_handoff
from app.sandbox.capabilities import (
    ISOLATION_MODE_DOCKER_HARDENED_DEV,
    ISOLATION_MODE_GVISOR,
    DockerCapabilities,
    SandboxIsolationError,
)
from app.sandbox.decision_engine import (
    DecisionInput,
    evaluate_scanner_db_freshness,
    evaluate_validation_decision,
)
from app.sandbox.findings import RawScannerFinding, compare_findings, normalize_finding
from app.sandbox.handoff_verifier import ProposalDbSnapshot, verify_handoff_against_records
from app.sandbox.lifecycle import (
    ALLOWED_VALIDATION_TRANSITIONS,
    InvalidValidationTransitionError,
    is_valid_validation_transition,
    validate_validation_transition,
)
from app.sandbox.profiles import (
    SandboxPolicyError,
    build_scanner_profile,
    resolve_sandbox_profile,
)
from app.sandbox.report_builder import build_validation_report, verify_report_hash
from app.sandbox.tar_validator import (
    TarSecurityError,
    build_safe_tar_bytes,
    extract_safe_tar_to_dict,
    validate_tar_bytes,
)
from app.sandbox.result_classifier import (
    JUnitParseError,
    ParsedTestCase,
    classify_baseline_regression,
    classify_full_suite,
    classify_patched_regression,
    compare_full_suites,
    parse_junit_xml,
)

_SIGNING_KEY = "test-only-phase6-s3-signing-key-32-bytes-minimum!!"
_FIXED_NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
_VALID_DIFF = (
    "--- a/app/pricing.py\n"
    "+++ b/app/pricing.py\n"
    "@@ -1,2 +1,2 @@\n"
    "-def calc(x):\n"
    "-    return x.amount\n"
    "+def calc(x):\n"
    "+    return 0 if x is None else x.amount\n"
)
_PATCHED_HASH = hashlib.sha256(b"def calc(x):\n    return 0 if x is None else x.amount\n").hexdigest()
_DIFF_SHA = hashlib.sha256(_VALID_DIFF.encode("utf-8")).hexdigest()
_TEST_CODE = "def test_repro():\n    assert True\n"
_TEST_SHA = hashlib.sha256(_TEST_CODE.encode("utf-8")).hexdigest()


def _sample_manifest() -> dict:
    return build_signed_handoff(
        proposal_id=10,
        patch_version_id=20,
        version_number=1,
        incident_id=30,
        investigation_id=40,
        hypothesis_id=50,
        repository_id=60,
        base_commit_hash="b764118abcdef01234567890",
        unified_diff=_VALID_DIFF,
        diff_sha256=_DIFF_SHA,
        patched_file_hashes={"app/pricing.py": _PATCHED_HASH},
        regression_tests=[
            {
                "test_id": "t1",
                "file_path": "tests/test_pricing_repro.py",
                "framework": "pytest",
                "defect_description": "NoneType AttributeError",
                "expected_result": "AttributeError on None",
                "why_reproduces": "Calls calc(None)",
                "code": _TEST_CODE,
                "fixtures": [],
                "dependencies": ["pytest"],
                "structural_valid": True,
                "sha256": _TEST_SHA,
            }
        ],
        plan={"allowed_files": ["app/pricing.py"], "target_symbols": ["calc"]},
        risk_assessment={"risk_level": "LOW"},
        validation_results=[{"stage": "SYNTAX_VALIDATION", "passed": True}],
        scan_findings=[],
        uncertainties=[],
        expected_behavior="Handles None gracefully",
        proposal_status="VALIDATED_FOR_SANDBOX",
        signing_key=_SIGNING_KEY,
        generated_at=_FIXED_NOW,
    )


def _sample_snapshot(**overrides) -> ProposalDbSnapshot:
    base = dict(
        proposal_id=10,
        patch_version_id=20,
        version_number=1,
        incident_id=30,
        investigation_id=40,
        hypothesis_id=50,
        repository_id=60,
        repository_name="demo-shop",
        repository_ready=True,
        base_commit_hash="b764118abcdef01234567890",
        proposal_status=ProposalStatus.VALIDATED_FOR_SANDBOX,
        requested_by=1,
        accepted_reviewer_ids=(2,),
    )
    base.update(overrides)
    return ProposalDbSnapshot(**base)


def _caps(*, gvisor: bool = False, seccomp: bool = True, mem: bool = True, pids: bool = True, cpu: bool = True) -> DockerCapabilities:
    return DockerCapabilities(
        server_version="29.8.0",
        os_name="Docker Desktop",
        architecture="x86_64",
        storage_driver="overlayfs",
        cgroup_version="2",
        available_runtimes=("runc", "runsc") if gvisor else ("runc",),
        default_runtime="runc",
        gvisor_available=gvisor,
        seccomp_available=seccomp,
        apparmor_available=False,
        memory_limit_supported=mem,
        swap_limit_supported=mem,
        pids_limit_supported=pids,
        cpu_quota_supported=cpu,
        isolation_mode=ISOLATION_MODE_GVISOR if gvisor else ISOLATION_MODE_DOCKER_HARDENED_DEV,
        development_only=not gvisor,
    )


# ---------------------------------------------------------------------------
# D6: Handoff Verification Tests
# ---------------------------------------------------------------------------


def test_handoff_verifier_accepts_valid_manifest_and_db_snapshot() -> None:
    res = verify_handoff_against_records(
        _sample_manifest(),
        db_snapshot=_sample_snapshot(),
        signing_key=_SIGNING_KEY,
        repo_manifest_commit="b764118abcdef01234567890",
    )
    assert res.passed is True
    assert res.errors == ()
    assert res.repository_name == "demo-shop"
    assert res.changed_files == ("app/pricing.py",)
    assert res.patched_file_hashes == {"app/pricing.py": _PATCHED_HASH}


@pytest.mark.parametrize(
    "field_name,tampered_value",
    [
        ("proposal_id", 999),
        ("patch_version_id", 999),
        ("version_number", 2),
        ("incident_id", 999),
        ("investigation_id", 999),
        ("hypothesis_id", 999),
        ("repository_id", 999),
        ("base_commit_hash", "deadbeef1234567"),
        ("unified_diff", _VALID_DIFF + "# tampered\n"),
        ("diff_sha256", "0" * 64),
        ("artifact_hashes", {"patch.diff": _DIFF_SHA}),
        ("plan", {"allowed_files": ["app/other.py"]}),
        ("code_executed_in_phase5", True),
        ("execution_statement", "executed already"),
        ("manifest_version", "phase6-handoff-v99"),
    ],
)
def test_handoff_verifier_rejects_tampering_on_every_payload_field(field_name: str, tampered_value) -> None:
    m = copy.deepcopy(_sample_manifest())
    m["payload"][field_name] = tampered_value
    res = verify_handoff_against_records(
        m,
        db_snapshot=_sample_snapshot(),
        signing_key=_SIGNING_KEY,
    )
    assert res.passed is False
    assert res.outcome_if_failed == ValidationOutcome.BLOCKED
    assert len(res.errors) >= 1


def test_handoff_verifier_rejects_envelope_signature_and_payload_sha_tamper() -> None:
    m1 = copy.deepcopy(_sample_manifest())
    m1["hmac_sha256"] = "0" * 64
    assert verify_handoff_against_records(m1, db_snapshot=_sample_snapshot(), signing_key=_SIGNING_KEY).passed is False

    m2 = copy.deepcopy(_sample_manifest())
    m2["payload_sha256"] = "f" * 64
    assert verify_handoff_against_records(m2, db_snapshot=_sample_snapshot(), signing_key=_SIGNING_KEY).passed is False


def test_handoff_verifier_enforces_db_status_acceptance_and_reviewer_separation() -> None:
    m = _sample_manifest()
    # Wrong proposal status
    r1 = verify_handoff_against_records(
        m, db_snapshot=_sample_snapshot(proposal_status=ProposalStatus.REVIEW_REQUIRED), signing_key=_SIGNING_KEY
    )
    assert r1.passed is False
    assert any("VALIDATED_FOR_SANDBOX" in e for e in r1.errors)

    # No human acceptance
    r2 = verify_handoff_against_records(
        m, db_snapshot=_sample_snapshot(accepted_reviewer_ids=()), signing_key=_SIGNING_KEY
    )
    assert r2.passed is False
    assert any("ACCEPT_FOR_SANDBOX" in e for e in r2.errors)

    # Separation of duties violation (requester == reviewer)
    r3 = verify_handoff_against_records(
        m,
        db_snapshot=_sample_snapshot(requested_by=7, accepted_reviewer_ids=(7,)),
        signing_key=_SIGNING_KEY,
        require_separate_reviewer=True,
    )
    assert r3.passed is False
    assert any("Separation-of-duties" in e for e in r3.errors)

    # Repo commit mismatch
    r4 = verify_handoff_against_records(
        m,
        db_snapshot=_sample_snapshot(),
        signing_key=_SIGNING_KEY,
        repo_manifest_commit="aaaaaaa11111111",
    )
    assert r4.passed is False
    assert any("repository manifest commit" in e for e in r4.errors)

    # Repo not READY
    r5 = verify_handoff_against_records(
        m, db_snapshot=_sample_snapshot(repository_ready=False), signing_key=_SIGNING_KEY
    )
    assert r5.passed is False
    assert any("READY" in e for e in r5.errors)


# ---------------------------------------------------------------------------
# D2/D4: Sandbox Profiles & Policy
# ---------------------------------------------------------------------------


def test_profiles_enforce_allowlist_and_kernel_controls() -> None:
    prof = resolve_sandbox_profile("python-demo-shop", capabilities=_caps(gvisor=False))
    assert prof.network_mode == "none"
    assert prof.read_only_rootfs is True
    assert prof.cap_drop == ("ALL",)
    assert prof.development_only is True

    scanner = build_scanner_profile(capabilities=_caps(gvisor=False))
    assert scanner.network_mode == "none"
    assert scanner.memory_mb >= 512

    with pytest.raises(SandboxPolicyError):
        resolve_sandbox_profile("unregistered-profile", capabilities=_caps())

    with pytest.raises(SandboxIsolationError, match="seccomp"):
        resolve_sandbox_profile("python-demo-shop", capabilities=_caps(seccomp=False))

    with pytest.raises(SandboxIsolationError, match="pids"):
        resolve_sandbox_profile("python-demo-shop", capabilities=_caps(pids=False))


# ---------------------------------------------------------------------------
# D3: Tar-Stream Security Validator
# ---------------------------------------------------------------------------


def test_tar_validator_roundtrip_and_malicious_entries_rejected() -> None:
    raw = build_safe_tar_bytes({"app/pricing.py": b"x = 1\n", "README.md": b"hi\n"})
    summary = validate_tar_bytes(raw)
    assert summary.file_count == 2
    extracted = extract_safe_tar_to_dict(raw)
    assert extracted["app/pricing.py"] == b"x = 1\n"

    # Helper to craft arbitrary malicious tar
    def _craft(info: tarfile.TarInfo, data: bytes = b"") -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            tf.addfile(info, io.BytesIO(data) if info.isfile() else None)
        return buf.getvalue()

    # Traversal
    t_trav = tarfile.TarInfo(name="../escape.py")
    t_trav.size = 1
    with pytest.raises(TarSecurityError, match="traversal"):
        validate_tar_bytes(_craft(t_trav, b"x"))

    # Absolute path
    t_abs = tarfile.TarInfo(name="/etc/passwd")
    t_abs.size = 1
    with pytest.raises(TarSecurityError, match="Absolute"):
        validate_tar_bytes(_craft(t_abs, b"x"))

    # Symlink out
    t_sym = tarfile.TarInfo(name="link.py")
    t_sym.type = tarfile.SYMTYPE
    t_sym.linkname = "/etc/passwd"
    with pytest.raises(TarSecurityError, match="Symlink"):
        validate_tar_bytes(_craft(t_sym))

    # Hardlink
    t_lnk = tarfile.TarInfo(name="hlink.py")
    t_lnk.type = tarfile.LNKTYPE
    t_lnk.linkname = "/etc/passwd"
    with pytest.raises(TarSecurityError, match="hardlink"):
        validate_tar_bytes(_craft(t_lnk))

    # Character device
    t_dev = tarfile.TarInfo(name="null_dev")
    t_dev.type = tarfile.CHRTYPE
    with pytest.raises(TarSecurityError, match="Device"):
        validate_tar_bytes(_craft(t_dev))

    # Setuid bit
    t_suid = tarfile.TarInfo(name="suid.py")
    t_suid.size = 1
    t_suid.mode = 0o4755
    with pytest.raises(TarSecurityError, match="Setuid"):
        validate_tar_bytes(_craft(t_suid, b"x"))

    # Oversized archive cap
    with pytest.raises(TarSecurityError, match="exceeds cap"):
        validate_tar_bytes(raw, max_bytes=10)


# ---------------------------------------------------------------------------
# D7: JUnit XML Parser & Deterministic Test Classification
# ---------------------------------------------------------------------------


def _make_junit(body: str) -> bytes:
    return f'<?xml version="1.0" encoding="utf-8"?><testsuite name="pytest">{body}</testsuite>'.encode("utf-8")


def test_junit_parser_rejects_xxe_and_parses_cases() -> None:
    with pytest.raises(JUnitParseError, match="DOCTYPE"):
        parse_junit_xml(b'<!DOCTYPE foo [<!ENTITY xxe "boom">]><testsuite/>')

    xml = _make_junit(
        '<testcase classname="tests.test_p" name="test_ok" time="0.01"/>'
        '<testcase classname="tests.test_p" name="test_fail" time="0.02">'
        '<failure type="AttributeError" message="NoneType has no attribute amount">trace</failure>'
        "</testcase>"
    )
    parsed = parse_junit_xml(xml)
    assert parsed.tests_collected == 2
    assert parsed.tests_passed == 1
    assert parsed.tests_failed == 1
    assert len(parsed.junit_sha256) == 64


def test_baseline_and_patched_classification_boundaries() -> None:
    fail_attr = parse_junit_xml(
        _make_junit(
            '<testcase classname="t" name="test_repro" time="0.01">'
            '<failure type="AttributeError" message="NoneType"/>'
            "</testcase>"
        )
    )
    fail_imp = parse_junit_xml(
        _make_junit(
            '<testcase classname="t" name="test_repro" time="0.01">'
            '<failure type="ImportError" message="cannot import foo"/>'
            "</testcase>"
        )
    )
    pass_one = parse_junit_xml(_make_junit('<testcase classname="t" name="test_repro" time="0.01"/>'))
    err_one = parse_junit_xml(
        _make_junit('<testcase classname="t" name="test_repro" time="0.01"><error message="fixture"/></testcase>')
    )
    empty = parse_junit_xml(_make_junit(""))

    # Baseline regression rules
    assert classify_baseline_regression(fail_attr, exit_code=1, expected_failure_text="AttributeError on None") == RegressionClassification.EXPECTED_FAILURE
    assert classify_baseline_regression(pass_one, exit_code=0, expected_failure_text="AttributeError") == RegressionClassification.DEFECT_NOT_REPRODUCED
    assert classify_baseline_regression(fail_imp, exit_code=1, expected_failure_text="AttributeError") == RegressionClassification.UNEXPECTED_FAILURE
    assert classify_baseline_regression(err_one, exit_code=1, expected_failure_text="AttributeError") == RegressionClassification.TEST_ENVIRONMENT_FAILURE
    assert classify_baseline_regression(empty, exit_code=2, expected_failure_text="AttributeError") == RegressionClassification.TEST_ENVIRONMENT_FAILURE
    assert classify_baseline_regression(None, exit_code=137, oom_killed=True) == RegressionClassification.CRASH
    assert classify_baseline_regression(None, exit_code=124, timed_out=True) == RegressionClassification.TIMEOUT

    # Patched regression rules
    assert classify_patched_regression(pass_one, exit_code=0) == RegressionClassification.PASSES
    assert classify_patched_regression(fail_attr, exit_code=1) == RegressionClassification.STILL_FAILS
    assert classify_patched_regression(None, exit_code=137, oom_killed=True) == RegressionClassification.CRASH
    assert classify_patched_regression(None, exit_code=124, timed_out=True) == RegressionClassification.TIMEOUT

    # Full-suite zero baseline tests MUST NEVER be PASSES
    assert classify_full_suite(empty, exit_code=5) == RegressionClassification.NO_BASELINE_TESTS
    assert classify_full_suite(empty, exit_code=0) == RegressionClassification.NO_BASELINE_TESTS
    assert classify_full_suite(pass_one, exit_code=0) == RegressionClassification.PASSES

    # Per-test comparison
    cmp = compare_full_suites(
        [
            ParsedTestCase("t::a", "t", "a", TestCaseOutcome.PASSED, 1.0),
            ParsedTestCase("t::b", "t", "b", TestCaseOutcome.FAILED, 1.0),
            ParsedTestCase("t::c", "t", "c", TestCaseOutcome.FAILED, 1.0),
        ],
        [
            ParsedTestCase("t::a", "t", "a", TestCaseOutcome.FAILED, 1.0),
            ParsedTestCase("t::b", "t", "b", TestCaseOutcome.FAILED, 1.0),
            ParsedTestCase("t::c", "t", "c", TestCaseOutcome.PASSED, 1.0),
        ],
    )
    assert cmp.newly_failing == ("t::a",)
    assert cmp.pre_existing_failing == ("t::b",)
    assert cmp.fixed == ("t::c",)


# ---------------------------------------------------------------------------
# D8 & D9: Findings Comparison & Deterministic Decision Engine
# ---------------------------------------------------------------------------


def test_compare_findings_classifies_new_existing_resolved() -> None:
    f1 = normalize_finding(RawScannerFinding("semgrep", "r1", "a.py", "HIGH", "bad1", "1.116.0", 10))
    f2 = normalize_finding(RawScannerFinding("semgrep", "r2", "b.py", "LOW", "old", "1.116.0", 20))
    f3 = normalize_finding(RawScannerFinding("semgrep", "r3", "c.py", "MEDIUM", "new", "1.116.0", 30))
    diff = compare_findings([f1, f2], [f1, f3])
    by_rule = {f.rule_id: f.comparison_status for f in diff}
    assert by_rule == {
        "r1": FindingComparisonStatus.EXISTING,
        "r2": FindingComparisonStatus.RESOLVED,
        "r3": FindingComparisonStatus.NEW,
    }


def test_decision_engine_all_outcomes_and_dev_only_cap() -> None:
    clock = lambda: _FIXED_NOW
    fresh_db = _FIXED_NOW - timedelta(days=2)

    # 1. Plain VERIFIED only when gVisor + fresh DB + full baseline suite + zero warnings
    d_verified = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_GVISOR,
            development_only_isolation=False,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.PASSES,
            patched_full_suite=RegressionClassification.PASSES,
            scanner_db_updated_at=fresh_db,
        ),
        clock=clock,
    )
    assert d_verified.outcome == ValidationOutcome.VERIFIED
    assert d_verified.phase7_requires_dev_isolation_ack is False

    # 2. Dev-only isolation NEVER yields plain VERIFIED (capped at VERIFIED_WITH_WARNINGS)
    d_dev = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV,
            development_only_isolation=True,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.PASSES,
            patched_full_suite=RegressionClassification.PASSES,
            scanner_db_updated_at=fresh_db,
        ),
        clock=clock,
    )
    assert d_dev.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS
    assert d_dev.phase7_requires_dev_isolation_ack is True
    assert any("DEVELOPMENT_ONLY_ISOLATION" in w for w in d_dev.warnings)

    # 3. Zero baseline tests records warning (even on gVisor)
    d_no_base = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_GVISOR,
            development_only_isolation=False,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.NO_BASELINE_TESTS,
            patched_full_suite=RegressionClassification.NO_BASELINE_TESTS,
            scanner_db_updated_at=fresh_db,
        ),
        clock=clock,
    )
    assert d_no_base.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS
    assert any("NO_BASELINE_TESTS" in w for w in d_no_base.warnings)

    # 4. CANCELLED
    assert evaluate_validation_decision(DecisionInput(cancelled=True, scanner_db_updated_at=fresh_db), clock=clock).outcome == ValidationOutcome.CANCELLED

    # 5. BLOCKED (tamper / inspect / hash / new secret / new critical)
    assert evaluate_validation_decision(DecisionInput(handoff_verified=False, scanner_db_updated_at=fresh_db), clock=clock).outcome == ValidationOutcome.BLOCKED
    assert evaluate_validation_decision(DecisionInput(isolation_inspect_verified=False, scanner_db_updated_at=fresh_db), clock=clock).outcome == ValidationOutcome.BLOCKED
    assert evaluate_validation_decision(DecisionInput(patch_hashes_verified=False, scanner_db_updated_at=fresh_db), clock=clock).outcome == ValidationOutcome.BLOCKED
    new_secret = normalize_finding(RawScannerFinding("gitleaks", "openai", "a.py", "HIGH", "secret", "8.24.2", 1))
    assert evaluate_validation_decision(
        DecisionInput(
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            security_findings=(new_secret,),
            scanner_db_updated_at=fresh_db,
        ),
        clock=clock,
    ).outcome == ValidationOutcome.BLOCKED

    # 6. ENVIRONMENT_FAILURE (timeout, scanner crash, expired DB > 30d)
    assert evaluate_validation_decision(DecisionInput(scanner_crashed=True, scanner_db_updated_at=fresh_db), clock=clock).outcome == ValidationOutcome.ENVIRONMENT_FAILURE
    assert evaluate_validation_decision(
        DecisionInput(
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            scanner_db_updated_at=_FIXED_NOW - timedelta(days=31),
        ),
        clock=clock,
    ).outcome == ValidationOutcome.ENVIRONMENT_FAILURE

    # 7. INCONCLUSIVE (DEFECT_NOT_REPRODUCED / UNEXPECTED_FAILURE)
    assert evaluate_validation_decision(
        DecisionInput(
            baseline_regression=RegressionClassification.DEFECT_NOT_REPRODUCED,
            patched_regression=RegressionClassification.PASSES,
            scanner_db_updated_at=fresh_db,
        ),
        clock=clock,
    ).outcome == ValidationOutcome.INCONCLUSIVE

    # 8. FAILED (patched still fails / newly failing test / new HIGH)
    assert evaluate_validation_decision(
        DecisionInput(
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.STILL_FAILS,
            scanner_db_updated_at=fresh_db,
        ),
        clock=clock,
    ).outcome == ValidationOutcome.FAILED
    assert evaluate_validation_decision(
        DecisionInput(
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            newly_failing_tests=("tests/test_existing.py::test_x",),
            scanner_db_updated_at=fresh_db,
        ),
        clock=clock,
    ).outcome == ValidationOutcome.FAILED


def test_scanner_db_freshness_boundaries() -> None:
    assert evaluate_scanner_db_freshness(_FIXED_NOW - timedelta(days=6, hours=23), now=_FIXED_NOW).is_stale_warning is False
    r_warn = evaluate_scanner_db_freshness(_FIXED_NOW - timedelta(days=8), now=_FIXED_NOW)
    assert r_warn.is_stale_warning is True and r_warn.is_expired_failure is False
    r_exp = evaluate_scanner_db_freshness(_FIXED_NOW - timedelta(days=31), now=_FIXED_NOW)
    assert r_exp.is_expired_failure is True
    assert evaluate_scanner_db_freshness(None, now=_FIXED_NOW).is_expired_failure is True


# ---------------------------------------------------------------------------
# D10 & D11: Exhaustive Lifecycle Matrix & Hashed Report Builder
# ---------------------------------------------------------------------------


def test_validation_lifecycle_exhaustive_matrix() -> None:
    all_statuses = list(ValidationLifecycleStatus)
    for src in all_statuses:
        allowed = ALLOWED_VALIDATION_TRANSITIONS[src]
        for dst in all_statuses:
            if dst in allowed:
                assert is_valid_validation_transition(src, dst) is True
                validate_validation_transition(src, dst)
            else:
                assert is_valid_validation_transition(src, dst) is False
                with pytest.raises(InvalidValidationTransitionError):
                    validate_validation_transition(src, dst)


def test_report_builder_hash_verification_and_tamper_detection() -> None:
    decision = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV,
            development_only_isolation=True,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.NO_BASELINE_TESTS,
            patched_full_suite=RegressionClassification.NO_BASELINE_TESTS,
            scanner_db_updated_at=_FIXED_NOW - timedelta(days=1),
        ),
        clock=lambda: _FIXED_NOW,
    )
    built = build_validation_report(
        validation_run_id=1,
        proposal_id=10,
        patch_version_id=20,
        incident_id=30,
        investigation_id=40,
        repository_name="demo-shop",
        base_commit_hash="b764118",
        profile_name="python-demo-shop",
        isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV,
        development_only_isolation=True,
        decision=decision,
        test_summaries=[{"run_kind": "BASELINE_REGRESSION", "classification": "EXPECTED_FAILURE"}],
        findings=[],
        scanner_manifest={"tools": {"trivy": "0.77.0"}},
        checkout_manifest_sha256="a" * 64,
        patched_diff_sha256="b" * 64,
        generated_at=_FIXED_NOW,
    )
    assert len(built.report_sha256) == 64
    assert built.byte_size <= 65_536
    assert verify_report_hash(built.payload, built.report_sha256) is True

    tampered = copy.deepcopy(built.payload)
    tampered["outcome"] = "VERIFIED"
    assert verify_report_hash(tampered, built.report_sha256) is False


def test_report_lists_pip_audit_as_not_run_requires_network() -> None:
    """S6: pip-audit cannot run offline and must be explicitly recorded as skipped, never passed."""
    decision = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV,
            development_only_isolation=True,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            scanner_db_updated_at=_FIXED_NOW - timedelta(days=1),
        ),
        clock=lambda: _FIXED_NOW,
    )
    built = build_validation_report(
        validation_run_id=2,
        proposal_id=10,
        patch_version_id=20,
        incident_id=30,
        investigation_id=40,
        repository_name="demo-shop",
        base_commit_hash="b764118",
        profile_name="python-demo-shop",
        isolation_mode=ISOLATION_MODE_DOCKER_HARDENED_DEV,
        development_only_isolation=True,
        decision=decision,
        test_summaries=[],
        findings=[],
        scanner_manifest={},
        checkout_manifest_sha256="a" * 64,
        patched_diff_sha256="b" * 64,
        generated_at=_FIXED_NOW,
    )
    assert "pip-audit" not in built.payload["executed_scanners"]
    assert built.payload["executed_scanners"] == ["semgrep", "gitleaks", "trivy"]
    assert "pip-audit" in built.payload["skipped_scanners"]
    assert "not run (requires network)" in built.payload["skipped_scanners"]["pip-audit"]


# ---------------------------------------------------------------------------
# S3 Additions: Explicit Classification, Decision, Tar, and Static Archive Guard
# ---------------------------------------------------------------------------


def test_decision_patched_regression_passes_but_existing_test_regresses_is_failed() -> None:
    """Patched regression passes, but a previously-passing existing test now fails -> FAILED (never VERIFIED)."""
    fresh_db = _FIXED_NOW - timedelta(days=1)
    d = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_GVISOR,
            development_only_isolation=False,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.PASSES,
            patched_full_suite=RegressionClassification.STILL_FAILS,
            newly_failing_tests=("tests/test_orders.py::test_existing_checkout",),
            scanner_db_updated_at=fresh_db,
        ),
        clock=lambda: _FIXED_NOW,
    )
    assert d.outcome == ValidationOutcome.FAILED
    assert d.outcome not in (ValidationOutcome.VERIFIED, ValidationOutcome.VERIFIED_WITH_WARNINGS)


def test_decision_preexisting_failing_tests_not_blamed_on_patch() -> None:
    """Baseline already-failing tests are NOT blamed on the patch when newly_failing_tests is empty."""
    cmp = compare_full_suites(
        [
            ParsedTestCase("tests/test_legacy.py::test_known_broken", "tests.test_legacy", "test_known_broken", TestCaseOutcome.FAILED, 1.0),
            ParsedTestCase("tests/test_ok.py::test_good", "tests.test_ok", "test_good", TestCaseOutcome.PASSED, 1.0),
        ],
        [
            ParsedTestCase("tests/test_legacy.py::test_known_broken", "tests.test_legacy", "test_known_broken", TestCaseOutcome.FAILED, 1.0),
            ParsedTestCase("tests/test_ok.py::test_good", "tests.test_ok", "test_good", TestCaseOutcome.PASSED, 1.0),
        ],
    )
    assert cmp.newly_failing == ()
    assert cmp.pre_existing_failing == ("tests/test_legacy.py::test_known_broken",)

    d = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_GVISOR,
            development_only_isolation=False,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.STILL_FAILS,
            patched_full_suite=RegressionClassification.STILL_FAILS,
            newly_failing_tests=cmp.newly_failing,
            scanner_db_updated_at=_FIXED_NOW - timedelta(days=1),
        ),
        clock=lambda: _FIXED_NOW,
    )
    assert d.outcome == ValidationOutcome.VERIFIED


def test_decision_scanner_db_staleness_warn_and_fail() -> None:
    # 10 days old -> VERIFIED_WITH_WARNINGS with SCANNER_DB_STALE
    d_warn = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_GVISOR,
            development_only_isolation=False,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.PASSES,
            patched_full_suite=RegressionClassification.PASSES,
            scanner_db_updated_at=_FIXED_NOW - timedelta(days=10),
        ),
        clock=lambda: _FIXED_NOW,
    )
    assert d_warn.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS
    assert any("SCANNER_DB_STALE" in w for w in d_warn.warnings)

    # 35 days old -> ENVIRONMENT_FAILURE
    d_fail = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_GVISOR,
            development_only_isolation=False,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.PASSES,
            patched_full_suite=RegressionClassification.PASSES,
            scanner_db_updated_at=_FIXED_NOW - timedelta(days=35),
        ),
        clock=lambda: _FIXED_NOW,
    )
    assert d_fail.outcome == ValidationOutcome.ENVIRONMENT_FAILURE


def test_decision_skipped_required_checks_is_environment_failure() -> None:
    d = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_GVISOR,
            development_only_isolation=False,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            required_checks_skipped=True,
            scanner_db_updated_at=_FIXED_NOW - timedelta(days=1),
        ),
        clock=lambda: _FIXED_NOW,
    )
    assert d.outcome == ValidationOutcome.ENVIRONMENT_FAILURE


def test_decision_no_baseline_tests_records_regression_only_signal() -> None:
    d = evaluate_validation_decision(
        DecisionInput(
            isolation_mode=ISOLATION_MODE_GVISOR,
            development_only_isolation=False,
            baseline_regression=RegressionClassification.EXPECTED_FAILURE,
            patched_regression=RegressionClassification.PASSES,
            baseline_full_suite=RegressionClassification.NO_BASELINE_TESTS,
            patched_full_suite=RegressionClassification.NO_BASELINE_TESTS,
            scanner_db_updated_at=_FIXED_NOW - timedelta(days=1),
        ),
        clock=lambda: _FIXED_NOW,
    )
    assert d.outcome == ValidationOutcome.VERIFIED_WITH_WARNINGS
    assert any("NO_BASELINE_TESTS" in w and "only behavioral test signal" in w for w in d.warnings)


def test_tar_validator_rejects_sparse_huge_uncompressed_and_entry_count_limits() -> None:
    import gzip

    # Entry-count limit
    many_files = {f"f_{i}.txt": b"a" for i in range(6)}
    raw_many = build_safe_tar_bytes(many_files, max_files=10)
    with pytest.raises(TarSecurityError, match="max_files"):
        validate_tar_bytes(raw_many, max_files=5)

    # Highly compressible / sparse-like tar bomb (small compressed archive, huge uncompressed member)
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        payload = b"\x00" * (2 * 1024 * 1024)  # 2 MiB zeros -> tiny when gzipped
        ti = tarfile.TarInfo(name="sparse_bomb.bin")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    gz_bytes = gzip.compress(tar_buf.getvalue())
    assert len(gz_bytes) < 50_000  # compressed size is tiny
    with pytest.raises(TarSecurityError, match="Uncompressed tar size"):
        validate_tar_bytes(gz_bytes, max_bytes=100_000)


def test_static_all_archive_transfers_in_container_runtime_use_tar_validator() -> None:
    """Static AST guard: every put_archive/get_archive in container_runtime.py must use tar_validator."""
    import ast
    from pathlib import Path

    runtime_path = Path(__file__).resolve().parents[2] / "app" / "sandbox" / "container_runtime.py"
    src = runtime_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(runtime_path))

    # Must import tar_validator helpers and must NOT import raw tarfile directly
    imported_tar_helpers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name != "tarfile" for a in node.names), "container_runtime.py must not use raw tarfile"
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "tarfile", "container_runtime.py must not import from tarfile"
            if node.module == "app.sandbox.tar_validator":
                imported_tar_helpers.update(a.name for a in node.names)

    assert {"build_safe_tar_bytes", "extract_safe_tar_to_dict"}.issubset(imported_tar_helpers)

    # Every function calling put_archive must call build_safe_tar_bytes / build_safe_dir_tar_bytes,
    # and every function calling get_archive must call extract_safe_tar_to_dict.
    put_count = 0
    get_count = 0
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
        fn_puts = [
            c for c in calls
            if isinstance(c.func, ast.Attribute) and c.func.attr == "put_archive"
        ]
        fn_gets = [
            c for c in calls
            if isinstance(c.func, ast.Attribute) and c.func.attr == "get_archive"
        ]
        call_names = {
            c.func.id for c in calls if isinstance(c.func, ast.Name)
        }
        if fn_puts:
            put_count += len(fn_puts)
            assert call_names & {"build_safe_tar_bytes", "build_safe_dir_tar_bytes"}
        if fn_gets:
            get_count += len(fn_gets)
            assert "extract_safe_tar_to_dict" in call_names

    assert put_count >= 1
    assert get_count >= 1


def test_static_only_single_locked_function_creates_containers() -> None:
    """Static AST guard: containers.create() may ONLY be called inside _create_locked_container()."""
    import ast
    from pathlib import Path

    app_root = Path(__file__).resolve().parents[2] / "app"
    create_sites: list[tuple[str, str]] = []
    for py_file in sorted(app_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            for node in ast.walk(fn):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "create"
                    and isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "containers"
                ):
                    create_sites.append((py_file.relative_to(app_root).as_posix(), fn.name))

    assert create_sites == [("sandbox/container_runtime.py", "_create_locked_container")]


def test_git_runner_archive_blocks_remote_output_and_exec_options(tmp_path) -> None:
    """S5: RestrictedGitRunner allows read-only archive while blocking --remote, --output, -o, --exec."""
    from app.investigation.git_runner import (
        ARCHIVE_ALLOWLISTED_SUBCOMMANDS,
        GitSecurityError,
        RestrictedGitRunner,
    )

    assert "archive" in ARCHIVE_ALLOWLISTED_SUBCOMMANDS
    for forbidden_cmd in ("commit", "push", "checkout", "apply", "reset", "clean", "merge"):
        assert forbidden_cmd not in ARCHIVE_ALLOWLISTED_SUBCOMMANDS

    runner = RestrictedGitRunner()
    for bad_args in (
        ["--remote=https://example.invalid/repo.git", "HEAD"],
        ["--remote", "ssh://host/repo", "HEAD"],
        ["--output=/tmp/evil.tar", "HEAD"],
        ["-o", "/tmp/evil.tar", "HEAD"],
        ["--exec=sh", "HEAD"],
    ):
        with pytest.raises(GitSecurityError):
            runner._validate_args("archive", bad_args, tmp_path, allow_archive=True)
