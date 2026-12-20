"""Phase 5 Milestone 5 unit tests: D5 8-stage validation pipeline, D6 non-executed
regression test validator, Bandit zero-execution proof, and D7 deterministic risk engine.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.detection.clock import FixedClock
from app.models.remediation import RemediationRiskLevel, ValidationStage
from app.remediation.planner import build_remediation_plan
from app.remediation.risk_engine import RiskAssessmentInput, assess_remediation_risk
from app.remediation.schemas import FileEditDraft, RegressionTestDraft
from app.remediation.regression_test_checker import validate_single_regression_test
from app.remediation.validation_pipeline import run_validation_pipeline

CLOCK = FixedClock(datetime(2026, 12, 19, 13, 0, 0, tzinfo=timezone.utc))
BASE_COMMIT = "b76411889f6a615538e44ca14bb6cececa8bb9ee"
_FAKE_OPENAI_KEY = "sk-" + "proj-FAKE0123456789abcdefghijklmnopqrstuvwxyz"

BASE_PRICING = (
    '"""Pricing helpers."""\n'
    "\n"
    "def calculate_order_discount(subtotal_cents: int, customer) -> int:\n"
    "    if subtotal_cents <= 0:\n"
    "        return 0\n"
    "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
)


def _pricing_plan(allowed_file: str = "app/pricing.py", symbol: str = "calculate_order_discount"):
    return build_remediation_plan(
        base_commit_hash=BASE_COMMIT,
        hypothesis_title="Null ref in pricing",
        hypothesis_summary="customer may be None",
        code_references=[
            {"file_path": allowed_file, "symbol_name": symbol, "commit_hash": BASE_COMMIT}
        ],
    )


def _valid_pricing_edit() -> FileEditDraft:
    return FileEditDraft(
        path="app/pricing.py",
        operation="modify",
        old_snippet=(
            "    if subtotal_cents <= 0:\n"
            "        return 0\n"
            "    return (subtotal_cents * customer.discount_bps) // 10_000"
        ),
        new_snippet=(
            "    if customer is None or subtotal_cents <= 0:\n"
            "        return 0\n"
            "    return (subtotal_cents * customer.discount_bps) // 10_000"
        ),
        explanation="Restore None guard on customer.",
    )


def _valid_pricing_test() -> RegressionTestDraft:
    return RegressionTestDraft(
        test_id="test_null_customer",
        hypothesis_id=1,
        file_path="tests/test_pricing_regression.py",
        defect="AttributeError when customer is None",
        expected_result="Returns 0 without raising",
        code=(
            "from app.pricing import calculate_order_discount\n\n"
            "def test_none_customer_returns_zero() -> None:\n"
            "    assert calculate_order_discount(5000, None) == 0\n"
        ),
        fixtures=[],
        dependencies=["pytest"],
        why_reproduces="Passes customer=None.",
    )


# --- Happy path (all 9 stages pass) ---


def test_validation_pipeline_happy_path_all_9_stages_pass() -> None:
    res = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[_valid_pricing_edit()],
        regression_tests=[_valid_pricing_test()],
        clock=CLOCK,
    )
    assert res.all_passed is True
    assert len(res.stages) == 9
    assert [s.stage_order for s in res.stages] == [1, 2, 3, 4, 5, 6, 7, 8, 9]
    assert all(s.passed for s in res.stages)
    assert res.test_outcomes[0].valid is True
    assert res.test_outcomes[0].requires_phase6_verification is True


# --- Stage B: Path validation (traversal, absolute, drive letter, NUL, symlink, forbidden, sensitive) ---


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.py",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "app/bad\x00.py",
        ".github/workflows/ci.yml",
    ],
)
def test_stage_b_rejects_unsafe_and_forbidden_paths(bad_path: str) -> None:
    edit = FileEditDraft.model_construct(
        path=bad_path,
        operation="modify",
        old_snippet="x = 1",
        new_snippet="x = 2",
        new_content=None,
        explanation="bad path",
    )
    res = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING, bad_path: "x = 1\n"},
        edits=[edit],
        clock=CLOCK,
    )
    stage_b = next(s for s in res.stages if s.stage == ValidationStage.PATH_VALIDATION)
    assert stage_b.passed is False
    assert res.all_passed is False

    if "\x00" in bad_path:
        with pytest.raises(ValueError, match="NUL"):
            FileEditDraft(
                path=bad_path,
                operation="modify",
                old_snippet="x = 1",
                new_snippet="x = 2",
                explanation="bad path",
            )


def test_stage_b_rejects_symlink_and_sensitive_path_without_override() -> None:
    # Symlink target rejected
    res_sym = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[_valid_pricing_edit()],
        symlink_paths=frozenset({"app/pricing.py"}),
        clock=CLOCK,
    )
    stage_b_sym = next(s for s in res_sym.stages if s.stage == ValidationStage.PATH_VALIDATION)
    assert stage_b_sym.passed is False
    assert any(f["code"] == "symlink_target" for f in stage_b_sym.findings)

    # Sensitive path rejected without override, allowed with admin override
    auth_src = "def verify_access_token(token):\n    return bool(token)\n"
    auth_plan = _pricing_plan(allowed_file="app/auth.py", symbol="verify_access_token")
    auth_edit = FileEditDraft(
        path="app/auth.py",
        operation="modify",
        old_snippet="    return bool(token)",
        new_snippet="    return bool(token and token.strip())",
        explanation="Trim token.",
    )
    res_no_ovr = run_validation_pipeline(
        plan=auth_plan,
        base_commit_hash=BASE_COMMIT,
        base_files={"app/auth.py": auth_src},
        edits=[auth_edit],
        has_admin_security_override=False,
        clock=CLOCK,
    )
    assert ValidationStage.PATH_VALIDATION in res_no_ovr.failed_stages

    res_with_ovr = run_validation_pipeline(
        plan=auth_plan,
        base_commit_hash=BASE_COMMIT,
        base_files={"app/auth.py": auth_src},
        edits=[auth_edit],
        has_admin_security_override=True,
        clock=CLOCK,
    )
    assert ValidationStage.PATH_VALIDATION not in res_with_ovr.failed_stages


# --- Stage E: Scope creep & size limits ---


def test_stage_e_rejects_scope_creep_and_size_limits() -> None:
    res_creep = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING, "app/other.py": "a = 1\n"},
        edits=[
            FileEditDraft(
                path="app/other.py",
                operation="modify",
                old_snippet="a = 1",
                new_snippet="a = 2",
                explanation="out of scope",
            )
        ],
        clock=CLOCK,
    )
    stage_e = next(s for s in res_creep.stages if s.stage == ValidationStage.SCOPE_VALIDATION)
    assert stage_e.passed is False
    assert any(f["code"] == "scope_creep" for f in stage_e.findings)

    # Size limits (max_changed_lines & max_patch_bytes)
    res_cap = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[_valid_pricing_edit()],
        max_changed_lines=1,
        max_patch_bytes=20,
        clock=CLOCK,
    )
    stage_e_cap = next(s for s in res_cap.stages if s.stage == ValidationStage.SCOPE_VALIDATION)
    codes = {f["code"] for f in stage_e_cap.findings}
    assert "max_lines_exceeded" in codes
    assert "max_patch_bytes_exceeded" in codes


# --- Stage F: Syntax errors (Tree-sitter + ast.parse) & missing symbol ---


def test_stage_f_rejects_syntax_error_and_missing_target_symbol() -> None:
    res_syn = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:",
                new_snippet="    if subtotal_cents <= 0 def broken(:",
                explanation="broken syntax",
            )
        ],
        clock=CLOCK,
    )
    stage_f = next(s for s in res_syn.stages if s.stage == ValidationStage.SYNTAX_VALIDATION)
    assert stage_f.passed is False
    codes = {f["code"] for f in stage_f.findings}
    assert "tree_sitter_syntax_error" in codes
    assert "ast_syntax_error" in codes

    # Renaming away the expected target symbol fails Stage F
    res_sym = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="def calculate_order_discount(",
                new_snippet="def renamed_fn(",
                explanation="renamed target",
            )
        ],
        clock=CLOCK,
    )
    stage_f_sym = next(s for s in res_sym.stages if s.stage == ValidationStage.SYNTAX_VALIDATION)
    assert stage_f_sym.passed is False
    assert any(f["code"] == "missing_target_symbol" for f in stage_f_sym.findings)


# --- Stage G: Secret insertion, dangerous patterns, Bandit static-only (zero execution!) ---


def test_stage_g_blocks_fake_secret_dangerous_patterns_and_runs_bandit_without_executing(
    tmp_path: Path,
) -> None:
    # 1. Fake secret insertion blocked
    res_sec = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:",
                new_snippet=f'    key = "{_FAKE_OPENAI_KEY}"\n    if subtotal_cents <= 0:',
                explanation="leaked key",
            )
        ],
        clock=CLOCK,
    )
    stage_g_sec = next(s for s in res_sec.stages if s.stage == ValidationStage.SECURITY_SCAN)
    assert stage_g_sec.passed is False
    assert any(f["code"] == "secret_insertion" for f in stage_g_sec.findings)

    # 2. Bandit + dangerous patterns run WITHOUT executing module-level sentinel code
    marker = tmp_path / "bandit_must_not_execute.txt"
    base_with_sentinel = (
        f"from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('EXECUTED')\n"
        "def calculate_order_discount(subtotal_cents: int, customer) -> int:\n"
        "    if subtotal_cents <= 0:\n"
        "        return 0\n"
        "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
    )
    res_bandit = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": base_with_sentinel},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:",
                new_snippet='    eval("1+1")\n    if subtotal_cents <= 0:',
                explanation="dangerous eval",
            )
        ],
        clock=CLOCK,
    )
    stage_g = next(s for s in res_bandit.stages if s.stage == ValidationStage.SECURITY_SCAN)
    assert stage_g.passed is False
    codes = {f["code"] for f in stage_g.findings}
    assert "dangerous_call_eval" in codes
    assert any(c.startswith("bandit_") for c in codes)
    # CRITICAL PROOF: generated/patched file was NEVER executed or imported!
    assert not marker.exists()


# --- Stage H: Quality checks (duplicate, empty, whitespace-only, mass reformat, TODO) ---


def test_stage_h_rejects_duplicate_empty_whitespace_and_mass_reformat() -> None:
    # Duplicate edit targeting the same snippet
    res_dup = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[_valid_pricing_edit(), _valid_pricing_edit()],
        clock=CLOCK,
    )
    stage_h_dup = next(s for s in res_dup.stages if s.stage == ValidationStage.QUALITY_CHECK)
    assert any(f["code"] == "duplicate_edit" for f in stage_h_dup.findings)

    # Empty / no-op edit
    res_noop = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:",
                new_snippet="    if subtotal_cents <= 0:",
                explanation="noop",
            )
        ],
        clock=CLOCK,
    )
    stage_h_noop = next(s for s in res_noop.stages if s.stage == ValidationStage.QUALITY_CHECK)
    assert any(f["code"] == "empty_noop_edit" for f in stage_h_noop.findings)

    # Whitespace-only churn
    res_ws = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:",
                new_snippet="    if   subtotal_cents  <=  0:",
                explanation="ws only",
            )
        ],
        clock=CLOCK,
    )
    stage_h_ws = next(s for s in res_ws.stages if s.stage == ValidationStage.QUALITY_CHECK)
    assert any(f["code"] == "whitespace_only_churn" for f in stage_h_ws.findings)

    # Mass reformatting (>80% of >=20 lines and >30 changed lines)
    long_base = "def calculate_order_discount(x, c):\n" + "".join(f"    v{i} = {i}\n" for i in range(25)) + "    return v0\n"
    long_new = "def calculate_order_discount(x, c):\n" + "".join(f"    w{i} = {i + 1}\n" for i in range(25)) + "    return w0\n"
    res_mass = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": long_base},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet=long_base,
                new_snippet=long_new,
                explanation="rewrite whole file",
            )
        ],
        clock=CLOCK,
    )
    stage_h_mass = next(s for s in res_mass.stages if s.stage == ValidationStage.QUALITY_CHECK)
    assert any(f["code"] == "mass_reformatting" for f in stage_h_mass.findings)


# --- Stage 9 (D6): Regression test static validation ---


def test_regression_test_validator_rules_without_execution() -> None:
    # No assertions -> invalid
    no_assert = RegressionTestDraft(
        test_id="t_no_assert",
        file_path="tests/test_x.py",
        defect="d",
        expected_result="e",
        code="from app.pricing import calculate_order_discount\ndef test_x():\n    calculate_order_discount(10, None)\n",
        why_reproduces="w",
    )
    out = validate_single_regression_test(no_assert, target_symbols=["calculate_order_discount"])
    assert out.valid is False
    assert any("assert" in i.lower() for i in out.issues)

    # Forbidden subprocess / network import + sleep > 1s + write outside tmp_path -> invalid
    bad_ops = RegressionTestDraft(
        test_id="t_bad_ops",
        file_path="tests/test_bad.py",
        defect="d",
        expected_result="e",
        code=(
            "import subprocess\nimport time\nfrom app.pricing import calculate_order_discount\n"
            "def test_bad():\n"
            "    time.sleep(5)\n"
            "    open('/tmp/evil.txt', 'w').write('x')\n"
            "    assert calculate_order_discount(10, None) == 0\n"
        ),
        why_reproduces="w",
    )
    out_bad = validate_single_regression_test(bad_ops, target_symbols=["calculate_order_discount"])
    assert out_bad.valid is False
    joined = " ".join(out_bad.issues).lower()
    assert "subprocess" in joined
    assert "sleep" in joined
    assert "tmp_path" in joined

    # Undeclared third-party import -> invalid
    bad_imp = RegressionTestDraft(
        test_id="t_bad_imp",
        file_path="tests/test_imp.py",
        defect="d",
        expected_result="e",
        code="import totally_nonexistent_pkg\nfrom app.pricing import calculate_order_discount\ndef test_x():\n    assert calculate_order_discount(10, None) == 0\n",
        why_reproduces="w",
    )
    out_imp = validate_single_regression_test(bad_imp, target_symbols=["calculate_order_discount"])
    assert out_imp.valid is False
    assert any("import" in i.lower() for i in out_imp.issues)

    # Writing inside tmp_path with pytest.raises IS valid
    good_tmp = RegressionTestDraft(
        test_id="t_good_tmp",
        file_path="tests/test_tmp.py",
        defect="d",
        expected_result="e",
        code=(
            "import pytest\nfrom app.pricing import calculate_order_discount\n"
            "def test_with_tmp(tmp_path):\n"
            "    (tmp_path / 'sample.txt').write_text('ok')\n"
            "    with pytest.raises(TypeError):\n"
            "        calculate_order_discount('bad', None)\n"
        ),
        why_reproduces="w",
    )
    out_good = validate_single_regression_test(good_tmp, target_symbols=["calculate_order_discount"])
    assert out_good.valid is True
    assert out_good.requires_phase6_verification is True


# --- D7 Deterministic Risk Engine boundaries ---


def test_risk_engine_every_category_and_boundary() -> None:
    assert "llm_risks" not in RiskAssessmentInput.__dataclass_fields__

    # LOW: 1 file (0.05) + 5 lines (0.05) = 0.10 < 0.25
    low = assess_remediation_risk(
        RiskAssessmentInput(changed_files=("app/pricing.py",), changed_lines_count=5),
        clock=CLOCK,
    )
    assert low.risk_level == RemediationRiskLevel.LOW
    assert low.risk_score == 0.10
    assert low.auto_advance_blocked is False
    assert low.required_reviewers == 1

    # MEDIUM: 2 files (0.12) + 30 lines (0.12) + exception change (0.10) = 0.34 in [0.25, 0.50)
    med = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/pricing.py", "app/store.py"),
            changed_lines_count=30,
            base_files={"app/pricing.py": "def f(x):\n    return x\n"},
            patched_files={"app/pricing.py": "def f(x):\n    try:\n        return x\n    except ValueError:\n        return 0\n"},
        ),
        clock=CLOCK,
    )
    assert med.risk_level == RemediationRiskLevel.MEDIUM
    assert med.risk_score == 0.34
    assert med.auto_advance_blocked is False

    # HIGH: sensitive path floor (+0.30) + 1 file (0.05) + 5 lines (0.05) = 0.40, floored to HIGH
    high_sens = assess_remediation_risk(
        RiskAssessmentInput(changed_files=("app/auth.py",), changed_lines_count=5),
        clock=CLOCK,
    )
    assert high_sens.risk_level == RemediationRiskLevel.HIGH
    assert high_sens.auto_advance_blocked is False

    # HIGH by score: 4 files (0.22) + 100 lines (0.20) + public sig change (0.20) = 0.62 in [0.50, 0.75)
    high_score = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/a.py", "app/b.py", "app/c.py", "app/d.py"),
            changed_lines_count=100,
            base_files={"app/a.py": "def compute(a):\n    return a\n"},
            patched_files={"app/a.py": "def compute(a, b):\n    return a + b\n"},
        ),
        clock=CLOCK,
    )
    assert high_score.risk_level == RemediationRiskLevel.HIGH
    assert high_score.risk_score == 0.62

    # CRITICAL by blocking security scan -> auto_advance_blocked=True, 2 reviewers
    crit_sec = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/pricing.py",),
            changed_lines_count=3,
            security_findings=({"code": "bandit_B307", "severity": "HIGH", "message": "eval"},),
        ),
        clock=CLOCK,
    )
    assert crit_sec.risk_level == RemediationRiskLevel.CRITICAL
    assert crit_sec.auto_advance_blocked is True
    assert crit_sec.required_reviewers == 2

    # CRITICAL by dependency/schema change
    crit_dep = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/pricing.py",),
            changed_lines_count=3,
            dependency_changed=True,
        ),
        clock=CLOCK,
    )
    assert crit_dep.risk_level == RemediationRiskLevel.CRITICAL
    assert crit_dep.auto_advance_blocked is True


def test_stage_e_size_limits_exact_boundary() -> None:
    """Verify max_files, max_changed_lines, and max_patch_bytes pass at exact cap and fail at cap - 1."""
    baseline = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[_valid_pricing_edit()],
        clock=CLOCK,
    )
    assert baseline.applied_patch is not None
    exact_lines = baseline.applied_patch.changed_lines_count
    exact_bytes = baseline.applied_patch.patch_bytes

    # Exactly at limits -> Stage E passes
    at_limit = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[_valid_pricing_edit()],
        max_files=1,
        max_changed_lines=exact_lines,
        max_patch_bytes=exact_bytes,
        clock=CLOCK,
    )
    assert ValidationStage.SCOPE_VALIDATION not in at_limit.failed_stages

    # One below line limit -> Stage E fails
    below_lines = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[_valid_pricing_edit()],
        max_files=1,
        max_changed_lines=exact_lines - 1,
        max_patch_bytes=exact_bytes,
        clock=CLOCK,
    )
    stage_e_lines = next(s for s in below_lines.stages if s.stage == ValidationStage.SCOPE_VALIDATION)
    assert any(f["code"] == "max_lines_exceeded" for f in stage_e_lines.findings)

    # One below byte limit -> Stage E fails
    below_bytes = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[_valid_pricing_edit()],
        max_files=1,
        max_changed_lines=exact_lines,
        max_patch_bytes=exact_bytes - 1,
        clock=CLOCK,
    )
    stage_e_bytes = next(s for s in below_bytes.stages if s.stage == ValidationStage.SCOPE_VALIDATION)
    assert any(f["code"] == "max_patch_bytes_exceeded" for f in stage_e_bytes.findings)

    # File count limit: 2 files with max_files=1 fails
    two_file_plan = build_remediation_plan(
        base_commit_hash=BASE_COMMIT,
        hypothesis_title="Two files",
        hypothesis_summary="Summary",
        code_references=[
            {"file_path": "app/pricing.py", "symbol_name": "calculate_order_discount", "commit_hash": BASE_COMMIT},
            {"file_path": "app/store.py", "commit_hash": BASE_COMMIT},
        ],
    )
    over_files = run_validation_pipeline(
        plan=two_file_plan,
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING, "app/store.py": "X = 1\n"},
        edits=[
            _valid_pricing_edit(),
            FileEditDraft(path="app/store.py", operation="modify", old_snippet="X = 1", new_snippet="X = 2", explanation="e"),
        ],
        max_files=1,
        clock=CLOCK,
    )
    stage_e_files = next(s for s in over_files.stages if s.stage == ValidationStage.SCOPE_VALIDATION)
    assert any(f["code"] == "max_files_exceeded" for f in stage_e_files.findings)


@pytest.mark.parametrize(
    ("label", "injected_line"),
    [
        ("eval", '    eval("1+1")'),
        ("exec", '    exec("x = 1")'),
        ("subprocess", "    import subprocess\n    subprocess.run(['ls'])"),
        ("os_system", "    import os\n    os.system('id')"),
        ("pickle", "    import pickle\n    pickle.loads(b'')"),
        ("shell_true", "    opts = dict(shell=True)"),
        ("tls_verify_false", "    opts = dict(verify=False)"),
        ("chmod_777", "    import os\n    os.chmod('/tmp/x', 0o777)"),
        ("hardcoded_password", '    password = "SuperSecretPassword123"'),
        ("new_network_import", "    import requests"),
    ],
)
def test_stage_g_blocks_each_dangerous_pattern(label: str, injected_line: str) -> None:
    res = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:",
                new_snippet=f"{injected_line}\n    if customer is None or subtotal_cents <= 0:",
                explanation=f"test {label}",
            )
        ],
        clock=CLOCK,
    )
    stage_g = next(s for s in res.stages if s.stage == ValidationStage.SECURITY_SCAN)
    assert stage_g.passed is False, f"Expected Stage G to block dangerous pattern '{label}'"


def test_stage_g_existing_base_secret_does_not_block_unrelated_edit_while_added_secret_does() -> None:
    """A pre-existing secret on an untouched line of the base file must not block an unrelated
    edit, whereas a secret added by the patch itself MUST block Stage G.
    """
    fake_secret = _FAKE_OPENAI_KEY
    base_with_existing_secret = f'# legacy_comment = "{fake_secret}"\n' + BASE_PRICING

    # Unrelated edit to calculate_order_discount -> Stage G passes (only scans added lines)
    res_unrelated = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": base_with_existing_secret},
        edits=[_valid_pricing_edit()],
        clock=CLOCK,
    )
    stage_g_unrelated = next(s for s in res_unrelated.stages if s.stage == ValidationStage.SECURITY_SCAN)
    assert stage_g_unrelated.passed is True

    # Adding a fake secret in the patch -> Stage G blocks
    res_added = run_validation_pipeline(
        plan=_pricing_plan(),
        base_commit_hash=BASE_COMMIT,
        base_files={"app/pricing.py": BASE_PRICING},
        edits=[
            FileEditDraft(
                path="app/pricing.py",
                operation="modify",
                old_snippet="    if subtotal_cents <= 0:",
                new_snippet=f'    token = "{fake_secret}"\n    if customer is None or subtotal_cents <= 0:',
                explanation="adds secret",
            )
        ],
        clock=CLOCK,
    )
    stage_g_added = next(s for s in res_added.stages if s.stage == ValidationStage.SECURITY_SCAN)
    assert stage_g_added.passed is False
    assert any(f["code"] == "secret_insertion" for f in stage_g_added.findings)


def test_risk_engine_exact_score_boundaries() -> None:
    """Test exact category transitions around 0.25 (LOW/MEDIUM), 0.50 (MEDIUM/HIGH), 0.75 (HIGH/CRITICAL)."""
    # 0.24 -> LOW (2 files 0.12 + 30 lines 0.12 = 0.24)
    r_024 = assess_remediation_risk(
        RiskAssessmentInput(changed_files=("app/a.py", "app/b.py"), changed_lines_count=30),
        clock=CLOCK,
    )
    assert r_024.risk_score == 0.24
    assert r_024.risk_level == RemediationRiskLevel.LOW

    # 0.25 -> MEDIUM (1 file 0.05 + 5 lines 0.05 + non-high security warning 0.15 = 0.25)
    r_025 = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/a.py",),
            changed_lines_count=5,
            security_findings=({"code": "new_dependency", "severity": "MEDIUM", "message": "warn"},),
        ),
        clock=CLOCK,
    )
    assert r_025.risk_score == 0.25
    assert r_025.risk_level == RemediationRiskLevel.MEDIUM

    # 0.47 -> MEDIUM (4 files 0.22 + 5 lines 0.05 + public sig 0.20 = 0.47 < 0.50)
    r_047 = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/a.py", "app/b.py", "app/c.py", "app/d.py"),
            changed_lines_count=5,
            base_files={"app/a.py": "def f(x):\n    return x\n"},
            patched_files={"app/a.py": "def f(x, y):\n    return x + y\n"},
        ),
        clock=CLOCK,
    )
    assert r_047.risk_score == 0.47
    assert r_047.risk_level == RemediationRiskLevel.MEDIUM

    # 0.52 -> HIGH (4 files 0.22 + 160 lines 0.30 = 0.52 >= 0.50)
    r_052 = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/a.py", "app/b.py", "app/c.py", "app/d.py"),
            changed_lines_count=160,
        ),
        clock=CLOCK,
    )
    assert r_052.risk_score == 0.52
    assert r_052.risk_level == RemediationRiskLevel.HIGH

    # 0.72 -> HIGH (4 files 0.22 + 160 lines 0.30 + public sig 0.20 = 0.72 < 0.75)
    r_072 = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/a.py", "app/b.py", "app/c.py", "app/d.py"),
            changed_lines_count=160,
            base_files={"app/a.py": "def f(x):\n    return x\n"},
            patched_files={"app/a.py": "def f(x, y):\n    return x + y\n"},
        ),
        clock=CLOCK,
    )
    assert r_072.risk_score == 0.72
    assert r_072.risk_level == RemediationRiskLevel.HIGH
    assert r_072.auto_advance_blocked is False

    # 0.82 -> CRITICAL (0.72 + exception change 0.10 = 0.82 >= 0.75)
    r_082 = assess_remediation_risk(
        RiskAssessmentInput(
            changed_files=("app/a.py", "app/b.py", "app/c.py", "app/d.py"),
            changed_lines_count=160,
            base_files={"app/a.py": "def f(x):\n    return x\n"},
            patched_files={"app/a.py": "def f(x, y):\n    try:\n        return x + y\n    except ValueError:\n        return 0\n"},
        ),
        clock=CLOCK,
    )
    assert r_082.risk_score == 0.82
    assert r_082.risk_level == RemediationRiskLevel.CRITICAL
    assert r_082.auto_advance_blocked is True
    assert r_082.required_reviewers == 2
