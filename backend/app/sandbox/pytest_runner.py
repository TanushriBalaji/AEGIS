"""Sandbox pytest runner and baseline-vs-patched JUnit XML extractor (D7).

Executes pytest inside a locked-down ``SandboxContainerRuntime`` with
``--junitxml=/aegis-out/artifacts/junit.xml`` and ``-p no:cacheprovider``,
parses JUnit XML ONLY from the extracted archive (never stdout), and classifies
results using ``test_classifier.py``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from app.models.validation import RegressionClassification, TestRunKind
from app.sandbox.container_runtime import SandboxContainerRuntime, SandboxRunResult
from app.sandbox.profiles import SandboxProfile
from app.sandbox.result_classifier import (
    JUnitParseError,
    ParsedJUnitReport,
    SuiteComparison,
    classify_baseline_regression,
    classify_full_suite,
    classify_patched_regression,
    compare_full_suites,
    parse_junit_xml,
)


@dataclass(frozen=True)
class SandboxTestRunResult:
    run_kind: TestRunKind
    classification: RegressionClassification
    sandbox_result: SandboxRunResult
    parsed_junit: ParsedJUnitReport | None
    junit_parse_error: str | None
    summary: str


@dataclass(frozen=True)
class FullValidationTestSuiteResult:
    baseline_regression: SandboxTestRunResult
    patched_regression: SandboxTestRunResult | None
    baseline_full_suite: SandboxTestRunResult | None
    patched_full_suite: SandboxTestRunResult | None
    suite_comparison: SuiteComparison | None


def run_pytest_in_sandbox(
    runtime: SandboxContainerRuntime,
    profile: SandboxProfile,
    *,
    tree_files: Mapping[str, bytes],
    run_kind: TestRunKind,
    target_paths: Sequence[str] = (),
    injected_test_files: Mapping[str, bytes] | None = None,
    expected_failure_text: str = "",
    timeout_seconds: int | None = None,
    execution_id: str | None = None,
    cancel_check: Any | None = None,
) -> SandboxTestRunResult:
    """Run pytest inside a fresh disposable sandbox and parse JUnit XML from the extracted archive."""
    staged_files: dict[str, bytes] = dict(tree_files)
    if injected_test_files:
        for rel_path, content in injected_test_files.items():
            staged_files[rel_path] = content

    pytest_cmd = [
        "pytest",
        "-c",
        "/dev/null",
        "-o",
        "addopts=",
        "-q",
        "-p",
        "no:cacheprovider",
        "--junitxml=/aegis-out/artifacts/junit.xml",
        *list(target_paths),
    ]

    sbx_res = runtime.run_in_sandbox(
        profile=profile,
        command=pytest_cmd,
        execution_id=execution_id,
        stage_name=run_kind.value.lower(),
        input_files=staged_files,
        extract_paths=("junit.xml",),
        environment={"PYTHONPATH": "/workspace", "PYTHONDONTWRITEBYTECODE": "1"},
        timeout_seconds=timeout_seconds,
        cancel_check=cancel_check,
    )

    parsed_junit: ParsedJUnitReport | None = None
    junit_error: str | None = None
    raw_junit = sbx_res.extracted_files.get("junit.xml")
    if raw_junit is not None:
        try:
            parsed_junit = parse_junit_xml(raw_junit)
        except JUnitParseError as exc:
            junit_error = str(exc)

    if run_kind == TestRunKind.BASELINE_REGRESSION:
        classification = classify_baseline_regression(
            parsed_junit,
            exit_code=sbx_res.exit_code,
            timed_out=sbx_res.timed_out,
            oom_killed=sbx_res.oom_killed,
            expected_failure_text=expected_failure_text,
        )
    elif run_kind == TestRunKind.PATCHED_REGRESSION:
        classification = classify_patched_regression(
            parsed_junit,
            exit_code=sbx_res.exit_code,
            timed_out=sbx_res.timed_out,
            oom_killed=sbx_res.oom_killed,
        )
    else:
        classification = classify_full_suite(
            parsed_junit,
            exit_code=sbx_res.exit_code,
            timed_out=sbx_res.timed_out,
            oom_killed=sbx_res.oom_killed,
        )

    if parsed_junit is not None:
        summary = (
            f"{run_kind.value}: {classification.value} "
            f"(collected={parsed_junit.tests_collected}, passed={parsed_junit.tests_passed}, "
            f"failed={parsed_junit.tests_failed}, errored={parsed_junit.tests_errored}, "
            f"exit={sbx_res.exit_code})"
        )
    else:
        summary = (
            f"{run_kind.value}: {classification.value} "
            f"(no_junit_xml, exit={sbx_res.exit_code}, timed_out={sbx_res.timed_out}, oom={sbx_res.oom_killed})"
        )

    return SandboxTestRunResult(
        run_kind=run_kind,
        classification=classification,
        sandbox_result=sbx_res,
        parsed_junit=parsed_junit,
        junit_parse_error=junit_error,
        summary=summary,
    )


def run_validation_test_stages(
    runtime: SandboxContainerRuntime,
    profile: SandboxProfile,
    *,
    base_files: Mapping[str, bytes],
    patched_files: Mapping[str, bytes],
    regression_test_files: Mapping[str, bytes],
    expected_failure_text: str = "",
    regression_timeout_seconds: int | None = None,
    full_suite_timeout_seconds: int | None = None,
    execution_id_prefix: str = "val",
    cancel_check: Any | None = None,
) -> FullValidationTestSuiteResult:
    """Run all 4 pytest stages (baseline/patched regression + baseline/patched full suite) and diff."""
    reg_targets = sorted(regression_test_files.keys())

    base_reg = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files=base_files,
        run_kind=TestRunKind.BASELINE_REGRESSION,
        target_paths=reg_targets,
        injected_test_files=regression_test_files,
        expected_failure_text=expected_failure_text,
        timeout_seconds=regression_timeout_seconds,
        execution_id=f"{execution_id_prefix}-breg",
        cancel_check=cancel_check,
    )

    patched_reg = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files=patched_files,
        run_kind=TestRunKind.PATCHED_REGRESSION,
        target_paths=reg_targets,
        injected_test_files=regression_test_files,
        timeout_seconds=regression_timeout_seconds,
        execution_id=f"{execution_id_prefix}-preg",
        cancel_check=cancel_check,
    )

    base_full = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files=base_files,
        run_kind=TestRunKind.BASELINE_FULL_SUITE,
        target_paths=(),
        timeout_seconds=full_suite_timeout_seconds,
        execution_id=f"{execution_id_prefix}-bfull",
        cancel_check=cancel_check,
    )

    patched_full = run_pytest_in_sandbox(
        runtime,
        profile,
        tree_files=patched_files,
        run_kind=TestRunKind.PATCHED_FULL_SUITE,
        target_paths=(),
        timeout_seconds=full_suite_timeout_seconds,
        execution_id=f"{execution_id_prefix}-pfull",
        cancel_check=cancel_check,
    )

    comparison: SuiteComparison | None = None
    if base_full.parsed_junit is not None and patched_full.parsed_junit is not None:
        comparison = compare_full_suites(
            base_full.parsed_junit.cases,
            patched_full.parsed_junit.cases,
        )

    return FullValidationTestSuiteResult(
        baseline_regression=base_reg,
        patched_regression=patched_reg,
        baseline_full_suite=base_full,
        patched_full_suite=patched_full,
        suite_comparison=comparison,
    )
