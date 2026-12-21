"""Pure JUnit XML parser and deterministic pytest outcome classifier (D7).

Never trusts stdout/stderr to decide test outcomes: parses JUnit XML extracted
from the sandbox archive with XXE/DOCTYPE/size guards, and applies an explicit
classification table. Zero baseline tests (pytest exit code 5 or 0 collected)
are classified as ``NO_BASELINE_TESTS`` — never as a passing suite.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import re
import xml.etree.ElementTree as ET

from app.investigation.evidence import sanitize_plain_text
from app.models.validation import RegressionClassification, TestCaseOutcome
from app.processing.redaction import build_default_redactor

MAX_JUNIT_XML_BYTES = 2_097_152

_EXCEPTION_TOKEN_RE = re.compile(r"\b([A-Z][A-Za-z0-9]*(?:Error|Exception|Warning))\b")
_UNRELATED_FAILURE_TYPES = frozenset(
    {"ImportError", "ModuleNotFoundError", "SyntaxError", "IndentationError", "NameError"}
)
_CRASH_EXIT_CODES = frozenset({134, 137, 139, -6, -9, -11})


class JUnitParseError(ValueError):
    """Raised when JUnit XML is malformed, oversized, or contains forbidden XML constructs."""


@dataclass(frozen=True)
class ParsedTestCase:
    node_id: str
    classname: str | None
    test_name: str
    outcome: TestCaseOutcome
    duration_ms: float
    failure_type: str | None = None
    message: str | None = None


@dataclass(frozen=True)
class ParsedJUnitReport:
    cases: tuple[ParsedTestCase, ...]
    tests_collected: int
    tests_passed: int
    tests_failed: int
    tests_errored: int
    tests_skipped: int
    junit_sha256: str


@dataclass(frozen=True)
class SuiteComparison:
    total_baseline: int
    total_patched: int
    newly_failing: tuple[str, ...]
    pre_existing_failing: tuple[str, ...]
    fixed: tuple[str, ...]


def parse_junit_xml(xml_bytes: bytes, *, max_bytes: int = MAX_JUNIT_XML_BYTES) -> ParsedJUnitReport:
    """Parse pytest JUnit XML safely (rejecting DOCTYPE/ENTITY/oversized payloads)."""
    if not isinstance(xml_bytes, (bytes, bytearray)):
        raise JUnitParseError("JUnit XML input must be bytes")
    if len(xml_bytes) > max_bytes:
        raise JUnitParseError(f"JUnit XML ({len(xml_bytes)} bytes) exceeds cap ({max_bytes} bytes)")

    raw_bytes = bytes(xml_bytes)
    upper_prefix = raw_bytes[:8192].upper()
    if b"<!DOCTYPE" in upper_prefix or b"<!ENTITY" in upper_prefix:
        raise JUnitParseError("DOCTYPE/ENTITY declarations are forbidden in untrusted JUnit XML")

    try:
        root = ET.fromstring(raw_bytes)
    except ET.ParseError as exc:
        raise JUnitParseError(f"Malformed JUnit XML: {exc}") from exc

    redactor = build_default_redactor(redact_pii=True)
    cases: list[ParsedTestCase] = []
    passed = failed = errored = skipped = 0

    for tc in root.iter("testcase"):
        classname = tc.attrib.get("classname") or None
        name = tc.attrib.get("name") or "unknown"
        node_id = f"{classname}::{name}" if classname else name
        try:
            duration_ms = max(0.0, float(tc.attrib.get("time") or "0") * 1000.0)
        except ValueError:
            duration_ms = 0.0

        failure_el = tc.find("failure")
        error_el = tc.find("error")
        skipped_el = tc.find("skipped")

        if error_el is not None:
            outcome = TestCaseOutcome.ERROR
            errored += 1
            f_type = sanitize_plain_text(error_el.attrib.get("type") or "Error", max_length=255)
            raw_msg = error_el.attrib.get("message") or (error_el.text or "")
            msg = sanitize_plain_text(redactor.redact_text(raw_msg).value, max_length=2000)
        elif failure_el is not None:
            outcome = TestCaseOutcome.FAILED
            failed += 1
            f_type = sanitize_plain_text(failure_el.attrib.get("type") or "AssertionError", max_length=255)
            raw_msg = failure_el.attrib.get("message") or (failure_el.text or "")
            msg = sanitize_plain_text(redactor.redact_text(raw_msg).value, max_length=2000)
        elif skipped_el is not None:
            outcome = TestCaseOutcome.SKIPPED
            skipped += 1
            f_type = None
            raw_msg = skipped_el.attrib.get("message") or ""
            msg = sanitize_plain_text(redactor.redact_text(raw_msg).value, max_length=2000) or None
        else:
            outcome = TestCaseOutcome.PASSED
            passed += 1
            f_type = None
            msg = None

        cases.append(
            ParsedTestCase(
                node_id=sanitize_plain_text(node_id, max_length=512),
                classname=sanitize_plain_text(classname, max_length=255) if classname else None,
                test_name=sanitize_plain_text(name, max_length=255),
                outcome=outcome,
                duration_ms=round(duration_ms, 3),
                failure_type=f_type,
                message=msg,
            )
        )

    return ParsedJUnitReport(
        cases=tuple(cases),
        tests_collected=len(cases),
        tests_passed=passed,
        tests_failed=failed,
        tests_errored=errored,
        tests_skipped=skipped,
        junit_sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


def _failure_matches_expected(
    failed_cases: Sequence[ParsedTestCase],
    expected_failure_text: str,
) -> bool:
    """Check whether observed failure type/message is consistent with recorded expected failure."""
    expected_clean = (expected_failure_text or "").strip()
    expected_lower = expected_clean.lower()
    expected_exc_types = {m.lower() for m in _EXCEPTION_TOKEN_RE.findall(expected_clean)}

    for case in failed_cases:
        obs_type = (case.failure_type or "").strip()
        obs_msg = (case.message or "").strip()
        obs_combined = f"{obs_type} {obs_msg}".lower()
        obs_exc_types = {m.lower() for m in _EXCEPTION_TOKEN_RE.findall(f"{obs_type} {obs_msg}")}

        # Reject unrelated import/syntax errors unless explicitly expected
        for bad in _UNRELATED_FAILURE_TYPES:
            if bad.lower() in obs_exc_types and bad.lower() not in expected_exc_types and bad.lower() not in expected_lower:
                return False

        if expected_exc_types:
            if obs_exc_types & expected_exc_types:
                return True
            if "assertionerror" in obs_exc_types and ("assert" in expected_lower or "expected" in expected_lower):
                return True
            return False

        # No specific exception class named in expected_failure_text: accept assertion or runtime failure
        # that is not an unrelated import/syntax error.
        if obs_combined:
            return True

    return False


def classify_baseline_regression(
    parsed_junit: ParsedJUnitReport | None,
    *,
    exit_code: int | None,
    timed_out: bool = False,
    oom_killed: bool = False,
    expected_failure_text: str = "",
) -> RegressionClassification:
    """Deterministic D7 classification for regression test executed on ORIGINAL (unpatched) code."""
    if timed_out:
        return RegressionClassification.TIMEOUT
    if oom_killed or (exit_code in _CRASH_EXIT_CODES):
        return RegressionClassification.CRASH
    if parsed_junit is None:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE
    if exit_code in (2, 3, 4) or parsed_junit.tests_collected == 0:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE
    if parsed_junit.tests_errored > 0:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE
    if parsed_junit.tests_failed == 0 and parsed_junit.tests_passed > 0:
        return RegressionClassification.DEFECT_NOT_REPRODUCED

    failed_cases = [c for c in parsed_junit.cases if c.outcome == TestCaseOutcome.FAILED]
    if not failed_cases:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE

    if _failure_matches_expected(failed_cases, expected_failure_text):
        return RegressionClassification.EXPECTED_FAILURE
    return RegressionClassification.UNEXPECTED_FAILURE


def classify_patched_regression(
    parsed_junit: ParsedJUnitReport | None,
    *,
    exit_code: int | None,
    timed_out: bool = False,
    oom_killed: bool = False,
) -> RegressionClassification:
    """Deterministic D7 classification for regression test executed on PATCHED code."""
    if timed_out:
        return RegressionClassification.TIMEOUT
    if oom_killed or (exit_code in _CRASH_EXIT_CODES):
        return RegressionClassification.CRASH
    if parsed_junit is None:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE
    if exit_code in (2, 3, 4) or parsed_junit.tests_collected == 0:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE
    if parsed_junit.tests_errored > 0:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE
    if exit_code == 0 and parsed_junit.tests_failed == 0 and parsed_junit.tests_passed > 0:
        return RegressionClassification.PASSES
    return RegressionClassification.STILL_FAILS


def classify_full_suite(
    parsed_junit: ParsedJUnitReport | None,
    *,
    exit_code: int | None,
    timed_out: bool = False,
    oom_killed: bool = False,
) -> RegressionClassification:
    """Deterministic classification for repository full-suite runs.

    Pytest exit code 5 or zero collected tests is classified as
    ``NO_BASELINE_TESTS`` — NEVER as ``PASSES``.
    """
    if timed_out:
        return RegressionClassification.TIMEOUT
    if oom_killed or (exit_code in _CRASH_EXIT_CODES):
        return RegressionClassification.CRASH
    if exit_code == 5 or (parsed_junit is not None and parsed_junit.tests_collected == 0 and exit_code in (0, 5)):
        return RegressionClassification.NO_BASELINE_TESTS
    if parsed_junit is None:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE
    if exit_code in (2, 3, 4) or parsed_junit.tests_errored > 0:
        return RegressionClassification.TEST_ENVIRONMENT_FAILURE
    if exit_code == 0 and parsed_junit.tests_failed == 0 and parsed_junit.tests_passed > 0:
        return RegressionClassification.PASSES
    return RegressionClassification.STILL_FAILS


def compare_full_suites(
    baseline_cases: Sequence[ParsedTestCase],
    patched_cases: Sequence[ParsedTestCase],
) -> SuiteComparison:
    """Compare per-test node IDs between baseline and patched full-suite runs."""
    bad = (TestCaseOutcome.FAILED, TestCaseOutcome.ERROR)
    base_map = {c.node_id: c.outcome for c in baseline_cases}
    patched_map = {c.node_id: c.outcome for c in patched_cases}

    newly_failing: list[str] = []
    pre_existing_failing: list[str] = []
    fixed: list[str] = []

    for node_id in sorted(set(base_map.keys()) | set(patched_map.keys())):
        b_out = base_map.get(node_id)
        p_out = patched_map.get(node_id)
        if p_out in bad:
            if b_out in bad:
                pre_existing_failing.append(node_id)
            else:
                newly_failing.append(node_id)
        elif b_out in bad and p_out == TestCaseOutcome.PASSED:
            fixed.append(node_id)

    return SuiteComparison(
        total_baseline=len(baseline_cases),
        total_patched=len(patched_cases),
        newly_failing=tuple(newly_failing),
        pre_existing_failing=tuple(pre_existing_failing),
        fixed=tuple(fixed),
    )
