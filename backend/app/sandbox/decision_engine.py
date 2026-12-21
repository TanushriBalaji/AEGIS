"""Pure deterministic Phase 6 validation decision engine (D9).

No LLM involvement. Uses an injected Clock (no ``datetime.now()``).
Crucial invariant: if ``development_only_isolation`` is True (e.g.,
``docker_hardened_dev`` without gVisor), the best possible outcome is
``VERIFIED_WITH_WARNINGS`` — NEVER plain ``VERIFIED``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

from app.models.validation import (
    FindingComparisonStatus,
    FindingSeverity,
    RegressionClassification,
    ValidationOutcome,
)
from app.sandbox.findings import NormalizedSecurityFinding

SCANNER_DB_WARN_AGE_DAYS = 7
SCANNER_DB_FAIL_AGE_DAYS = 30

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class ScannerFreshnessResult:
    age_days: float | None
    is_stale_warning: bool
    is_expired_failure: bool
    note: str


@dataclass(frozen=True)
class DecisionInput:
    cancelled: bool = False
    handoff_verified: bool = True
    isolation_inspect_verified: bool = True
    patch_hashes_verified: bool = True
    scope_respected: bool = True
    isolation_mode: str = "docker_hardened_dev"
    development_only_isolation: bool = True
    baseline_regression: RegressionClassification | None = None
    patched_regression: RegressionClassification | None = None
    baseline_full_suite: RegressionClassification | None = None
    patched_full_suite: RegressionClassification | None = None
    newly_failing_tests: tuple[str, ...] = ()
    security_findings: Sequence[NormalizedSecurityFinding] = ()
    scanner_crashed: bool = False
    scanner_db_updated_at: datetime | None = None
    resource_limit_breached: bool = False
    required_checks_skipped: bool = False
    cleanup_failed: bool = False
    infra_error: str | None = None


@dataclass(frozen=True)
class DecisionResult:
    outcome: ValidationOutcome
    reasons: tuple[str, ...]
    warnings: tuple[str, ...]
    phase7_requires_dev_isolation_ack: bool
    scanner_freshness_note: str


def evaluate_scanner_db_freshness(
    db_updated_at: datetime | None,
    *,
    now: datetime,
) -> ScannerFreshnessResult:
    """Pure scanner DB freshness check: <=7d fresh, 7-30d warning, >30d or missing = ENVIRONMENT_FAILURE."""
    if db_updated_at is None:
        return ScannerFreshnessResult(
            age_days=None,
            is_stale_warning=False,
            is_expired_failure=True,
            note="Scanner vulnerability DB timestamp is missing; refusing to treat scan as clean.",
        )
    now_utc = now.astimezone(timezone.utc) if now.tzinfo else now.replace(tzinfo=timezone.utc)
    db_utc = (
        db_updated_at.astimezone(timezone.utc)
        if db_updated_at.tzinfo
        else db_updated_at.replace(tzinfo=timezone.utc)
    )
    age_days = max(0.0, (now_utc - db_utc).total_seconds() / 86_400.0)
    if age_days > SCANNER_DB_FAIL_AGE_DAYS:
        return ScannerFreshnessResult(
            age_days=round(age_days, 2),
            is_stale_warning=False,
            is_expired_failure=True,
            note=f"Scanner DB is {age_days:.1f} days old (exceeds {SCANNER_DB_FAIL_AGE_DAYS}-day maximum).",
        )
    if age_days > SCANNER_DB_WARN_AGE_DAYS:
        return ScannerFreshnessResult(
            age_days=round(age_days, 2),
            is_stale_warning=True,
            is_expired_failure=False,
            note=f"Scanner DB is {age_days:.1f} days old (exceeds {SCANNER_DB_WARN_AGE_DAYS}-day warning threshold).",
        )
    return ScannerFreshnessResult(
        age_days=round(age_days, 2),
        is_stale_warning=False,
        is_expired_failure=False,
        note=f"Scanner DB is fresh ({age_days:.1f} days old).",
    )


def evaluate_validation_decision(
    inp: DecisionInput,
    *,
    clock: Clock,
) -> DecisionResult:
    """Pure D9 deterministic decision engine over recorded validation facts."""
    now = clock()
    freshness = evaluate_scanner_db_freshness(inp.scanner_db_updated_at, now=now)
    reasons: list[str] = []
    warnings: list[str] = []

    # 1. Cancellation
    if inp.cancelled:
        return DecisionResult(
            outcome=ValidationOutcome.CANCELLED,
            reasons=("Validation run was cancelled.",),
            warnings=(),
            phase7_requires_dev_isolation_ack=inp.development_only_isolation,
            scanner_freshness_note=freshness.note,
        )

    # 2. Hard security / integrity blocks (BLOCKED)
    if not inp.handoff_verified:
        reasons.append("Phase 5 handoff verification failed (signature, hash, DB state, or approval).")
    if not inp.isolation_inspect_verified:
        reasons.append("Post-create sandbox container inspect failed security profile verification.")
    if not inp.patch_hashes_verified:
        reasons.append("Applied patch file hashes do not match Phase 5 handoff artifact_hashes.")
    if not inp.scope_respected:
        reasons.append("Patch modified files outside the approved remediation plan scope.")

    new_findings = [f for f in inp.security_findings if f.comparison_status == FindingComparisonStatus.NEW]
    new_secrets = [f for f in new_findings if f.scanner.lower() == "gitleaks"]
    new_critical = [f for f in new_findings if f.severity == FindingSeverity.CRITICAL]
    new_high = [f for f in new_findings if f.severity == FindingSeverity.HIGH]
    new_medium = [f for f in new_findings if f.severity == FindingSeverity.MEDIUM]
    existing_findings = [
        f for f in inp.security_findings if f.comparison_status == FindingComparisonStatus.EXISTING
    ]

    if new_secrets:
        reasons.append(f"Patch introduced {len(new_secrets)} new secret finding(s).")
    if new_critical:
        reasons.append(f"Patch introduced {len(new_critical)} new CRITICAL security finding(s).")

    if reasons:
        return DecisionResult(
            outcome=ValidationOutcome.BLOCKED,
            reasons=tuple(reasons),
            warnings=tuple(warnings),
            phase7_requires_dev_isolation_ack=inp.development_only_isolation,
            scanner_freshness_note=freshness.note,
        )

    # 3. Infrastructure / environment failures (ENVIRONMENT_FAILURE — never converts to success)
    env_errors: list[str] = []
    if inp.infra_error:
        env_errors.append(f"Infrastructure error: {inp.infra_error}")
    if inp.resource_limit_breached:
        env_errors.append("Sandbox resource limit (memory/PIDs/CPU/disk/timeout) was breached.")
    if inp.required_checks_skipped:
        env_errors.append("One or more required validation stages were skipped.")
    if inp.scanner_crashed:
        env_errors.append("Security scanner failed or crashed inside the scanner container.")
    if freshness.is_expired_failure:
        env_errors.append(freshness.note)

    env_classifications = {
        RegressionClassification.TEST_ENVIRONMENT_FAILURE,
        RegressionClassification.CRASH,
        RegressionClassification.TIMEOUT,
    }
    for label, cls in (
        ("baseline regression test", inp.baseline_regression),
        ("patched regression test", inp.patched_regression),
        ("baseline full suite", inp.baseline_full_suite),
        ("patched full suite", inp.patched_full_suite),
    ):
        if cls in env_classifications:
            env_errors.append(f"{label} ended in {cls.value}.")

    if env_errors:
        return DecisionResult(
            outcome=ValidationOutcome.ENVIRONMENT_FAILURE,
            reasons=tuple(env_errors),
            warnings=tuple(warnings),
            phase7_requires_dev_isolation_ack=inp.development_only_isolation,
            scanner_freshness_note=freshness.note,
        )

    # 4. Inconclusive defect reproduction (INCONCLUSIVE — never converts to success)
    if inp.baseline_regression in (
        RegressionClassification.DEFECT_NOT_REPRODUCED,
        RegressionClassification.UNEXPECTED_FAILURE,
        None,
    ):
        cls_name = inp.baseline_regression.value if inp.baseline_regression else "MISSING"
        return DecisionResult(
            outcome=ValidationOutcome.INCONCLUSIVE,
            reasons=(
                f"Baseline regression test did not cleanly reproduce the defect ({cls_name}); "
                "cannot verify that the patch fixes the target bug.",
            ),
            warnings=tuple(warnings),
            phase7_requires_dev_isolation_ack=inp.development_only_isolation,
            scanner_freshness_note=freshness.note,
        )

    # 5. Patch validation failures (FAILED)
    failures: list[str] = []
    if inp.patched_regression != RegressionClassification.PASSES:
        p_name = inp.patched_regression.value if inp.patched_regression else "MISSING"
        failures.append(f"Patched regression test did not pass ({p_name}).")
    if inp.newly_failing_tests:
        failures.append(
            f"Patch caused {len(inp.newly_failing_tests)} newly failing existing test(s)."
        )
    if new_high:
        failures.append(f"Patch introduced {len(new_high)} new HIGH security finding(s).")

    if failures:
        return DecisionResult(
            outcome=ValidationOutcome.FAILED,
            reasons=tuple(failures),
            warnings=tuple(warnings),
            phase7_requires_dev_isolation_ack=inp.development_only_isolation,
            scanner_freshness_note=freshness.note,
        )

    # 6. All required checks passed — collect policy-listed non-blocking warnings
    if inp.development_only_isolation or inp.isolation_mode != "gvisor":
        warnings.append(
            f"DEVELOPMENT_ONLY_ISOLATION: executed under '{inp.isolation_mode}' without gVisor; "
            "Phase 7 requires explicit human acknowledgement."
        )
    if inp.baseline_full_suite == RegressionClassification.NO_BASELINE_TESTS:
        warnings.append(
            "NO_BASELINE_TESTS: repository has zero pre-existing tests; "
            "the regression test is the only behavioral test signal."
        )
    if freshness.is_stale_warning:
        warnings.append(f"SCANNER_DB_STALE: {freshness.note}")
    if new_medium:
        warnings.append(f"Patch introduced {len(new_medium)} new MEDIUM security finding(s).")
    if existing_findings:
        warnings.append(f"Repository has {len(existing_findings)} pre-existing security finding(s).")
    if inp.cleanup_failed:
        warnings.append("SANDBOX_CLEANUP_RETRY_PENDING: sandbox cleanup reported an error and was queued for reconciler.")

    outcome = (
        ValidationOutcome.VERIFIED_WITH_WARNINGS
        if warnings
        else ValidationOutcome.VERIFIED
    )
    return DecisionResult(
        outcome=outcome,
        reasons=(
            "Handoff verified, sandbox profile verified, patch applied with matching hashes, "
            "original defect reproduced (EXPECTED_FAILURE), patched regression test passed, "
            "zero newly failing tests, and zero new blocking security findings.",
        ),
        warnings=tuple(warnings),
        phase7_requires_dev_isolation_ack=bool(inp.development_only_isolation or inp.isolation_mode != "gvisor"),
        scanner_freshness_note=freshness.note,
    )
