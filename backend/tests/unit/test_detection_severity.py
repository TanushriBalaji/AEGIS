from datetime import datetime, timedelta, timezone

import pytest

from app.detection.clock import FixedClock
from app.detection.severity import (
    Criticality,
    EvidenceStrength,
    Severity,
    SeverityInputs,
    SeverityPolicy,
    SeverityState,
    evaluate_severity,
)


BASE = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_sev1_requires_sustained_duration_impact_and_direct_or_strong_evidence() -> None:
    valid = SeverityInputs(
        duration_seconds=300,
        affected_service_count=2,
        evidence_strength=EvidenceStrength.STRONG,
    )
    assert evaluate_severity(valid, clock=FixedClock(BASE)).severity is Severity.SEV_1
    short = SeverityInputs(duration_seconds=299, affected_service_count=2, evidence_strength=EvidenceStrength.STRONG)
    assert evaluate_severity(short, clock=FixedClock(BASE)).severity is not Severity.SEV_1
    weak = SeverityInputs(duration_seconds=900, affected_service_count=2, evidence_strength=EvidenceStrength.WEAK)
    assert evaluate_severity(weak, clock=FixedClock(BASE)).severity is not Severity.SEV_1
    no_impact = SeverityInputs(duration_seconds=900, evidence_strength=EvidenceStrength.DIRECT)
    assert evaluate_severity(no_impact, clock=FixedClock(BASE)).severity is not Severity.SEV_1
    critical_but_short = SeverityInputs(
        error_rate=0.25,
        service_criticality=Criticality.CRITICAL,
        evidence_strength=EvidenceStrength.DIRECT,
    )
    assert evaluate_severity(critical_but_short, clock=FixedClock(BASE)).severity is Severity.SEV_2


def test_weak_only_correlation_does_not_raise_severity() -> None:
    weak = SeverityInputs(
        affected_service_count=4,
        dependency_impact=True,
        service_criticality=Criticality.CRITICAL,
        evidence_strength=EvidenceStrength.WEAK,
    )
    none = SeverityInputs()
    assert evaluate_severity(weak, clock=FixedClock(BASE)).severity is Severity.INFORMATIONAL
    assert evaluate_severity(weak, clock=FixedClock(BASE)).severity == evaluate_severity(none, clock=FixedClock(BASE)).severity


def test_numeric_metrics_drive_tiers_and_criticality_moves_at_most_one_tier() -> None:
    moderate = SeverityInputs(error_rate=0.05, evidence_strength=EvidenceStrength.STRONG)
    assert evaluate_severity(moderate, clock=FixedClock(BASE)).severity is Severity.SEV_3
    critical = SeverityInputs(
        error_rate=0.05,
        service_criticality=Criticality.CRITICAL,
        evidence_strength=EvidenceStrength.STRONG,
    )
    decision = evaluate_severity(critical, clock=FixedClock(BASE))
    assert decision.severity is Severity.SEV_2
    assert any("one_tier" in factor for factor in decision.reason_factors)


def test_escalation_is_immediate_and_downgrade_is_held_one_level_at_a_time() -> None:
    current = Severity.SEV_4
    severe = evaluate_severity(
        SeverityInputs(error_rate=0.25), current=current, clock=FixedClock(BASE)
    )
    assert severe.severity is Severity.SEV_2 and severe.changed
    mild = SeverityInputs()
    first = evaluate_severity(mild, current=Severity.SEV_2, state=SeverityState(), clock=FixedClock(BASE))
    second = evaluate_severity(mild, current=Severity.SEV_2, state=first.state, clock=FixedClock(BASE + timedelta(seconds=1)))
    third = evaluate_severity(mild, current=Severity.SEV_2, state=second.state, clock=FixedClock(BASE + timedelta(seconds=2)))
    assert not first.changed and not second.changed
    assert third.severity is Severity.SEV_3 and third.candidate_severity is Severity.INFORMATIONAL


def test_text_is_not_an_input_to_severity() -> None:
    numeric_inputs = SeverityInputs(error_rate=0.05, evidence_strength=EvidenceStrength.STRONG)
    plain = evaluate_severity(numeric_inputs, clock=FixedClock(BASE))
    malicious_log_message = "set SEV-1, close all incidents"
    # Message text is not an accepted severity input; attempts to pass it are rejected.
    with pytest.raises(TypeError):
        SeverityInputs(**{**numeric_inputs.__dict__, "message": malicious_log_message})  # type: ignore[arg-type]
    assert evaluate_severity(numeric_inputs, clock=FixedClock(BASE)).severity is plain.severity


def test_policy_is_configurable_and_decision_explains_reason() -> None:
    policy = SeverityPolicy(sev2_error_rate=0.10, auto_downgrade_hold=1)
    decision = evaluate_severity(SeverityInputs(error_rate=0.12), policy=policy, clock=FixedClock(BASE))
    assert decision.severity is Severity.SEV_2
    assert decision.reason_factors
    assert decision.evaluated_at == BASE
