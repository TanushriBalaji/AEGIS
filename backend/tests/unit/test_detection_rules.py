from dataclasses import replace
from datetime import datetime, timedelta, timezone

from app.detection.clock import FixedClock
from app.detection.detector_registry import DETECTORS, measure_for_rule, missing_defaults, seed_missing_defaults
from app.detection.rules import DEFAULT_RULES, DetectionSample, DetectorType, Rule, RuleState, evaluate_rule


BASE = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _rule(detector: DetectorType) -> Rule:
    return next(rule for rule in DEFAULT_RULES if rule.detector_type is detector)


def test_registry_contains_all_eight_default_detectors_and_idempotent_seed() -> None:
    assert set(DETECTORS) == set(DetectorType)
    assert len(DEFAULT_RULES) == 8
    existing = {DEFAULT_RULES[0].rule_id: Rule("builtin.error_rate_spike.v1", "Admin tuned", DetectorType.ERROR_RATE_SPIKE, 10, 0.2)}
    merged = seed_missing_defaults(existing)
    assert merged[DEFAULT_RULES[0].rule_id].name == "Admin tuned"
    assert len(missing_defaults(existing)) == 7
    assert seed_missing_defaults(merged) == merged
    assert all(rule.version == 1 and rule.window_minutes > 0 and rule.required_evidence for rule in DEFAULT_RULES)


def test_error_rate_detector_minimum_volume_and_consecutive_trigger() -> None:
    rule = _rule(DetectorType.ERROR_RATE_SPIKE)
    low = DetectionSample("svc", BASE, request_count=19, error_rate=0.8)
    first = evaluate_rule(rule, low, RuleState(), clock=FixedClock(BASE))
    assert not first.eligible and not first.triggered
    sample = DetectionSample("svc", BASE, request_count=20, error_rate=0.05)
    first = evaluate_rule(rule, sample, RuleState(), clock=FixedClock(BASE))
    assert not first.triggered and first.state.consecutive_trigger_count == 1
    second = evaluate_rule(rule, sample, first.state, clock=FixedClock(BASE + timedelta(minutes=5)))
    assert second.triggered and second.active


def test_http_5xx_detector_uses_default_three_percent_threshold() -> None:
    rule = _rule(DetectorType.HTTP_5XX_SPIKE)
    sample = DetectionSample("svc", BASE, request_count=20, http_5xx_rate=0.03)
    measurement = measure_for_rule(rule, sample, BASE)
    assert measurement.eligible and measurement.trigger_condition


def test_latency_detector_requires_ratio_absolute_floor_and_two_windows() -> None:
    rule = _rule(DetectorType.LATENCY_DEGRADATION)
    sample = DetectionSample("svc", BASE, request_count=20, p95_latency_ms=600, baseline_p95_ms=100)
    first = evaluate_rule(rule, sample, RuleState(), clock=FixedClock(BASE))
    assert first.state.consecutive_trigger_count == 1 and not first.triggered
    second = evaluate_rule(rule, sample, first.state, clock=FixedClock(BASE + timedelta(minutes=5)))
    assert second.triggered
    below_absolute_floor = DetectionSample("svc", BASE, request_count=20, p95_latency_ms=400, baseline_p95_ms=50)
    assert not measure_for_rule(rule, below_absolute_floor, BASE).trigger_condition
    p99_rule = replace(rule, rule_id="custom.p99", params={"percentile": "p99", "absolute_floor_ms": 500, "ratio_threshold": 3})
    p99_sample = DetectionSample("svc", BASE, request_count=20, p99_latency_ms=700, baseline_p99_ms=100)
    assert measure_for_rule(p99_rule, p99_sample, BASE).trigger_condition


def test_exception_detector_is_scoped_to_fingerprint() -> None:
    rule = _rule(DetectorType.EXCEPTION_FREQUENCY)
    result = measure_for_rule(rule, DetectionSample("svc", BASE, exception_counts={"fp-a": 10, "fp-b": 9}), BASE)
    assert result.trigger_condition and result.scope == "fp-a"


def test_service_unavailable_requires_heartbeat_intent_and_sufficient_history() -> None:
    rule = _rule(DetectorType.SERVICE_UNAVAILABLE)
    no_data = DetectionSample("svc", BASE)
    assert not measure_for_rule(rule, no_data, BASE).eligible
    insufficient = DetectionSample(
        "svc", BASE, expects_heartbeat=True, service_history_windows=9,
        last_heartbeat_at=BASE - timedelta(minutes=10),
    )
    assert not measure_for_rule(rule, insufficient, BASE).eligible
    stale = DetectionSample(
        "svc", BASE, expects_heartbeat=True, service_history_windows=10,
        last_heartbeat_at=BASE - timedelta(seconds=90), heartbeat_interval_seconds=30,
    )
    assert measure_for_rule(rule, stale, BASE).trigger_condition


def test_database_dependency_and_critical_event_detectors() -> None:
    cases = (
        (DetectorType.DATABASE_FAILURE_PATTERN, DetectionSample("svc", BASE, database_failure_count=3), None),
        (DetectorType.DEPENDENCY_DEGRADATION, DetectionSample("svc", BASE, dependency_failure_counts={"db": 3}), "db"),
        (DetectorType.REPEATED_CRITICAL_EVENTS, DetectionSample("svc", BASE, critical_event_count=3), None),
    )
    for kind, sample, scope in cases:
        measurement = measure_for_rule(_rule(kind), sample, BASE)
        assert measurement.eligible and measurement.trigger_condition
        assert measurement.scope == scope


def test_hysteresis_needs_two_recovery_evaluations_and_minimum_interval() -> None:
    rule = _rule(DetectorType.ERROR_RATE_SPIKE)
    hot = DetectionSample("svc", BASE, request_count=20, error_rate=0.1)
    first = evaluate_rule(rule, hot, RuleState(), clock=FixedClock(BASE))
    second = evaluate_rule(rule, hot, first.state, clock=FixedClock(BASE + timedelta(minutes=5)))
    cool = DetectionSample("svc", BASE, request_count=20, error_rate=0.01)
    recovery1 = evaluate_rule(rule, cool, second.state, clock=FixedClock(BASE + timedelta(minutes=6)))
    assert not recovery1.recovered
    recovery2 = evaluate_rule(rule, cool, recovery1.state, clock=FixedClock(BASE + timedelta(minutes=7)))
    assert recovery2.recovered and not recovery2.active


def test_ineligible_data_does_not_make_active_detector_healthy() -> None:
    rule = _rule(DetectorType.ERROR_RATE_SPIKE)
    state = RuleState(active=True, consecutive_recovery_count=1, recovery_started_at=BASE)
    no_data = evaluate_rule(rule, DetectionSample("svc", BASE), state, clock=FixedClock(BASE + timedelta(minutes=2)))
    assert no_data.active and not no_data.eligible and not no_data.recovered
    assert no_data.state.consecutive_recovery_count == 0


def test_rate_outside_valid_fraction_range_is_ineligible() -> None:
    rule = _rule(DetectorType.ERROR_RATE_SPIKE)
    sample = DetectionSample("svc", BASE, request_count=100, error_rate=3.0)
    assert not measure_for_rule(rule, sample, BASE).eligible


def test_evaluator_timestamps_come_from_injected_clock() -> None:
    rule = _rule(DetectorType.DATABASE_FAILURE_PATTERN)
    instant = BASE + timedelta(hours=2)
    result = evaluate_rule(rule, DetectionSample("svc", BASE, database_failure_count=3), RuleState(), clock=FixedClock(instant))
    assert result.evaluated_at == instant


def test_cooldown_blocks_retriggering_until_expired() -> None:
    rule = _rule(DetectorType.DATABASE_FAILURE_PATTERN)
    sample = DetectionSample("svc", BASE, database_failure_count=3)
    recently_triggered = RuleState(last_triggered_at=BASE)
    first = evaluate_rule(rule, sample, recently_triggered, clock=FixedClock(BASE + timedelta(seconds=30)))
    second = evaluate_rule(rule, sample, first.state, clock=FixedClock(BASE + timedelta(seconds=60)))
    assert not second.triggered and second.reason == "cooldown_active"
    after_cooldown = evaluate_rule(rule, sample, second.state, clock=FixedClock(BASE + timedelta(minutes=6)))
    assert after_cooldown.triggered
