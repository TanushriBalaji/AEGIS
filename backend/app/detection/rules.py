"""Typed, deterministic rule definitions and evaluation state transitions."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import math
from types import MappingProxyType
from typing import Any

from app.detection.clock import Clock


class DetectorType(str, Enum):
    ERROR_RATE_SPIKE = "error_rate_spike"
    HTTP_5XX_SPIKE = "http_5xx_spike"
    LATENCY_DEGRADATION = "latency_degradation"
    EXCEPTION_FREQUENCY = "exception_frequency"
    SERVICE_UNAVAILABLE = "service_unavailable"
    DATABASE_FAILURE_PATTERN = "database_failure_pattern"
    DEPENDENCY_DEGRADATION = "dependency_degradation"
    REPEATED_CRITICAL_EVENTS = "repeated_critical_events"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    detector_type: DetectorType
    window_minutes: int
    threshold: float
    min_requests: int = 0
    consecutive_windows: int = 1
    cooldown_seconds: int = 300
    recovery_threshold: float | None = None
    recovery_consecutive: int = 2
    recovery_window_seconds: int = 0
    min_history_windows: int = 0
    params: Mapping[str, Any] = field(default_factory=dict)
    required_evidence: tuple[str, ...] = ()
    version: int = 1

    def __post_init__(self) -> None:
        if not self.rule_id.strip() or not self.name.strip():
            raise ValueError("rule_id and name must be nonempty")
        if (
            self.window_minutes <= 0
            or not math.isfinite(self.threshold)
            or self.threshold < 0
        ):
            raise ValueError("rule window must be positive and threshold nonnegative")
        if self.min_requests < 0 or self.consecutive_windows <= 0:
            raise ValueError("rule guards are out of range")
        if self.cooldown_seconds < 0 or self.recovery_consecutive <= 0 or self.recovery_window_seconds < 0:
            raise ValueError("rule recovery/cooldown values are out of range")
        if self.version <= 0:
            raise ValueError("rule version must be positive")
        if self.recovery_threshold is not None and (
            not math.isfinite(self.recovery_threshold) or self.recovery_threshold < 0
        ):
            raise ValueError("recovery threshold must be nonnegative")
        if self.min_history_windows < 0:
            raise ValueError("minimum history windows must be nonnegative")
        object.__setattr__(self, "params", MappingProxyType(dict(self.params)))


@dataclass(frozen=True)
class DetectionSample:
    service_name: str
    window_end: datetime
    event_count: int = 0
    request_count: int = 0
    error_rate: float | None = None
    http_5xx_rate: float | None = None
    p95_latency_ms: float | None = None
    p99_latency_ms: float | None = None
    baseline_p95_ms: float | None = None
    baseline_p99_ms: float | None = None
    exception_counts: Mapping[str, int] = field(default_factory=dict)
    expects_heartbeat: bool = False
    service_history_windows: int = 0
    last_heartbeat_at: datetime | None = None
    heartbeat_interval_seconds: int = 30
    database_failure_count: int = 0
    dependency_failure_counts: Mapping[str, int] = field(default_factory=dict)
    critical_event_count: int = 0


@dataclass(frozen=True)
class RuleState:
    active: bool = False
    consecutive_trigger_count: int = 0
    consecutive_recovery_count: int = 0
    recovery_started_at: datetime | None = None
    last_triggered_at: datetime | None = None


@dataclass(frozen=True)
class Measurement:
    eligible: bool
    observed: float | None
    trigger_condition: bool
    recovery_condition: bool
    scope: str | None
    evidence: tuple[str, ...]
    reason: str
    requires_traffic_for_recovery: bool = True


@dataclass(frozen=True)
class DetectorEvaluation:
    rule_id: str
    detector_type: DetectorType
    evaluated_at: datetime
    eligible: bool
    triggered: bool
    recovered: bool
    active: bool
    observed: float | None
    scope: str | None
    reason: str
    evidence: tuple[str, ...]
    state: RuleState


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    parsed = float(value)
    return parsed if math.isfinite(parsed) else None


def _count(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _threshold(rule: Rule) -> float:
    return rule.threshold


def measure_error_rate(rule: Rule, sample: DetectionSample, _now: datetime) -> Measurement:
    count = _count(sample.request_count)
    value = _number(sample.error_rate)
    eligible = count is not None and count >= rule.min_requests and value is not None and 0 <= value <= 1
    recovery = rule.recovery_threshold if rule.recovery_threshold is not None else _threshold(rule) * 0.5
    return Measurement(
        eligible,
        value,
        bool(eligible and value is not None and value >= rule.threshold),
        bool(eligible and value is not None and value <= recovery),
        None,
        (f"requests={count}", f"error_rate={value}"),
        "error_rate_threshold_met" if eligible and value is not None and value >= rule.threshold else "below_error_rate_threshold",
    )


def measure_http_5xx(rule: Rule, sample: DetectionSample, _now: datetime) -> Measurement:
    count = _count(sample.request_count)
    value = _number(sample.http_5xx_rate)
    eligible = count is not None and count >= rule.min_requests and value is not None and 0 <= value <= 1
    recovery = rule.recovery_threshold if rule.recovery_threshold is not None else rule.threshold * 0.5
    return Measurement(
        eligible,
        value,
        bool(eligible and value is not None and value >= rule.threshold),
        bool(eligible and value is not None and value <= recovery),
        None,
        (f"requests={count}", f"http_5xx_rate={value}"),
        "http_5xx_threshold_met" if eligible and value is not None and value >= rule.threshold else "below_http_5xx_threshold",
    )


def measure_latency(rule: Rule, sample: DetectionSample, _now: datetime) -> Measurement:
    percentile = str(rule.params.get("percentile", "p95")).lower()
    if percentile not in {"p95", "p99"}:
        raise ValueError("latency rule percentile must be p95 or p99")
    observed = _number(sample.p95_latency_ms if percentile == "p95" else sample.p99_latency_ms)
    baseline = _number(sample.baseline_p95_ms if percentile == "p95" else sample.baseline_p99_ms)
    request_count = _count(sample.request_count)
    absolute_floor = _number(rule.params.get("absolute_floor_ms", 500.0))
    baseline_floor = _number(rule.params.get("baseline_floor_ms", 1.0))
    ratio_threshold = _number(rule.params.get("ratio_threshold", 3.0))
    recovery_ratio = _number(rule.params.get("recovery_ratio", max(1.0, (ratio_threshold or 3.0) * 0.5)))
    recovery_floor = _number(rule.params.get("recovery_floor_ms", (absolute_floor or 500.0) * 0.5))
    if (
        absolute_floor is None
        or absolute_floor < 0
        or baseline_floor is None
        or baseline_floor <= 0
        or ratio_threshold is None
        or ratio_threshold <= 0
        or recovery_ratio is None
        or recovery_ratio < 0
        or recovery_floor is None
        or recovery_floor < 0
    ):
        raise ValueError("latency rule parameters must be finite and within range")
    eligible = (
        observed is not None
        and baseline is not None
        and baseline >= 0
        and request_count is not None
        and request_count >= rule.min_requests
    )
    ratio = observed / max(baseline or 0.0, baseline_floor) if eligible and observed is not None else None
    trigger = bool(
        eligible
        and observed is not None
        and ratio is not None
        and observed >= absolute_floor
        and ratio >= ratio_threshold
    )
    recover = bool(
        eligible
        and observed is not None
        and ratio is not None
        and observed <= recovery_floor
        and ratio <= recovery_ratio
    )
    return Measurement(
        eligible,
        ratio,
        trigger,
        recover,
        None,
        (f"percentile={percentile}", f"observed_ms={observed}", f"baseline_ms={baseline}", f"ratio={ratio}"),
        "latency_degraded" if trigger else "latency_below_trigger",
    )


def measure_exception_frequency(rule: Rule, sample: DetectionSample, _now: datetime) -> Measurement:
    candidates = [
        (fingerprint, _count(count))
        for fingerprint, count in sample.exception_counts.items()
        if isinstance(fingerprint, str) and fingerprint and _count(count) is not None
    ]
    if not candidates:
        return Measurement(False, None, False, False, None, (), "no_exception_counts")
    fingerprint, count = max(candidates, key=lambda item: (item[1] or 0, item[0]))
    value = float(count or 0)
    recovery = rule.recovery_threshold if rule.recovery_threshold is not None else rule.threshold * 0.5
    return Measurement(
        True,
        value,
        value >= rule.threshold,
        value <= recovery,
        fingerprint,
        (f"fingerprint={fingerprint}", f"occurrences={count}"),
        "exception_frequency_threshold_met" if value >= rule.threshold else "below_exception_frequency_threshold",
        requires_traffic_for_recovery=False,
    )


def measure_service_unavailable(rule: Rule, sample: DetectionSample, now: datetime) -> Measurement:
    heartbeat_at = sample.last_heartbeat_at
    if (
        not sample.expects_heartbeat
        or _count(sample.service_history_windows) is None
        or sample.service_history_windows < rule.min_history_windows
        or heartbeat_at is None
        or _count(sample.heartbeat_interval_seconds) is None
        or sample.heartbeat_interval_seconds <= 0
    ):
        return Measurement(False, None, False, False, sample.service_name, (), "insufficient_heartbeat_history")
    age_seconds = max(0.0, (_utc(now) - _utc(heartbeat_at)).total_seconds())
    multiplier = _number(rule.params.get("stale_multiplier", 3.0))
    if multiplier is None or multiplier <= 0:
        raise ValueError("heartbeat stale multiplier must be positive and finite")
    stale_after = sample.heartbeat_interval_seconds * multiplier
    return Measurement(
        True,
        age_seconds,
        age_seconds >= stale_after,
        age_seconds <= sample.heartbeat_interval_seconds,
        sample.service_name,
        (f"heartbeat_age_seconds={age_seconds:.3f}", f"stale_after_seconds={stale_after:.3f}"),
        "heartbeat_stale" if age_seconds >= stale_after else "heartbeat_recent",
        requires_traffic_for_recovery=False,
    )


def measure_database_failures(rule: Rule, sample: DetectionSample, _now: datetime) -> Measurement:
    count = _count(sample.database_failure_count)
    eligible = count is not None
    value = float(count) if count is not None else None
    recovery = rule.recovery_threshold if rule.recovery_threshold is not None else rule.threshold * 0.5
    return Measurement(
        eligible,
        value,
        bool(eligible and value is not None and value >= rule.threshold),
        bool(eligible and value is not None and value <= recovery),
        None,
        (f"database_failures={count}",),
        "database_failure_threshold_met" if eligible and value is not None and value >= rule.threshold else "below_database_failure_threshold",
    )


def measure_dependency_failures(rule: Rule, sample: DetectionSample, _now: datetime) -> Measurement:
    candidates = [
        (peer, _count(count))
        for peer, count in sample.dependency_failure_counts.items()
        if isinstance(peer, str) and peer and _count(count) is not None
    ]
    if not candidates:
        return Measurement(False, None, False, False, None, (), "no_dependency_failure_counts")
    peer, count = max(candidates, key=lambda item: (item[1] or 0, item[0]))
    value = float(count or 0)
    recovery = rule.recovery_threshold if rule.recovery_threshold is not None else rule.threshold * 0.5
    return Measurement(
        True,
        value,
        value >= rule.threshold,
        value <= recovery,
        peer,
        (f"peer_service={peer}", f"dependency_failures={count}"),
        "dependency_failure_threshold_met" if value >= rule.threshold else "below_dependency_failure_threshold",
        requires_traffic_for_recovery=False,
    )


def measure_critical_events(rule: Rule, sample: DetectionSample, _now: datetime) -> Measurement:
    count = _count(sample.critical_event_count)
    eligible = count is not None
    value = float(count) if count is not None else None
    recovery = rule.recovery_threshold if rule.recovery_threshold is not None else rule.threshold * 0.5
    return Measurement(
        eligible,
        value,
        bool(eligible and value is not None and value >= rule.threshold),
        bool(eligible and value is not None and value <= recovery),
        None,
        (f"critical_events={count}",),
        "critical_event_threshold_met" if eligible and value is not None and value >= rule.threshold else "below_critical_event_threshold",
        requires_traffic_for_recovery=False,
    )


def evaluate_rule(
    rule: Rule,
    sample: DetectionSample,
    state: RuleState,
    *,
    clock: Clock,
) -> DetectorEvaluation:
    """Advance one rule state using only its sample, prior state, and injected clock."""
    from app.detection.detector_registry import measure_for_rule

    now = _utc(clock.now())
    measurement = measure_for_rule(rule, sample, now)
    if not measurement.eligible:
        # A gap cannot contribute to a trigger or recovery streak.
        unchanged = RuleState(
            active=state.active,
            consecutive_trigger_count=0,
            consecutive_recovery_count=0,
            recovery_started_at=None,
            last_triggered_at=state.last_triggered_at,
        )
        return DetectorEvaluation(
            rule.rule_id,
            rule.detector_type,
            now,
            False,
            False,
            False,
            state.active,
            measurement.observed,
            measurement.scope,
            measurement.reason,
            measurement.evidence,
            unchanged,
        )

    if state.active:
        enough_traffic = (
            not measurement.requires_traffic_for_recovery
            or (_count(sample.request_count) or 0) >= max(1, rule.min_requests)
        )
        if measurement.recovery_condition and enough_traffic:
            recovery_count = state.consecutive_recovery_count + 1
            recovery_started = state.recovery_started_at or now
            elapsed = max(0.0, (now - _utc(recovery_started)).total_seconds())
            recovered = (
                recovery_count >= rule.recovery_consecutive
                and elapsed >= rule.recovery_window_seconds
            )
            next_state = RuleState(
                active=not recovered,
                consecutive_trigger_count=0,
                consecutive_recovery_count=0 if recovered else recovery_count,
                recovery_started_at=None if recovered else recovery_started,
                last_triggered_at=state.last_triggered_at,
            )
            return DetectorEvaluation(
                rule.rule_id,
                rule.detector_type,
                now,
                True,
                False,
                recovered,
                not recovered,
                measurement.observed,
                measurement.scope,
                "recovery_conditions_met" if recovered else "recovery_hysteresis_pending",
                measurement.evidence,
                next_state,
            )
        next_state = RuleState(True, 0, 0, None, state.last_triggered_at)
        return DetectorEvaluation(
            rule.rule_id,
            rule.detector_type,
            now,
            True,
            False,
            False,
            True,
            measurement.observed,
            measurement.scope,
            "trigger_condition_persists" if measurement.trigger_condition else "recovery_condition_not_met",
            measurement.evidence,
            next_state,
        )

    trigger_count = state.consecutive_trigger_count + 1 if measurement.trigger_condition else 0
    if measurement.trigger_condition and trigger_count >= rule.consecutive_windows:
        cooldown_active = False
        if state.last_triggered_at is not None:
            cooldown_active = max(0.0, (now - _utc(state.last_triggered_at)).total_seconds()) < rule.cooldown_seconds
        if not cooldown_active:
            next_state = RuleState(True, 0, 0, None, now)
            return DetectorEvaluation(
                rule.rule_id,
                rule.detector_type,
                now,
                True,
                True,
                False,
                True,
                measurement.observed,
                measurement.scope,
                measurement.reason,
                measurement.evidence,
                next_state,
            )
        reason = "cooldown_active"
    else:
        reason = measurement.reason

    next_state = RuleState(
        False,
        trigger_count,
        0,
        None,
        state.last_triggered_at,
    )
    return DetectorEvaluation(
        rule.rule_id,
        rule.detector_type,
        now,
        True,
        False,
        False,
        False,
        measurement.observed,
        measurement.scope,
        reason,
        measurement.evidence,
        next_state,
    )


DEFAULT_RULES: tuple[Rule, ...] = (
    Rule(
        "builtin.error_rate_spike.v1",
        "Error rate spike",
        DetectorType.ERROR_RATE_SPIKE,
        5,
        0.05,
        min_requests=20,
        consecutive_windows=2,
        recovery_threshold=0.025,
        recovery_consecutive=2,
        recovery_window_seconds=60,
        required_evidence=("request_count", "error_rate"),
    ),
    Rule(
        "builtin.http_5xx_spike.v1",
        "HTTP 5xx spike",
        DetectorType.HTTP_5XX_SPIKE,
        5,
        0.03,
        min_requests=20,
        recovery_threshold=0.015,
        required_evidence=("request_count", "http_5xx_rate"),
    ),
    Rule(
        "builtin.latency_degradation.v1",
        "Latency degradation",
        DetectorType.LATENCY_DEGRADATION,
        5,
        3.0,
        min_requests=20,
        consecutive_windows=2,
        recovery_threshold=1.5,
        recovery_consecutive=2,
        recovery_window_seconds=60,
        params={"percentile": "p95", "ratio_threshold": 3.0, "absolute_floor_ms": 500.0, "recovery_ratio": 1.5, "recovery_floor_ms": 250.0},
        required_evidence=("request_count", "p95_latency_ms", "baseline_p95_ms"),
    ),
    Rule(
        "builtin.exception_frequency.v1",
        "Exception frequency",
        DetectorType.EXCEPTION_FREQUENCY,
        5,
        10,
        recovery_threshold=5,
        required_evidence=("fingerprint", "occurrence_count"),
    ),
    Rule(
        "builtin.service_unavailable.v1",
        "Service heartbeat missing",
        DetectorType.SERVICE_UNAVAILABLE,
        1,
        3.0,
        min_history_windows=10,
        cooldown_seconds=300,
        params={"stale_multiplier": 3.0},
        required_evidence=("expects_heartbeat", "service_history_windows", "last_heartbeat_at"),
    ),
    Rule(
        "builtin.database_failure_pattern.v1",
        "Database failure pattern",
        DetectorType.DATABASE_FAILURE_PATTERN,
        5,
        3,
        recovery_threshold=1,
        required_evidence=("database_failure_count",),
    ),
    Rule(
        "builtin.dependency_degradation.v1",
        "Dependency degradation",
        DetectorType.DEPENDENCY_DEGRADATION,
        5,
        3,
        recovery_threshold=1,
        required_evidence=("peer_service", "dependency_failure_count"),
    ),
    Rule(
        "builtin.repeated_critical_events.v1",
        "Repeated critical events",
        DetectorType.REPEATED_CRITICAL_EVENTS,
        5,
        3,
        recovery_threshold=1,
        required_evidence=("critical_event_count",),
    ),
)
