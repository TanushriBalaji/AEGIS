"""Deterministic, numeric-only incident severity policy with hysteresis."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import math

from app.detection.clock import Clock


class Severity(str, Enum):
    SEV_1 = "SEV-1"
    SEV_2 = "SEV-2"
    SEV_3 = "SEV-3"
    SEV_4 = "SEV-4"
    INFORMATIONAL = "INFORMATIONAL"


_ORDER = (Severity.SEV_1, Severity.SEV_2, Severity.SEV_3, Severity.SEV_4, Severity.INFORMATIONAL)
_RANK = {severity: rank for rank, severity in enumerate(_ORDER)}


class EvidenceStrength(str, Enum):
    DIRECT = "DIRECT"
    STRONG = "STRONG"
    WEAK = "WEAK"
    NONE = "NONE"


class Criticality(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class SeverityInputs:
    error_rate: float = 0.0
    http_5xx_rate: float = 0.0
    duration_seconds: float = 0.0
    affected_service_count: int = 1
    critical_event_count: int = 0
    latency_ratio: float = 0.0
    service_criticality: Criticality = Criticality.MEDIUM
    dependency_impact: bool = False
    evidence_strength: EvidenceStrength = EvidenceStrength.NONE

    def __post_init__(self) -> None:
        for name in ("error_rate", "http_5xx_rate"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 1:
                raise ValueError(f"{name} must be a finite rate in [0, 1]")
        for name in ("duration_seconds", "latency_ratio"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                raise ValueError(f"{name} must be a finite nonnegative number")
        if (
            isinstance(self.affected_service_count, bool)
            or not isinstance(self.affected_service_count, int)
            or self.affected_service_count < 0
        ):
            raise ValueError("affected_service_count must be nonnegative")
        if (
            isinstance(self.critical_event_count, bool)
            or not isinstance(self.critical_event_count, int)
            or self.critical_event_count < 0
        ):
            raise ValueError("critical_event_count must be nonnegative")
        if not isinstance(self.service_criticality, Criticality):
            raise ValueError("service_criticality must be a Criticality value")
        if not isinstance(self.evidence_strength, EvidenceStrength):
            raise ValueError("evidence_strength must be an EvidenceStrength value")


@dataclass(frozen=True)
class SeverityPolicy:
    sev2_error_rate: float = 0.20
    sev2_5xx_rate: float = 0.10
    sev2_critical_events: int = 5
    sev2_latency_ratio: float = 5.0
    sev3_error_rate: float = 0.05
    sev3_5xx_rate: float = 0.03
    sev3_critical_events: int = 3
    sev3_latency_ratio: float = 3.0
    sev1_sustained_seconds: float = 300.0
    auto_downgrade_hold: int = 3

    def __post_init__(self) -> None:
        for name in (
            "sev2_error_rate", "sev2_5xx_rate", "sev3_error_rate", "sev3_5xx_rate",
        ):
            value = getattr(self, name)
            if not math.isfinite(value) or not 0 <= value <= 1:
                raise ValueError(f"{name} must be a finite rate in [0, 1]")
        for name in ("sev2_latency_ratio", "sev3_latency_ratio", "sev1_sustained_seconds"):
            value = getattr(self, name)
            if not math.isfinite(value) or value < 0:
                raise ValueError(f"{name} must be finite and nonnegative")
        if min(self.sev2_critical_events, self.sev3_critical_events) < 0 or self.auto_downgrade_hold <= 0:
            raise ValueError("severity counts and downgrade hold are out of range")


@dataclass(frozen=True)
class SeverityState:
    consecutive_lower_evaluations: int = 0


@dataclass(frozen=True)
class SeverityDecision:
    severity: Severity
    candidate_severity: Severity
    reason_factors: tuple[str, ...]
    changed: bool
    previous_severity: Severity | None
    evaluated_at: datetime
    state: SeverityState


def _numeric_candidate(inputs: SeverityInputs, policy: SeverityPolicy) -> tuple[Severity, list[str]]:
    factors: list[str] = []
    direct_or_strong = inputs.evidence_strength in {EvidenceStrength.DIRECT, EvidenceStrength.STRONG}
    critical_service = inputs.service_criticality is Criticality.CRITICAL
    multi_service = inputs.affected_service_count >= 2 and direct_or_strong
    sev1_impact = critical_service or multi_service
    sev1_guard = (
        inputs.duration_seconds >= policy.sev1_sustained_seconds
        and sev1_impact
        and direct_or_strong
    )
    if sev1_guard:
        factors.append("sev1_guard:sustained_and_critical_or_multi_service_with_direct_or_strong_evidence")
        return Severity.SEV_1, factors

    severe_metrics = (
        inputs.error_rate >= policy.sev2_error_rate
        or inputs.http_5xx_rate >= policy.sev2_5xx_rate
        or inputs.critical_event_count >= policy.sev2_critical_events
        or inputs.latency_ratio >= policy.sev2_latency_ratio
    )
    moderate_metrics = (
        inputs.error_rate >= policy.sev3_error_rate
        or inputs.http_5xx_rate >= policy.sev3_5xx_rate
        or inputs.critical_event_count >= policy.sev3_critical_events
        or inputs.latency_ratio >= policy.sev3_latency_ratio
        or multi_service
    )
    if severe_metrics:
        candidate = Severity.SEV_2
        factors.append("numeric_metrics:sev2_threshold_met")
    elif moderate_metrics:
        candidate = Severity.SEV_3
        factors.append("numeric_metrics:sev3_threshold_met")
    elif inputs.dependency_impact and direct_or_strong:
        candidate = Severity.SEV_3
        factors.append("dependency_impact:observed_with_direct_or_strong_evidence")
    else:
        candidate = Severity.INFORMATIONAL
        factors.append("numeric_metrics:below_severity_thresholds")

    # Criticality can move a tier by one level. A weak association cannot grant
    # the positive criticality adjustment.
    if inputs.service_criticality is Criticality.CRITICAL and direct_or_strong:
        # The service-tier shift cannot bypass the SEV-1 sustained-impact guard.
        if candidate is not Severity.SEV_2 or sev1_guard:
            candidate = _ORDER[max(0, _RANK[candidate] - 1)]
            factors.append("critical_service_adjustment:one_tier_more_severe")
        else:
            factors.append("critical_service_adjustment:held_below_sev1_guard")
    elif inputs.service_criticality is Criticality.LOW:
        candidate = _ORDER[min(len(_ORDER) - 1, _RANK[candidate] + 1)]
        factors.append("low_criticality_adjustment:one_tier_less_severe")

    if inputs.dependency_impact and direct_or_strong:
        factors.append("dependency_impact:observed")
    if inputs.evidence_strength is EvidenceStrength.WEAK:
        factors.append("evidence_strength:weak")
    elif inputs.evidence_strength in {EvidenceStrength.DIRECT, EvidenceStrength.STRONG}:
        factors.append(f"evidence_strength:{inputs.evidence_strength.value.lower()}")
    return candidate, factors


def evaluate_severity(
    inputs: SeverityInputs,
    *,
    current: Severity | None = None,
    state: SeverityState = SeverityState(),
    policy: SeverityPolicy = SeverityPolicy(),
    clock: Clock,
) -> SeverityDecision:
    """Select a deterministic candidate, with immediate escalation and held downgrade."""
    now = clock.now()
    now = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)
    candidate, factors = _numeric_candidate(inputs, policy)
    if current is None:
        return SeverityDecision(candidate, candidate, tuple(factors), True, None, now, SeverityState())

    current_rank = _RANK[current]
    candidate_rank = _RANK[candidate]
    if candidate_rank < current_rank:
        factors.append("severity_escalation:immediate")
        return SeverityDecision(candidate, candidate, tuple(factors), True, current, now, SeverityState())
    if candidate_rank == current_rank:
        return SeverityDecision(current, candidate, tuple(factors), False, current, now, SeverityState())

    lower_count = state.consecutive_lower_evaluations + 1
    if lower_count < policy.auto_downgrade_hold:
        factors.append(f"severity_downgrade:held_{lower_count}_of_{policy.auto_downgrade_hold}_evaluations")
        return SeverityDecision(current, candidate, tuple(factors), False, current, now, SeverityState(lower_count))

    downgraded = _ORDER[current_rank + 1]
    factors.append("severity_downgrade:one_tier_after_hold")
    return SeverityDecision(downgraded, candidate, tuple(factors), True, current, now, SeverityState())
