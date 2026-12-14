"""Pure built-in detector dispatch and additive default-rule seeding helpers."""

from collections.abc import Mapping
from datetime import datetime
from types import MappingProxyType
from typing import Callable

from app.detection.rules import (
    DEFAULT_RULES,
    DetectionSample,
    DetectorType,
    Measurement,
    Rule,
    measure_critical_events,
    measure_database_failures,
    measure_dependency_failures,
    measure_error_rate,
    measure_exception_frequency,
    measure_http_5xx,
    measure_latency,
    measure_service_unavailable,
)

MeasureFunction = Callable[[Rule, DetectionSample, datetime], Measurement]

DETECTORS: Mapping[DetectorType, MeasureFunction] = MappingProxyType(
    {
        DetectorType.ERROR_RATE_SPIKE: measure_error_rate,
        DetectorType.HTTP_5XX_SPIKE: measure_http_5xx,
        DetectorType.LATENCY_DEGRADATION: measure_latency,
        DetectorType.EXCEPTION_FREQUENCY: measure_exception_frequency,
        DetectorType.SERVICE_UNAVAILABLE: measure_service_unavailable,
        DetectorType.DATABASE_FAILURE_PATTERN: measure_database_failures,
        DetectorType.DEPENDENCY_DEGRADATION: measure_dependency_failures,
        DetectorType.REPEATED_CRITICAL_EVENTS: measure_critical_events,
    }
)


def measure_for_rule(rule: Rule, sample: DetectionSample, now: datetime) -> Measurement:
    """Measure a sample with its registered pure detector implementation."""
    return DETECTORS[rule.detector_type](rule, sample, now)


def seed_missing_defaults(existing: Mapping[str, Rule]) -> dict[str, Rule]:
    """Return default rules merged into a snapshot without replacing admin edits.

    The persistence layer in a later milestone can insert only returned entries
    that are absent from storage. This function has no database dependency.
    """
    merged = dict(existing)
    for rule in DEFAULT_RULES:
        merged.setdefault(rule.rule_id, rule)
    return merged


def missing_defaults(existing: Mapping[str, Rule]) -> tuple[Rule, ...]:
    """List only default rule IDs absent from the current persisted snapshot."""
    return tuple(rule for rule in DEFAULT_RULES if rule.rule_id not in existing)
