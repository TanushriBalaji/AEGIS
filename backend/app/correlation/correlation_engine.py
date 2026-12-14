"""Bounded evidence correlation over sanitized event metadata."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from heapq import nsmallest
import math
from types import MappingProxyType

from app.correlation.fingerprint_groups import shared_fingerprint, stack_frame_hashes
from app.correlation.service_dependency import (
    ObservedDependencyEdge,
    observed_edge_matches,
    trace_cooccurrence_edges,
)
from app.correlation.temporal import interval_distance_seconds, temporally_close, utc
from app.correlation.trace_correlation import shared_identifiers

MAX_CORRELATION_EVENTS = 2_000
MAX_CORRELATION_RESULTS = 5_000
MAX_OBSERVED_DEPENDENCY_EDGES = 2_000
MAX_METRIC_KEYS = 32


class ConfidenceClass(str, Enum):
    DIRECT = "DIRECT"
    STRONG = "STRONG"
    WEAK = "WEAK"


@dataclass(frozen=True)
class CorrelationEvent:
    event_id: str
    occurred_at: datetime
    service_name: str
    fingerprint: str | None = None
    trace_id: str | None = None
    request_id: str | None = None
    correlation_id: str | None = None
    stack_frames: tuple[str, ...] = ()
    metrics: Mapping[str, float] = field(default_factory=dict)
    _stack_hashes: frozenset[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.event_id, str) or not self.event_id or len(self.event_id) > 200:
            raise ValueError("event_id must contain 1 to 200 characters")
        if not isinstance(self.service_name, str) or not self.service_name or len(self.service_name) > 100:
            raise ValueError("service_name must contain 1 to 100 characters")
        if not isinstance(self.occurred_at, datetime):
            raise ValueError("occurred_at must be a datetime")
        frames = tuple(frame for frame in self.stack_frames[:64] if isinstance(frame, str))
        object.__setattr__(self, "stack_frames", frames)
        object.__setattr__(self, "_stack_hashes", stack_frame_hashes(frames))
        # At most 32 short metric names are retained; values are checked during
        # comparison and nonnumeric values are ignored.
        metric_keys = nsmallest(32, (key for key in self.metrics if isinstance(key, str) and key), key=str)
        bounded_metrics = {key[:64]: self.metrics[key] for key in metric_keys}
        object.__setattr__(self, "metrics", MappingProxyType(bounded_metrics))


@dataclass(frozen=True)
class CorrelationResult:
    source_event_id: str
    related_event_ids: tuple[str, ...]
    method: str
    score: float | None
    evidence: tuple[str, ...]
    interval_start: datetime
    interval_end: datetime
    services: tuple[str, ...]
    confidence: ConfidenceClass


@dataclass(frozen=True)
class CorrelationBatch:
    results: tuple[CorrelationResult, ...]
    events_truncated: bool
    results_truncated: bool
    edges_truncated: bool
    input_count: int
    edge_input_count: int
    processed_count: int


def _metric_matches(left: Mapping[str, float], right: Mapping[str, float]) -> tuple[str, ...]:
    matches: list[str] = []
    keys = sorted(set(left) & set(right))[:MAX_METRIC_KEYS]
    for key in keys:
        a, b = left[key], right[key]
        if (
            isinstance(a, bool) or isinstance(b, bool)
            or not isinstance(a, (int, float)) or not isinstance(b, (int, float))
            or not math.isfinite(a) or not math.isfinite(b)
        ):
            continue
        scale = max(abs(a), abs(b), 1e-9)
        if abs(a - b) / scale <= 0.10:
            matches.append(f"metric_similarity:{key}")
    return tuple(matches)


def _pair_result(
    left: CorrelationEvent,
    right: CorrelationEvent,
    *,
    temporal_window_seconds: float,
    edges: tuple[ObservedDependencyEdge, ...],
) -> CorrelationResult | None:
    evidence = list(shared_identifiers(left, right))
    independent: set[str] = set()
    if shared_fingerprint(left.fingerprint, right.fingerprint):
        evidence.append("shared_fingerprint")
        independent.add("fingerprint")
    stack_overlap = left._stack_hashes & right._stack_hashes
    if stack_overlap:
        evidence.append(f"shared_stack_frame_hashes:{len(stack_overlap)}")
        independent.add("stack_frame")
    metric_evidence = _metric_matches(left.metrics, right.metrics)
    evidence.extend(metric_evidence)
    if metric_evidence:
        independent.add("metrics")
    same_observed_edge = observed_edge_matches(left.service_name, right.service_name, edges)
    if same_observed_edge:
        evidence.append("observed_dependency_edge")
        independent.add("dependency")

    gap = interval_distance_seconds(left.occurred_at, right.occurred_at)
    in_temporal_window = temporally_close(left.occurred_at, right.occurred_at, temporal_window_seconds)
    if in_temporal_window:
        evidence.append(f"temporal_distance_seconds:{gap:.3f}")
    direct_ids = shared_identifiers(left, right)
    if direct_ids:
        confidence = ConfidenceClass.DIRECT
    elif len(independent) >= 2:
        confidence = ConfidenceClass.STRONG
    elif evidence and in_temporal_window:
        confidence = ConfidenceClass.WEAK
    else:
        return None

    method_parts = []
    if direct_ids:
        method_parts.append("trace")
    method_parts.extend(sorted(independent))
    if in_temporal_window:
        method_parts.append("temporal")
    method = "+".join(dict.fromkeys(method_parts)) or "temporal"
    # Score is only a bounded evidence-strength hint; severity must use its own
    # numeric inputs and explicit confidence guard.
    score = min(1.0, (len(independent) + (1 if direct_ids else 0)) / 4.0) if independent or direct_ids else None
    start, end = sorted((utc(left.occurred_at), utc(right.occurred_at)))
    return CorrelationResult(
        source_event_id=left.event_id,
        related_event_ids=(right.event_id,),
        method=method,
        score=score,
        evidence=tuple(evidence[:32]),
        interval_start=start,
        interval_end=end,
        services=tuple(sorted({left.service_name[:100], right.service_name[:100]})),
        confidence=confidence,
    )


def derive_trace_cooccurrence_edges(events: Sequence[CorrelationEvent]) -> tuple[ObservedDependencyEdge, ...]:
    """Derive undirected trace co-occurrence edges, never inferred call direction."""
    bounded = tuple(events[:MAX_CORRELATION_EVENTS])
    return trace_cooccurrence_edges(bounded)


def correlate_events(
    events: Sequence[CorrelationEvent],
    *,
    observed_edges: Sequence[ObservedDependencyEdge] = (),
    temporal_window_seconds: float = 300.0,
    max_results: int = MAX_CORRELATION_RESULTS,
) -> CorrelationBatch:
    """Correlate sanitized events with bounded input and output sizes.

    Message text is deliberately absent from `CorrelationEvent` and cannot
    affect matches, evidence, confidence, or scores.
    """
    if temporal_window_seconds < 0 or not math.isfinite(temporal_window_seconds):
        raise ValueError("temporal_window_seconds must be finite and nonnegative")
    if max_results <= 0:
        raise ValueError("max_results must be positive")
    input_count = len(events)
    bounded = list(events[:MAX_CORRELATION_EVENTS])
    bounded.sort(key=lambda event: (utc(event.occurred_at), event.event_id))
    edge_input_count = len(observed_edges)
    edges = tuple(observed_edges[:MAX_OBSERVED_DEPENDENCY_EDGES])
    cap = min(max_results, MAX_CORRELATION_RESULTS)
    results: list[CorrelationResult] = []
    results_truncated = False
    seen_pairs: set[tuple[int, int]] = set()

    # Phase 1: prioritize DIRECT shared-identifier pairs (trace/request/correlation IDs)
    # so high-confidence links are never starved out by WEAK temporal-only pairs.
    id_groups: dict[tuple[str, str], list[int]] = {}
    for index, event in enumerate(bounded):
        for field_name in ("trace_id", "request_id", "correlation_id"):
            val = getattr(event, field_name)
            if val:
                id_groups.setdefault((field_name, val), []).append(index)

    for indices in id_groups.values():
        if len(indices) < 2:
            continue
        for pos, left_index in enumerate(indices):
            for right_index in indices[pos + 1 :]:
                pair = (left_index, right_index)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                result = _pair_result(
                    bounded[left_index],
                    bounded[right_index],
                    temporal_window_seconds=temporal_window_seconds,
                    edges=edges,
                )
                if result is None:
                    continue
                if len(results) >= cap:
                    results_truncated = True
                    break
                results.append(result)
            if results_truncated:
                break
        if results_truncated:
            break

    # Phase 2: remaining STRONG / WEAK pairs up to the result cap.
    if not results_truncated:
        for left_index, left in enumerate(bounded):
            for right_offset, right in enumerate(bounded[left_index + 1 :], start=left_index + 1):
                if (left_index, right_offset) in seen_pairs:
                    continue
                result = _pair_result(
                    left,
                    right,
                    temporal_window_seconds=temporal_window_seconds,
                    edges=edges,
                )
                if result is None:
                    continue
                if len(results) >= cap:
                    results_truncated = True
                    break
                results.append(result)
            if results_truncated:
                break
    return CorrelationBatch(
        results=tuple(results),
        events_truncated=input_count > len(bounded),
        results_truncated=results_truncated,
        edges_truncated=edge_input_count > len(edges),
        input_count=input_count,
        edge_input_count=edge_input_count,
        processed_count=len(bounded),
    )
