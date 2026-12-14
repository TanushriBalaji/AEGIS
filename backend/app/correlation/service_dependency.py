"""Observed dependency matching and trace-only undirected co-occurrence edges."""

from dataclasses import dataclass
from itertools import combinations


@dataclass(frozen=True, order=True)
class ObservedDependencyEdge:
    source_service: str
    target_service: str
    kind: str = "observed"
    directed: bool = True


def observed_edge_matches(
    left_service: str,
    right_service: str,
    edges: tuple[ObservedDependencyEdge, ...],
) -> bool:
    return any(
        (edge.source_service == left_service and edge.target_service == right_service)
        or (not edge.directed and edge.source_service == right_service and edge.target_service == left_service)
        for edge in edges
    )


def trace_cooccurrence_edges(events: tuple[object, ...]) -> tuple[ObservedDependencyEdge, ...]:
    by_trace: dict[str, set[str]] = {}
    for event in events:
        trace_id = getattr(event, "trace_id", None)
        service = getattr(event, "service_name", None)
        if isinstance(trace_id, str) and trace_id and isinstance(service, str) and service:
            by_trace.setdefault(trace_id, set()).add(service)
    pairs: set[tuple[str, str]] = set()
    for services in by_trace.values():
        pairs.update(combinations(sorted(services), 2))
    return tuple(
        ObservedDependencyEdge(left, right, "trace_cooccurrence", directed=False)
        for left, right in sorted(pairs)
    )
