from datetime import datetime, timedelta, timezone

from app.correlation.correlation_engine import (
    MAX_CORRELATION_EVENTS,
    MAX_OBSERVED_DEPENDENCY_EDGES,
    ConfidenceClass,
    CorrelationEvent,
    ObservedDependencyEdge,
    correlate_events,
    derive_trace_cooccurrence_edges,
)
from app.correlation.service_dependency import observed_edge_matches
from app.detection.clock import FixedClock
from app.detection.severity import EvidenceStrength, Severity, SeverityInputs, evaluate_severity


BASE = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _event(event_id: str, **kwargs: object) -> CorrelationEvent:
    return CorrelationEvent(event_id, BASE, kwargs.pop("service_name", "svc"), **kwargs)  # type: ignore[arg-type]


def test_direct_trace_request_and_correlation_ids() -> None:
    for field in ("trace_id", "request_id", "correlation_id"):
        first = _event("a", service_name="frontend", **{field: "id-1"})
        second = _event("b", service_name="inventory", **{field: "id-1"})
        result = correlate_events([first, second], temporal_window_seconds=0).results[0]
        assert result.confidence is ConfidenceClass.DIRECT
        assert result.source_event_id == "a" and result.related_event_ids == ("b",)
        assert result.interval_start == result.interval_end == BASE
        assert set(result.services) == {"frontend", "inventory"}


def test_fingerprint_stack_metric_and_observed_dependency_methods() -> None:
    first = _event("a", service_name="api", fingerprint="f-1", stack_frames=("  frame 1 ",), metrics={"p95": 100})
    second = _event("b", service_name="db", fingerprint="f-1", stack_frames=("frame 1",), metrics={"p95": 105})
    edge = ObservedDependencyEdge("api", "db", "database", directed=True)
    result = correlate_events([first, second], observed_edges=[edge]).results[0]
    assert result.confidence is ConfidenceClass.STRONG
    assert "fingerprint" in result.method
    assert "stack_frame" in result.method
    assert "metrics" in result.method
    assert "dependency" in result.method
    assert result.score is not None
    assert "shared_fingerprint" in result.evidence
    assert all("frame 1" not in item for item in result.evidence)


def test_temporal_only_is_weak_and_cannot_raise_severity() -> None:
    first = _event("a", service_name="api")
    second = _event("b", service_name="worker")
    result = correlate_events([first, second], temporal_window_seconds=1).results[0]
    assert result.confidence is ConfidenceClass.WEAK
    weak_decision = evaluate_severity(
        SeverityInputs(affected_service_count=2, evidence_strength=EvidenceStrength.WEAK),
        clock=FixedClock(BASE),
    )
    direct_decision = evaluate_severity(
        SeverityInputs(affected_service_count=2, evidence_strength=EvidenceStrength.DIRECT),
        clock=FixedClock(BASE),
    )
    assert weak_decision.severity is Severity.INFORMATIONAL
    assert direct_decision.severity is Severity.SEV_3


def test_fingerprint_alone_is_weak_and_has_evidence() -> None:
    results = correlate_events(
        [_event("a", fingerprint="same"), _event("b", fingerprint="same")],
        temporal_window_seconds=0,
    ).results
    assert len(results) == 1
    assert results[0].confidence is ConfidenceClass.WEAK
    assert "shared_fingerprint" in results[0].evidence


def test_dependency_graph_uses_observed_edges_and_trace_cooccurrence_only() -> None:
    observed = ObservedDependencyEdge("api", "db", "sql", directed=True)
    batch = correlate_events(
        [
            _event("a", service_name="api", trace_id="trace-1"),
            _event("b", service_name="db", trace_id="trace-1"),
            _event("c", service_name="queue"),
        ],
        observed_edges=[observed],
    )
    graph = derive_trace_cooccurrence_edges(
        [_event("a", service_name="api", trace_id="trace-2"), _event("b", service_name="inventory", trace_id="trace-2")]
    )
    assert len(batch.results) >= 1
    assert observed_edge_matches("api", "db", (observed,))
    assert not observed_edge_matches("api", "queue", (observed,))
    api_db = next(result for result in batch.results if result.source_event_id == "a" and result.related_event_ids == ("b",))
    assert "observed_dependency_edge" in api_db.evidence
    assert graph == (ObservedDependencyEdge("api", "inventory", "trace_cooccurrence", directed=False),)


def test_event_and_result_caps_are_explicit() -> None:
    many = [
        CorrelationEvent(f"e-{i}", BASE + timedelta(seconds=i), "svc", trace_id="shared")
        for i in range(MAX_CORRELATION_EVENTS + 1)
    ]
    batch = correlate_events(many, max_results=1)
    assert batch.events_truncated
    assert batch.processed_count == MAX_CORRELATION_EVENTS
    assert batch.results_truncated
    assert len(batch.results) == 1
    assert batch.input_count == MAX_CORRELATION_EVENTS + 1
    edges = [ObservedDependencyEdge(f"s-{i}", f"t-{i}") for i in range(MAX_OBSERVED_DEPENDENCY_EDGES + 1)]
    edge_limited = correlate_events([], observed_edges=edges)
    assert edge_limited.edges_truncated
    assert edge_limited.edge_input_count == MAX_OBSERVED_DEPENDENCY_EDGES + 1


def test_direct_trace_pairs_are_not_starved_by_weak_temporal_pairs() -> None:
    noise = [
        CorrelationEvent(f"noise-{i}", BASE + timedelta(seconds=i), f"svc-{i % 4}")
        for i in range(30)
    ]
    direct_a = CorrelationEvent("direct-a", BASE + timedelta(seconds=100), "checkout", trace_id="a" * 32)
    direct_b = CorrelationEvent("direct-b", BASE + timedelta(seconds=101), "inventory", trace_id="a" * 32)
    batch = correlate_events([*noise, direct_a, direct_b], max_results=20)
    assert batch.results_truncated is True
    assert any(
        r.confidence is ConfidenceClass.DIRECT and set(r.services) == {"checkout", "inventory"}
        for r in batch.results
    )

