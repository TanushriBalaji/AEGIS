"""Milestone 6 unit tests: context builder, evidence provenance, D4 confidence, D3 anti-fabrication validator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

from sqlalchemy.orm import Session

from app.detection.clock import FixedClock
from app.investigation.confidence import ConfidenceSignals, score_hypothesis_confidence
from app.investigation.context_builder import IncidentContextBuilder, populate_telemetry_evidence
from app.investigation.evidence import EvidenceBuilder, compute_provenance_hash, sanitize_plain_text
from app.investigation.validator import (
    INSUFFICIENT_EVIDENCE_MESSAGE,
    build_validation_catalog,
    validate_model_output,
)
from app.models.detection import (
    CorrelationConfidence,
    DependencyKind,
    DetectionRule,
    DetectorType,
    Incident,
    IncidentCorrelation,
    IncidentEvent,
    IncidentSeverity,
    IncidentStatus,
    MetricBucket,
    ServiceDependency,
)
from app.models.investigation import InvestigationConfidence, InvestigationEvidenceType
from app.models.telemetry_event import TelemetryEvent


def _sample_catalog():
    builder = EvidenceBuilder(max_items=20)
    ev1 = builder.add(
        evidence_type=InvestigationEvidenceType.STACK_TRACE,
        source_reference="incident:1:stack_trace:1",
        explanation="AttributeError in calculate_order_discount",
    )
    ev2 = builder.add(
        evidence_type=InvestigationEvidenceType.SOURCE_CODE,
        source_reference="code_chunk:abc",
        repository_id=1,
        commit_hash="b764118" + "0" * 33,
        path="app/pricing.py",
        start_line=27,
        end_line=35,
        symbol_name="calculate_order_discount",
        explanation="Indexed source for calculate_order_discount",
    )
    ev3 = builder.add(
        evidence_type=InvestigationEvidenceType.GIT_COMMIT,
        source_reference="git_commit:b764118",
        repository_id=1,
        commit_hash="b764118" + "0" * 33,
        explanation="Commit modifying app/pricing.py",
    )
    assert ev1 and ev2 and ev3
    ev_set = builder.build()

    chunks = [
        SimpleNamespace(
            repository_id=1,
            commit_hash="e0ba96c" + "0" * 33,
            path="app/pricing.py",
            start_line=27,
            end_line=35,
            symbol_name="calculate_order_discount",
        ),
        SimpleNamespace(
            repository_id=1,
            commit_hash="e0ba96c" + "0" * 33,
            path="app/store.py",
            start_line=44,
            end_line=57,
            symbol_name="InMemoryStore.create_order",
        ),
    ]
    catalog = build_validation_catalog(
        evidence_set=ev_set,
        code_chunks=chunks,
        valid_commit_hashes=["b764118" + "0" * 33, "e0ba96c" + "0" * 33],
        repository_id=1,
        indexed_commit_hash="e0ba96c" + "0" * 33,
    )
    return ev_set, catalog


# --- D4 Deterministic Confidence Scoring Tests ---


def test_confidence_temporal_proximity_alone_never_exceeds_low() -> None:
    clock = FixedClock(datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))
    assessment = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset({InvestigationEvidenceType.GIT_COMMIT}),
            has_mapped_source_code=False,
            has_telemetry_signal=False,
            git_change_relevance=1.0,
            temporal_consistent=True,
            llm_claimed_certainty="VERY_HIGH_100%",
        ),
        clock=clock,
    )
    assert assessment.level in {InvestigationConfidence.LOW, InvestigationConfidence.INSUFFICIENT}
    assert assessment.score <= 0.45
    assert "temporal_proximity_only<=LOW" in assessment.applied_caps
    assert assessment.stored_llm_certainty == "VERY_HIGH_100%"


def test_confidence_single_stack_trace_alone_never_exceeds_medium() -> None:
    clock = FixedClock(datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))
    assessment = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset({InvestigationEvidenceType.STACK_TRACE}),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=True,
            has_telemetry_signal=True,
            code_relationship_verified=True,
            llm_claimed_certainty="HIGH",
        ),
        clock=clock,
    )
    assert assessment.level == InvestigationConfidence.MEDIUM
    assert assessment.score <= 0.69
    assert "single_stack_trace_alone<=MEDIUM" in assessment.applied_caps


def test_confidence_high_requires_3_types_mapped_code_telemetry_and_no_contradiction() -> None:
    clock = FixedClock(datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))

    # 1. All prerequisites satisfied -> HIGH
    high_res = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset(
                {
                    InvestigationEvidenceType.STACK_TRACE,
                    InvestigationEvidenceType.SOURCE_CODE,
                    InvestigationEvidenceType.METRIC,
                    InvestigationEvidenceType.GIT_COMMIT,
                }
            ),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=True,
            has_telemetry_signal=True,
            trace_request_consistent=True,
            code_relationship_verified=True,
            git_change_relevance=0.88,
            temporal_consistent=True,
            contradicting_evidence_count=0,
            unresolved_contradiction=False,
        ),
        clock=clock,
    )
    assert high_res.level == InvestigationConfidence.HIGH
    assert high_res.score >= 0.75

    # 2. Only 2 evidence types (even with high raw score) -> capped at MEDIUM
    two_types = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset(
                {InvestigationEvidenceType.STACK_TRACE, InvestigationEvidenceType.SOURCE_CODE}
            ),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=True,
            has_telemetry_signal=True,
            trace_request_consistent=True,
            code_relationship_verified=True,
            git_change_relevance=0.9,
            temporal_consistent=True,
        ),
        clock=clock,
    )
    assert two_types.level == InvestigationConfidence.MEDIUM
    assert any("fewer_than_3_evidence_types" in cap for cap in two_types.applied_caps)

    # 3. Missing mapped source code -> capped at MEDIUM
    no_code = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset(
                {
                    InvestigationEvidenceType.LOG,
                    InvestigationEvidenceType.METRIC,
                    InvestigationEvidenceType.TRACE,
                    InvestigationEvidenceType.GIT_COMMIT,
                }
            ),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=False,
            has_telemetry_signal=True,
            trace_request_consistent=True,
            git_change_relevance=1.0,
            temporal_consistent=True,
        ),
        clock=clock,
    )
    assert no_code.level != InvestigationConfidence.HIGH

    # 4. Missing telemetry signal -> capped at MEDIUM
    no_telemetry = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset(
                {
                    InvestigationEvidenceType.SOURCE_CODE,
                    InvestigationEvidenceType.GIT_COMMIT,
                    InvestigationEvidenceType.DOCUMENTATION,
                }
            ),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=True,
            has_telemetry_signal=False,
            trace_request_consistent=True,
            code_relationship_verified=True,
            git_change_relevance=1.0,
            temporal_consistent=True,
        ),
        clock=clock,
    )
    assert no_telemetry.level != InvestigationConfidence.HIGH

    # 5. Unresolved contradiction -> never HIGH
    contradicted = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset(
                {
                    InvestigationEvidenceType.STACK_TRACE,
                    InvestigationEvidenceType.SOURCE_CODE,
                    InvestigationEvidenceType.METRIC,
                }
            ),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=True,
            has_telemetry_signal=True,
            trace_request_consistent=True,
            code_relationship_verified=True,
            git_change_relevance=0.9,
            temporal_consistent=True,
            contradicting_evidence_count=1,
            unresolved_contradiction=True,
        ),
        clock=clock,
    )
    assert contradicted.level != InvestigationConfidence.HIGH
    assert contradicted.breakdown["contradiction_penalty"] <= -0.20


def test_confidence_insufficient_and_llm_certainty_ignored() -> None:
    clock = FixedClock(datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))
    empty = score_hypothesis_confidence(
        ConfidenceSignals(supporting_evidence_types=frozenset(), llm_claimed_certainty="HIGH"),
        clock=clock,
    )
    assert empty.level == InvestigationConfidence.INSUFFICIENT
    assert empty.score == 0.0

    # LLM certainty must never change deterministic score or level.
    base_kwargs = dict(
        supporting_evidence_types=frozenset(
            {InvestigationEvidenceType.LOG, InvestigationEvidenceType.METRIC}
        ),
        has_telemetry_signal=True,
        temporal_consistent=True,
    )
    a = score_hypothesis_confidence(ConfidenceSignals(**base_kwargs, llm_claimed_certainty="HIGH"), clock=clock)
    b = score_hypothesis_confidence(ConfidenceSignals(**base_kwargs, llm_claimed_certainty="LOW"), clock=clock)
    c = score_hypothesis_confidence(ConfidenceSignals(**base_kwargs, llm_claimed_certainty=None), clock=clock)
    assert a.level == b.level == c.level
    assert a.score == b.score == c.score


def test_confidence_boundary_score_ge_075_with_only_two_types_not_high() -> None:
    clock = FixedClock(datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))
    # Raw additive sum: 0.20 (2 types) + 0.22 (EXACT) + 0.12 (telemetry) + 0.08 (trace)
    #                 + 0.12 (code) + 0.12 (git) + 0.04 (temporal) = 0.90 >= 0.75
    res = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset(
                {InvestigationEvidenceType.STACK_TRACE, InvestigationEvidenceType.SOURCE_CODE}
            ),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=True,
            has_telemetry_signal=True,
            trace_request_consistent=True,
            code_relationship_verified=True,
            git_change_relevance=1.0,
            temporal_consistent=True,
        ),
        clock=clock,
    )
    assert sum(res.breakdown.values()) >= 0.75
    assert res.level == InvestigationConfidence.MEDIUM
    assert res.score <= 0.74
    assert any("fewer_than_3_evidence_types" in cap for cap in res.applied_caps)


def test_confidence_boundary_high_eligible_plus_unresolved_contradiction_not_high() -> None:
    clock = FixedClock(datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))
    # Without contradiction this scores 1.00 (HIGH); adding unresolved_contradiction=True must prevent HIGH.
    res = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset(
                {
                    InvestigationEvidenceType.STACK_TRACE,
                    InvestigationEvidenceType.SOURCE_CODE,
                    InvestigationEvidenceType.METRIC,
                    InvestigationEvidenceType.GIT_COMMIT,
                }
            ),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=True,
            has_telemetry_signal=True,
            trace_request_consistent=True,
            code_relationship_verified=True,
            git_change_relevance=1.0,
            temporal_consistent=True,
            contradicting_evidence_count=1,
            unresolved_contradiction=True,
        ),
        clock=clock,
    )
    assert res.level != InvestigationConfidence.HIGH
    assert res.score <= 0.74
    assert any("unresolved_contradiction" in cap for cap in res.applied_caps)


def test_confidence_boundary_temporal_only_with_strong_inputs_stays_at_most_low() -> None:
    clock = FixedClock(datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))
    res = score_hypothesis_confidence(
        ConfidenceSignals(
            supporting_evidence_types=frozenset(
                {InvestigationEvidenceType.GIT_COMMIT, InvestigationEvidenceType.GIT_DIFF}
            ),
            stack_trace_mapping_confidence="EXACT",
            has_mapped_source_code=False,
            has_telemetry_signal=False,
            trace_request_consistent=True,
            code_relationship_verified=True,
            git_change_relevance=1.0,
            temporal_consistent=True,
            llm_claimed_certainty="HIGH",
        ),
        clock=clock,
    )
    assert res.level in {InvestigationConfidence.LOW, InvestigationConfidence.INSUFFICIENT}
    assert res.score <= 0.45
    assert "temporal_proximity_only<=LOW" in res.applied_caps


# --- D3 Anti-Fabrication Citation & Schema Validator Tests ---


def test_validator_accepts_valid_citations_and_sanitizes_control_chars() -> None:
    _, catalog = _sample_catalog()
    payload = {
        "summary": "Null reference in discount calculation\x00\x07",
        "hypotheses": [
            {
                "title": "Null customer dereference\x1b",
                "summary": "customer is None in calculate_order_discount",
                "reasoning": "Mapped stack trace and code show customer.discount_bps without None check.",
                "evidence_ids": ["EVID-001", "EVID-002", "EVID-003"],
                "contradicting_evidence_ids": [],
                "code_citations": [
                    {
                        "path": "app/pricing.py",
                        "start_line": 27,
                        "end_line": 35,
                        "symbol_name": "calculate_order_discount",
                        "commit_hash": "e0ba96c",
                    }
                ],
                "commit_hashes": ["b764118"],
                "recommended_actions": ["Guard against customer is None"],
                "recommended_tests": ["Add unit test for guest checkout discount"],
                "uncertainties": ["Other callers not exercised"],
                "llm_certainty": "HIGH",
            }
        ],
        "unknowns": ["Database load during window"],
        "security_notes": [],
    }
    res = validate_model_output(payload, catalog)
    assert res.insufficient_evidence is False
    assert len(res.hypotheses) == 1
    assert len(res.rejected_hypotheses) == 0
    assert "\x00" not in res.summary and "\x07" not in res.summary
    assert "\x1b" not in res.hypotheses[0].title


def _valid_hypothesis_payload(**overrides):
    h = {
        "title": "Test hypothesis",
        "summary": "Summary",
        "reasoning": "Reasoning",
        "evidence_ids": ["EVID-001"],
        "contradicting_evidence_ids": [],
        "code_citations": [
            {
                "path": "app/pricing.py",
                "start_line": 27,
                "end_line": 35,
                "symbol_name": "calculate_order_discount",
                "commit_hash": "e0ba96c",
            }
        ],
        "commit_hashes": ["b764118"],
        "recommended_actions": [],
        "recommended_tests": [],
        "uncertainties": [],
        "llm_certainty": None,
    }
    h.update(overrides)
    return h


def test_validator_rejects_fabricated_evidence_id() -> None:
    _, catalog = _sample_catalog()
    res = validate_model_output(
        {"summary": "Claim", "hypotheses": [_valid_hypothesis_payload(evidence_ids=["EVID-999"])]},
        catalog,
    )
    assert res.insufficient_evidence is True
    assert res.summary == INSUFFICIENT_EVIDENCE_MESSAGE
    assert len(res.hypotheses) == 0
    assert len(res.rejected_hypotheses) == 1
    assert "Unknown supporting evidence_id" in res.rejected_hypotheses[0].reasons[0]


def test_validator_rejects_fabricated_file() -> None:
    _, catalog = _sample_catalog()
    res = validate_model_output(
        {
            "summary": "Claim",
            "hypotheses": [
                _valid_hypothesis_payload(
                    code_citations=[{"path": "app/nonexistent.py", "start_line": 1, "end_line": 5}]
                )
            ],
        },
        catalog,
    )
    assert res.insufficient_evidence is True
    assert res.summary == INSUFFICIENT_EVIDENCE_MESSAGE
    assert "not in repository index" in res.rejected_hypotheses[0].reasons[0]


def test_validator_rejects_fabricated_line_range() -> None:
    _, catalog = _sample_catalog()
    res = validate_model_output(
        {
            "summary": "Claim",
            "hypotheses": [
                _valid_hypothesis_payload(
                    code_citations=[{"path": "app/pricing.py", "start_line": 27, "end_line": 999}]
                )
            ],
        },
        catalog,
    )
    assert res.insufficient_evidence is True
    assert res.summary == INSUFFICIENT_EVIDENCE_MESSAGE
    assert "exceeds indexed file bounds" in res.rejected_hypotheses[0].reasons[0]


def test_validator_rejects_fabricated_symbol() -> None:
    _, catalog = _sample_catalog()
    res = validate_model_output(
        {
            "summary": "Claim",
            "hypotheses": [
                _valid_hypothesis_payload(
                    code_citations=[
                        {
                            "path": "app/pricing.py",
                            "start_line": 27,
                            "end_line": 35,
                            "symbol_name": "invented_function_xyz",
                        }
                    ]
                )
            ],
        },
        catalog,
    )
    assert res.insufficient_evidence is True
    assert res.summary == INSUFFICIENT_EVIDENCE_MESSAGE
    assert "not found at app/pricing.py:27-35" in res.rejected_hypotheses[0].reasons[0]


def test_validator_rejects_fabricated_commit_hash() -> None:
    _, catalog = _sample_catalog()
    res = validate_model_output(
        {"summary": "Claim", "hypotheses": [_valid_hypothesis_payload(commit_hashes=["deadbeef1234"])]},
        catalog,
    )
    assert res.insufficient_evidence is True
    assert res.summary == INSUFFICIENT_EVIDENCE_MESSAGE
    assert "commit hash not found" in res.rejected_hypotheses[0].reasons[0]


def test_validator_rejects_unknown_json_field() -> None:
    _, catalog = _sample_catalog()
    top_level = validate_model_output(
        {
            "summary": "Claim",
            "hypotheses": [_valid_hypothesis_payload()],
            "injected_tool_call": "rm -rf /",
        },
        catalog,
    )
    assert top_level.insufficient_evidence is True
    assert top_level.summary == INSUFFICIENT_EVIDENCE_MESSAGE
    assert len(top_level.schema_errors) >= 1

    nested_hyp = _valid_hypothesis_payload()
    nested_hyp["shell_command"] = "curl http://evil"
    nested = validate_model_output({"summary": "Claim", "hypotheses": [nested_hyp]}, catalog)
    assert nested.insufficient_evidence is True
    assert nested.summary == INSUFFICIENT_EVIDENCE_MESSAGE
    assert len(nested.schema_errors) >= 1


# --- Bounded Context Builder & Provenance Tests ---


def test_context_builder_enforces_caps_and_builds_provenance_hashed_evidence(
    db_session: Session,
) -> None:
    now = datetime(2026, 12, 17, 12, 30, tzinfo=timezone.utc)
    first_seen = now - timedelta(minutes=10)
    last_seen = now - timedelta(minutes=2)

    rule = DetectionRule(
        rule_id="test.nullref.rule",
        name="NullRef Rule",
        detector_type=DetectorType.EXCEPTION_FREQUENCY,
        window_minutes=5,
        params={},
        severity_mapping={},
        recovery_params={},
    )
    db_session.add(rule)
    db_session.flush()

    incident = Incident(
        incident_key="a" * 64,
        rule_id=rule.rule_id,
        primary_service="demo-shop",
        title="AttributeError in checkout",
        description="Guest checkout failed",
        detection_source="detector.new_exception",
        fingerprint="f" * 64,
        affected_services=["demo-shop"],
        baseline_value=0.01,
        observed_value=0.35,
        anomaly_score=4.5,
        status=IncidentStatus.DETECTED,
        severity=IncidentSeverity.SEV_2,
        event_count=10,
        detected_at=first_seen,
        first_seen_at=first_seen,
        last_seen_at=last_seen,
    )
    db_session.add(incident)
    db_session.flush()

    # Create 6 linked telemetry events; context builder cap is 3.
    for i in range(6):
        ev = TelemetryEvent(
            event_id=uuid4(),
            timestamp=first_seen + timedelta(seconds=i * 30),
            service_name="demo-shop",
            environment="test",
            severity="ERROR",
            message=f"Order failed #{i} " + ("x" * 200),
            event_type="exception",
            trace_id="0123456789abcdef0123456789abcdef",
            request_id=f"req-{i}",
            exception_type="AttributeError",
            sanitized_stack_trace=(
                'Traceback (most recent call last):\n'
                '  File "/app/app/pricing.py", line 31, in calculate_order_discount\n'
                "    return (subtotal * customer.discount_bps) // 10000\n"
                "AttributeError: 'NoneType' object has no attribute 'discount_bps'"
            ),
            fingerprint="f" * 64,
        )
        db_session.add(ev)
        db_session.flush()
        db_session.add(IncidentEvent(incident_id=incident.id, event_id=ev.event_id))

    # Add baseline and during metric buckets + dependency + correlation
    db_session.add(
        MetricBucket(
            service_name="demo-shop",
            bucket_start=(first_seen - timedelta(minutes=20)).replace(second=0, microsecond=0),
            event_count=100,
            error_count=1,
            request_count=100,
            status_5xx=0,
        )
    )
    db_session.add(
        MetricBucket(
            service_name="demo-shop",
            bucket_start=first_seen.replace(second=0, microsecond=0),
            event_count=100,
            error_count=35,
            request_count=100,
            status_5xx=35,
        )
    )
    db_session.add(
        ServiceDependency(
            source_service="demo-shop",
            target_service="demo-inventory",
            kind=DependencyKind.SERVICE,
            observation_count=12,
            evidence_type="http.request",
        )
    )
    db_session.add(
        IncidentCorrelation(
            incident_id=incident.id,
            source_service="demo-shop",
            related_service="demo-inventory",
            method="trace_overlap",
            confidence=CorrelationConfidence.DIRECT,
            score=0.9,
        )
    )
    db_session.commit()

    builder = IncidentContextBuilder(
        clock=FixedClock(now),
        max_events=3,
        max_context_chars=4096,
    )
    ctx = builder.build(db_session, incident.id)

    assert ctx.incident_id == incident.id
    assert len(ctx.linked_events) == 3
    assert ctx.truncated is True
    assert any("capped at 3" in note for note in ctx.truncation_notes)
    assert len(ctx.sanitized_stack_traces) == 1  # deduplicated
    assert ctx.trace_ids == ("0123456789abcdef0123456789abcdef",)
    assert ctx.metrics.error_rate_delta is not None and ctx.metrics.error_rate_delta > 0.30
    assert len(ctx.dependencies) == 1
    assert len(ctx.correlations) == 1

    ev_builder = EvidenceBuilder(max_items=20)
    populate_telemetry_evidence(ctx, ev_builder)
    ev_set = ev_builder.build()

    types = ev_set.types_present()
    assert InvestigationEvidenceType.LOG in types
    assert InvestigationEvidenceType.TRACE in types
    assert InvestigationEvidenceType.STACK_TRACE in types
    assert InvestigationEvidenceType.METRIC in types
    assert InvestigationEvidenceType.SERVICE_DEPENDENCY in types
    for item in ev_set.items:
        assert len(item.provenance_hash) == 64
        recomputed = compute_provenance_hash(
            evidence_type=item.evidence_type,
            source_reference=item.source_reference,
            repository_id=item.repository_id,
            commit_hash=item.commit_hash,
            path=item.path,
            start_line=item.start_line,
            end_line=item.end_line,
            symbol_name=item.symbol_name,
            explanation=item.explanation,
        )
        assert item.provenance_hash == recomputed
    assert sanitize_plain_text("hello\x00world\n\tline2", max_length=20) == "helloworld line2"
