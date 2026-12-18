"""Deterministic, LLM-independent confidence scoring (D4, Milestone 6)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from app.detection.clock import Clock
from app.investigation.stack_trace import MappingConfidence
from app.models.investigation import InvestigationConfidence, InvestigationEvidenceType

TELEMETRY_EVIDENCE_TYPES: frozenset[InvestigationEvidenceType] = frozenset(
    {
        InvestigationEvidenceType.LOG,
        InvestigationEvidenceType.TRACE,
        InvestigationEvidenceType.METRIC,
        InvestigationEvidenceType.STACK_TRACE,
    }
)

GIT_EVIDENCE_TYPES: frozenset[InvestigationEvidenceType] = frozenset(
    {
        InvestigationEvidenceType.GIT_COMMIT,
        InvestigationEvidenceType.GIT_DIFF,
    }
)

CODE_EVIDENCE_TYPES: frozenset[InvestigationEvidenceType] = frozenset(
    {
        InvestigationEvidenceType.SOURCE_CODE,
    }
)

_STACK_MAPPING_WEIGHTS: dict[str, float] = {
    "EXACT": 0.22,
    "HIGH": 0.18,
    "MEDIUM": 0.10,
    "LOW": 0.04,
    "UNMAPPED": 0.0,
}


@dataclass(frozen=True)
class ConfidenceSignals:
    """Structured inputs for deterministic D4 confidence evaluation.

    Note: ``llm_claimed_certainty`` is accepted only for audit storage and is
    STRICTLY IGNORED by the scoring algorithm.
    """

    supporting_evidence_types: frozenset[InvestigationEvidenceType]
    stack_trace_mapping_confidence: MappingConfidence | None = None
    has_mapped_source_code: bool = False
    has_telemetry_signal: bool = False
    trace_request_consistent: bool = False
    code_relationship_verified: bool = False
    git_change_relevance: float = 0.0
    temporal_consistent: bool = False
    contradicting_evidence_count: int = 0
    unresolved_contradiction: bool = False
    missing_information: tuple[str, ...] = field(default_factory=tuple)
    llm_claimed_certainty: str | None = None


@dataclass(frozen=True)
class ConfidenceAssessment:
    """Deterministic confidence output with full breakdown and applied guardrails."""

    level: InvestigationConfidence
    score: float
    evaluated_at: datetime
    breakdown: dict[str, float]
    applied_caps: tuple[str, ...]
    reasons: tuple[str, ...]
    stored_llm_certainty: str | None = None


def score_hypothesis_confidence(
    signals: ConfidenceSignals,
    *,
    clock: Clock,
) -> ConfidenceAssessment:
    """Compute deterministic confidence level and score per D4.

    Pure function with an injected Clock (Rule 11). Never uses
    ``signals.llm_claimed_certainty`` in any calculation.
    """
    evaluated_at = clock.now()

    ev_types = frozenset(signals.supporting_evidence_types)
    has_telemetry = signals.has_telemetry_signal or bool(ev_types & TELEMETRY_EVIDENCE_TYPES)
    has_mapped_code = signals.has_mapped_source_code or (
        InvestigationEvidenceType.SOURCE_CODE in ev_types
        and signals.stack_trace_mapping_confidence in {"EXACT", "HIGH", "MEDIUM"}
    )

    breakdown: dict[str, float] = {}
    reasons: list[str] = []
    applied_caps: list[str] = []

    # 1. Independent supporting evidence types (up to +0.30).
    type_points = round(min(0.30, 0.10 * len(ev_types)), 4)
    breakdown["independent_evidence_types"] = type_points
    if ev_types:
        reasons.append(f"{len(ev_types)} independent supporting evidence type(s)")

    # 2. Stack-trace mapping quality (up to +0.22).
    st_points = (
        _STACK_MAPPING_WEIGHTS.get(signals.stack_trace_mapping_confidence, 0.0)
        if signals.stack_trace_mapping_confidence is not None
        else 0.0
    )
    breakdown["stack_trace_mapping"] = st_points
    if st_points > 0:
        reasons.append(f"Stack trace mapped with {signals.stack_trace_mapping_confidence} confidence")

    # 3. Telemetry signal presence (+0.12).
    telemetry_points = 0.12 if has_telemetry else 0.0
    breakdown["telemetry_signal"] = telemetry_points

    # 4. Trace / request consistency (+0.08).
    trace_points = 0.08 if signals.trace_request_consistent else 0.0
    breakdown["trace_request_consistency"] = trace_points

    # 5. Verified code relationship (+0.12).
    code_points = 0.12 if (signals.code_relationship_verified and has_mapped_code) else 0.0
    breakdown["code_relationship"] = code_points

    # 6. Git change relevance (up to +0.12).
    clamped_git = max(0.0, min(1.0, float(signals.git_change_relevance)))
    git_points = round(0.12 * clamped_git, 4)
    breakdown["git_change_relevance"] = git_points

    # 7. Temporal consistency (+0.04).
    temporal_points = 0.04 if signals.temporal_consistent else 0.0
    breakdown["temporal_consistency"] = temporal_points

    # 8. Contradicting evidence penalty (up to -0.50).
    contradictions = max(0, int(signals.contradicting_evidence_count))
    contradiction_penalty = -min(0.50, 0.20 * contradictions)
    if signals.unresolved_contradiction and contradiction_penalty == 0.0:
        contradiction_penalty = -0.20
    breakdown["contradiction_penalty"] = round(contradiction_penalty, 4)
    if contradiction_penalty < 0:
        reasons.append(f"Contradicting evidence penalty applied ({contradictions} contradiction(s))")

    # 9. Missing information penalty (up to -0.16).
    missing_penalty = -min(0.16, 0.04 * len(signals.missing_information))
    breakdown["missing_information_penalty"] = round(missing_penalty, 4)

    raw_score = sum(breakdown.values())
    score = round(max(0.0, min(1.0, raw_score)), 4)

    # --- Hard D4 Guardrails ---
    # Guardrail A: No supporting evidence at all -> INSUFFICIENT.
    if not ev_types:
        applied_caps.append("no_supporting_evidence->INSUFFICIENT")
        return ConfidenceAssessment(
            level=InvestigationConfidence.INSUFFICIENT,
            score=0.0,
            evaluated_at=evaluated_at,
            breakdown=breakdown,
            applied_caps=tuple(applied_caps),
            reasons=("No supporting evidence provided",),
            stored_llm_certainty=signals.llm_claimed_certainty,
        )

    # Guardrail B: Temporal proximity alone (e.g., git commit/diff or temporal only,
    # with no mapped source code and no telemetry signal) -> at most LOW.
    temporal_only = (
        not has_mapped_code
        and not has_telemetry
        and (ev_types <= GIT_EVIDENCE_TYPES or signals.temporal_consistent)
    )
    if temporal_only:
        score = min(score, 0.45)
        applied_caps.append("temporal_proximity_only<=LOW")
        reasons.append("Capped at LOW: temporal proximity alone never exceeds LOW")

    # Guardrail C: Single stack trace alone -> at most MEDIUM.
    single_stack_trace_only = (
        ev_types == frozenset({InvestigationEvidenceType.STACK_TRACE})
        and not signals.trace_request_consistent
        and clamped_git == 0.0
    )
    if single_stack_trace_only:
        score = min(score, 0.69)
        applied_caps.append("single_stack_trace_alone<=MEDIUM")
        reasons.append("Capped at MEDIUM: a single stack trace alone never exceeds MEDIUM")

    # Map score to initial band.
    if score < 0.20:
        level = InvestigationConfidence.INSUFFICIENT
    elif score < 0.46:
        level = InvestigationConfidence.LOW
    elif score < 0.75:
        level = InvestigationConfidence.MEDIUM
    else:
        level = InvestigationConfidence.HIGH

    # Enforce explicit caps on level.
    if temporal_only and level in {InvestigationConfidence.MEDIUM, InvestigationConfidence.HIGH}:
        level = InvestigationConfidence.LOW
    if single_stack_trace_only and level == InvestigationConfidence.HIGH:
        level = InvestigationConfidence.MEDIUM

    # Guardrail D: HIGH requires >= 3 independent evidence types, mapped source code,
    # at least one telemetry signal, and NO unresolved contradiction.
    if level == InvestigationConfidence.HIGH:
        high_blockers: list[str] = []
        if len(ev_types) < 3:
            high_blockers.append("fewer_than_3_evidence_types")
        if not has_mapped_code:
            high_blockers.append("missing_mapped_source_code")
        if not has_telemetry:
            high_blockers.append("missing_telemetry_signal")
        if signals.unresolved_contradiction or contradictions > 0:
            high_blockers.append("unresolved_contradiction")
        if high_blockers:
            level = InvestigationConfidence.MEDIUM
            score = min(score, 0.74)
            applied_caps.append("high_requirements_not_met:" + ",".join(high_blockers))
            reasons.append("Capped at MEDIUM: HIGH confidence prerequisites not met")

    # Unresolved contradiction can never be HIGH; severe contradictions degrade further.
    if signals.unresolved_contradiction and level == InvestigationConfidence.HIGH:
        level = InvestigationConfidence.MEDIUM
        score = min(score, 0.74)
        applied_caps.append("unresolved_contradiction<=MEDIUM")

    return ConfidenceAssessment(
        level=level,
        score=round(score, 4),
        evaluated_at=evaluated_at,
        breakdown=breakdown,
        applied_caps=tuple(applied_caps),
        reasons=tuple(reasons),
        stored_llm_certainty=signals.llm_claimed_certainty,
    )
