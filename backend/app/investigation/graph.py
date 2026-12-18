"""LangGraph deterministic investigation workflow with typed state, budgets, cancellation, and tool-audit (M7)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import time
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.detection.clock import Clock
from app.investigation.confidence import (
    ConfidenceAssessment,
    ConfidenceSignals,
    score_hypothesis_confidence,
)
from app.investigation.context_builder import (
    BoundedIncidentContext,
    IncidentContextBuilder,
    populate_telemetry_evidence,
)
from app.investigation.evidence import (
    EvidenceBuilder,
    EvidenceSet,
    sanitize_plain_text,
)
from app.investigation.git_analyzer import GitAnalysisResult, GitAnalyzer
from app.investigation.llm.provider import (
    LLMProvider,
    LLMProviderError,
    LLMUsage,
    StructuredInvestigationOutput,
)
from app.investigation.prompts import PROMPT_VERSION, PromptRedactionError, build_investigation_prompt
from app.investigation.stack_trace import (
    StackTraceAnalysis,
    map_stack_trace_to_chunks,
    parse_stack_trace,
)
from app.investigation.validator import (
    INSUFFICIENT_EVIDENCE_MESSAGE,
    ValidatedHypothesis,
    ValidatedInvestigationOutput,
    build_validation_catalog,
    validate_structured_output,
)
from app.models.detection import Incident
from app.models.investigation import (
    CodeChunk,
    Investigation,
    InvestigationConfidence,
    InvestigationEvidence,
    InvestigationEvidenceType,
    InvestigationHypothesis,
    InvestigationStatus,
    InvestigationToolAudit,
    Repository,
)
from app.rag.retriever import HybridRetriever

logger = logging.getLogger(__name__)

GRAPH_VERSION = "phase4-graph-v1"


class _SystemUtcClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


def _sha256_json(obj: Any) -> tuple[int, str]:
    raw = json.dumps(obj, default=str, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return len(raw), hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class InvestigationBudgets:
    max_graph_steps: int
    max_llm_calls: int
    max_wall_clock_seconds: float
    max_evidence_items: int
    max_context_chars: int

    @classmethod
    def from_settings(cls) -> "InvestigationBudgets":
        return cls(
            max_graph_steps=settings.investigation_max_graph_steps,
            max_llm_calls=settings.investigation_max_llm_calls,
            max_wall_clock_seconds=float(settings.investigation_wall_clock_timeout_seconds),
            max_evidence_items=settings.investigation_max_evidence_items,
            max_context_chars=settings.investigation_max_context_bytes,
        )


@dataclass
class InvestigationRuntime:
    """Dependency container injected into the LangGraph nodes (never stored in serialized state)."""

    db: Session
    clock: Clock = field(default_factory=_SystemUtcClock)
    budgets: InvestigationBudgets = field(default_factory=InvestigationBudgets.from_settings)
    llm_provider: LLMProvider | None = None
    llm_enabled: bool = False
    retriever: HybridRetriever | None = None
    git_analyzer: GitAnalyzer | None = None
    started_monotonic: float = field(default_factory=time.monotonic)


class ScoredHypothesis(TypedDict):
    hypothesis: ValidatedHypothesis
    assessment: ConfidenceAssessment


class InvestigationState(TypedDict, total=False):
    investigation_id: int
    incident_id: int
    repository_id: int | None
    repository_name: str | None
    indexed_commit_hash: str | None
    path_mappings: dict[str, str]
    step_count: int
    llm_calls: int
    completed_without_llm: bool
    cancelled: bool
    budget_exceeded: bool
    abort_reason: str | None
    error_class: str | None
    completed_nodes: list[str]
    context: BoundedIncidentContext | None
    evidence_builder: EvidenceBuilder | None
    evidence_set: EvidenceSet | None
    code_chunks: list[CodeChunk]
    stack_analyses: list[StackTraceAnalysis]
    git_result: GitAnalysisResult | None
    dependency_notes: list[str]
    raw_llm_output: StructuredInvestigationOutput | None
    llm_usage: LLMUsage | None
    provider_name: str | None
    model_name: str | None
    prompt_version: str | None
    validated_output: ValidatedInvestigationOutput | None
    scored_hypotheses: list[ScoredHypothesis]
    overall_confidence: InvestigationConfidence
    report: dict[str, Any]
    summary: str
    final_status: InvestigationStatus


def _check_guards(state: InvestigationState, rt: InvestigationRuntime) -> tuple[bool, str | None, str | None]:
    """Check cancellation flag in DB and step/wall-clock budgets before executing a node."""
    if state.get("cancelled") or state.get("budget_exceeded"):
        return False, state.get("abort_reason"), state.get("error_class")

    inv = rt.db.get(Investigation, state["investigation_id"])
    if inv is not None:
        rt.db.refresh(inv, attribute_names=["cancel_requested", "status"])
        if inv.cancel_requested or inv.status == InvestigationStatus.CANCELLED:
            return False, "cancelled_by_request", "InvestigationCancelled"

    if state.get("step_count", 0) >= rt.budgets.max_graph_steps:
        return False, "max_graph_steps_exceeded", "InvestigationBudgetExceeded"

    elapsed = time.monotonic() - rt.started_monotonic
    if elapsed > rt.budgets.max_wall_clock_seconds:
        return False, "wall_clock_timeout_exceeded", "InvestigationTimeoutError"

    return True, None, None


def _record_audit(
    rt: InvestigationRuntime,
    *,
    investigation_id: int,
    node_name: str,
    step_index: int,
    input_meta: Any,
    output_meta: Any,
    duration_ms: float,
    status: str,
    error_class: str | None = None,
) -> None:
    in_bytes, in_hash = _sha256_json(input_meta)
    out_bytes, out_hash = _sha256_json(output_meta)
    audit = InvestigationToolAudit(
        investigation_id=investigation_id,
        node_name=node_name[:100],
        step_index=max(0, step_index),
        input_bytes=in_bytes,
        output_bytes=out_bytes,
        input_sha256=in_hash,
        output_sha256=out_hash,
        duration_ms=max(0.0, round(duration_ms, 2)),
        status=status[:32],
        error_class=error_class[:255] if error_class else None,
    )
    rt.db.add(audit)
    rt.db.flush()


def _wrap_node(
    node_name: str,
    rt: InvestigationRuntime,
    fn,
):
    """Wrap each graph node with guard checks, resumability skip, timing, and append-only audit."""

    def _wrapped(state: InvestigationState) -> InvestigationState:
        completed = list(state.get("completed_nodes", []))
        if node_name in completed and node_name != "persist_results":
            return state

        step_idx = int(state.get("step_count", 0))
        if node_name != "persist_results":
            ok, reason, err_cls = _check_guards(state, rt)
            if not ok:
                is_cancel = reason == "cancelled_by_request"
                _record_audit(
                    rt,
                    investigation_id=state["investigation_id"],
                    node_name=node_name,
                    step_index=step_idx,
                    input_meta={"node": node_name, "step": step_idx},
                    output_meta={"aborted": reason},
                    duration_ms=0.0,
                    status="CANCELLED" if is_cancel else "BUDGET_EXCEEDED",
                    error_class=err_cls,
                )
                return {
                    **state,
                    "cancelled": is_cancel,
                    "budget_exceeded": not is_cancel,
                    "abort_reason": reason,
                    "error_class": err_cls,
                }

        t0 = time.perf_counter()
        try:
            updates, in_meta, out_meta = fn(state, rt)
            dur_ms = (time.perf_counter() - t0) * 1000.0
            new_step = step_idx + 1
            completed.append(node_name)
            _record_audit(
                rt,
                investigation_id=state["investigation_id"],
                node_name=node_name,
                step_index=step_idx,
                input_meta=in_meta,
                output_meta=out_meta,
                duration_ms=dur_ms,
                status="OK",
            )
            return {
                **state,
                **updates,
                "step_count": new_step,
                "completed_nodes": completed,
            }
        except Exception as exc:
            dur_ms = (time.perf_counter() - t0) * 1000.0
            err_cls = type(exc).__name__
            logger.error(
                "investigation_node_failed",
                extra={
                    "investigation_id": state["investigation_id"],
                    "node": node_name,
                    "error_class": err_cls,
                },
            )
            _record_audit(
                rt,
                investigation_id=state["investigation_id"],
                node_name=node_name,
                step_index=step_idx,
                input_meta={"node": node_name},
                output_meta={"error_class": err_cls},
                duration_ms=dur_ms,
                status="ERROR",
                error_class=err_cls,
            )
            return {
                **state,
                "step_count": step_idx + 1,
                "error_class": err_cls,
                "abort_reason": f"node_failed:{node_name}",
            }

    return _wrapped


def _node_load_incident(state: InvestigationState, rt: InvestigationRuntime):
    inv = rt.db.get(Investigation, state["investigation_id"])
    if inv is None:
        raise ValueError(f"Investigation {state['investigation_id']} not found")
    incident = rt.db.get(Incident, inv.incident_id)
    if incident is None:
        raise ValueError(f"Incident {inv.incident_id} not found")

    repo: Repository | None = None
    if inv.repository_id is not None:
        repo = rt.db.get(Repository, inv.repository_id)
    if repo is None:
        repo = rt.db.scalar(select(Repository).where(Repository.name == incident.primary_service))

    updates: InvestigationState = {
        "incident_id": incident.id,
        "repository_id": repo.id if repo is not None else None,
        "repository_name": repo.name if repo is not None else None,
        "indexed_commit_hash": repo.indexed_commit if repo is not None else None,
        "path_mappings": dict(repo.path_mappings or {}) if repo is not None else {},
        "evidence_builder": EvidenceBuilder(max_items=rt.budgets.max_evidence_items),
    }
    return (
        updates,
        {"investigation_id": inv.id, "incident_id": inv.incident_id},
        {"incident_id": incident.id, "repository_id": updates["repository_id"]},
    )


def _node_build_context(state: InvestigationState, rt: InvestigationRuntime):
    builder = IncidentContextBuilder(
        clock=rt.clock,
        max_context_chars=rt.budgets.max_context_chars,
    )
    ctx = builder.build(rt.db, state["incident_id"])
    return (
        {"context": ctx},
        {"incident_id": state["incident_id"]},
        {
            "linked_events": len(ctx.linked_events),
            "stack_traces": len(ctx.sanitized_stack_traces),
            "truncated": ctx.truncated,
            "context_chars": ctx.context_chars_used,
        },
    )


def _node_collect_telemetry_evidence(state: InvestigationState, rt: InvestigationRuntime):
    ctx = state["context"]
    ev_builder = state["evidence_builder"]
    assert ctx is not None and ev_builder is not None
    populate_telemetry_evidence(ctx, ev_builder)
    ev_set = ev_builder.build()
    return (
        {"evidence_set": ev_set},
        {"incident_id": ctx.incident_id},
        {"evidence_count": len(ev_set.items)},
    )


def _node_retrieve_code(state: InvestigationState, rt: InvestigationRuntime):
    repo_id = state.get("repository_id")
    commit_hash = state.get("indexed_commit_hash")
    ctx = state["context"]
    ev_builder = state["evidence_builder"]
    assert ctx is not None and ev_builder is not None

    if repo_id is None or not commit_hash:
        return (
            {"code_chunks": [], "evidence_set": ev_builder.build()},
            {"repository_id": repo_id},
            {"chunks_loaded": 0, "rag_used": False},
        )

    chunks = list(
        rt.db.scalars(
            select(CodeChunk).where(
                CodeChunk.repository_id == repo_id,
                CodeChunk.commit_hash == commit_hash,
            )
        ).all()
    )

    retrieved_count = 0
    rag_error: str | None = None
    if rt.retriever is not None:
        query_parts = [ctx.title, ctx.description]
        if ctx.linked_events and ctx.linked_events[0].exception_type:
            query_parts.append(ctx.linked_events[0].exception_type)
        query_text = " ".join(p for p in query_parts if p).strip()[:500]
        if query_text:
            try:
                rag_res = rt.retriever.retrieve(
                    rt.db,
                    repository_id=repo_id,
                    commit_hash=commit_hash,
                    query=query_text,
                    mode="hybrid",
                    top_k=5,
                )
                for hit in rag_res.chunks:
                    ev_type = (
                        InvestigationEvidenceType.DOCUMENTATION
                        if hit.path.lower().endswith((".md", ".rst", ".txt"))
                        else InvestigationEvidenceType.SOURCE_CODE
                    )
                    ev_builder.add(
                        evidence_type=ev_type,
                        source_reference=f"code_chunk:{hit.chunk_id}",
                        repository_id=repo_id,
                        commit_hash=commit_hash,
                        path=hit.path,
                        start_line=hit.start_line,
                        end_line=hit.end_line,
                        symbol_name=hit.symbol_name,
                        relevance_score=min(1.0, max(0.3, hit.rrf_score * 20.0)),
                        explanation=f"Retrieved {hit.path}:{hit.start_line}-{hit.end_line} ({hit.symbol_name or 'module'})",
                        excerpt=hit.content[:1200],
                    )
                    retrieved_count += 1
            except Exception as exc:
                # Degrade safely if Qdrant is temporarily unreachable (resilience requirement).
                rag_error = type(exc).__name__
                logger.warning(
                    "investigation_rag_degraded",
                    extra={"investigation_id": state["investigation_id"], "error_class": rag_error},
                )

    return (
        {"code_chunks": chunks, "evidence_set": ev_builder.build()},
        {"repository_id": repo_id, "commit_hash": commit_hash[:12]},
        {"chunks_loaded": len(chunks), "rag_hits": retrieved_count, "rag_error": rag_error},
    )


def _node_analyze_stack_traces(state: InvestigationState, rt: InvestigationRuntime):
    ctx = state["context"]
    chunks = state.get("code_chunks", [])
    ev_builder = state["evidence_builder"]
    repo_id = state.get("repository_id")
    commit_hash = state.get("indexed_commit_hash")
    path_mappings = state.get("path_mappings", {})
    assert ctx is not None and ev_builder is not None

    analyses: list[StackTraceAnalysis] = []
    for raw_st in ctx.sanitized_stack_traces:
        parsed = parse_stack_trace(raw_st)
        mapped = map_stack_trace_to_chunks(parsed, chunks, path_mappings=path_mappings)
        analyses.append(mapped)
        for mf in mapped.mapped_frames:
            if mf.repo_path and mf.matched_chunk_id:
                ev_builder.add(
                    evidence_type=InvestigationEvidenceType.SOURCE_CODE,
                    source_reference=f"code_chunk:{mf.matched_chunk_id}",
                    repository_id=repo_id,
                    commit_hash=commit_hash,
                    path=mf.repo_path,
                    start_line=mf.start_line or mf.frame.line_number,
                    end_line=mf.end_line or mf.frame.line_number,
                    symbol_name=mf.symbol_name or mf.frame.function_name,
                    relevance_score=0.95 if mf.mapping_confidence in {"EXACT", "HIGH"} else 0.70,
                    explanation=(
                        f"Stack-trace frame mapped ({mf.mapping_confidence}) to "
                        f"{mf.repo_path}:{mf.start_line}-{mf.end_line} "
                        f"symbol={mf.symbol_name or mf.frame.function_name}"
                    ),
                )

    return (
        {"stack_analyses": analyses, "evidence_set": ev_builder.build()},
        {"stack_trace_count": len(ctx.sanitized_stack_traces)},
        {"analyses": len(analyses)},
    )


def _node_analyze_git(state: InvestigationState, rt: InvestigationRuntime):
    repo_name = state.get("repository_name")
    repo_id = state.get("repository_id")
    ctx = state["context"]
    ev_builder = state["evidence_builder"]
    assert ctx is not None and ev_builder is not None

    if not repo_name:
        return (
            {"git_result": None, "evidence_set": ev_builder.build()},
            {"repository_name": None},
            {"commits_analyzed": 0},
        )

    mapped_files: list[str] = []
    mapped_symbols: list[str] = []
    for st in state.get("stack_analyses", []):
        for mf in st.mapped_frames:
            if mf.repo_path:
                mapped_files.append(mf.repo_path)
            if mf.symbol_name:
                mapped_symbols.append(mf.symbol_name)
            elif mf.frame.function_name:
                mapped_symbols.append(mf.frame.function_name)

    analyzer = rt.git_analyzer or GitAnalyzer()
    git_res: GitAnalysisResult | None = None
    git_err: str | None = None
    try:
        git_res = analyzer.analyze(
            repo_name,
            incident_first_seen_at=ctx.first_seen_at,
            mapped_files=mapped_files,
            mapped_symbols=mapped_symbols,
            max_commits=10,
        )
        for rc in git_res.ranked_commits[:5]:
            ev_builder.add(
                evidence_type=InvestigationEvidenceType.GIT_COMMIT,
                source_reference=f"git_commit:{rc.commit.commit_hash}",
                timestamp=rc.commit.author_date,
                repository_id=repo_id,
                commit_hash=rc.commit.commit_hash,
                path=rc.file_overlap[0] if rc.file_overlap else (rc.commit.changed_files[0] if rc.commit.changed_files else None),
                relevance_score=rc.suspicion_score,
                explanation=(
                    f"Commit {rc.commit.short_hash} ({rc.commit.subject}): "
                    f"suspicion={rc.suspicion_score:.2f}, overlap_files={list(rc.file_overlap)}"
                ),
                excerpt=rc.commit.diff_excerpt[:800],
            )
    except Exception as exc:
        git_err = type(exc).__name__
        logger.warning(
            "investigation_git_analysis_degraded",
            extra={"investigation_id": state["investigation_id"], "error_class": git_err},
        )

    return (
        {"git_result": git_res, "evidence_set": ev_builder.build()},
        {"repository_name": repo_name, "mapped_files": len(mapped_files)},
        {"commits_analyzed": git_res.commits_analyzed if git_res else 0, "git_error": git_err},
    )


def _node_build_dependency_context(state: InvestigationState, rt: InvestigationRuntime):
    ctx = state["context"]
    assert ctx is not None
    notes = [
        f"{d.source_service} -> {d.target_service} ({d.kind}, {d.observation_count} obs)"
        for d in ctx.dependencies
    ]
    return (
        {"dependency_notes": notes},
        {"service": ctx.primary_service},
        {"dependency_count": len(notes)},
    )


def _build_deterministic_fallback_output(state: InvestigationState) -> StructuredInvestigationOutput:
    """Produce a grounded, deterministic StructuredInvestigationOutput without calling an LLM (D12)."""
    ctx = state["context"]
    ev_set = state["evidence_set"]
    stack_analyses = state.get("stack_analyses", [])
    git_res = state.get("git_result")
    repo_name = state.get("repository_name") or "unknown"
    assert ctx is not None and ev_set is not None

    if not ev_set.items:
        return StructuredInvestigationOutput(
            observed_facts=[],
            hypotheses=[],
            unknowns=list(ctx.missing_signals),
            missing_evidence=list(ctx.missing_signals) or ["No telemetry or code evidence available"],
        )

    from app.investigation.llm.provider import CodeCitationDraft, HypothesisDraft

    observed = [
        f"Incident '{ctx.title}' on service '{ctx.primary_service}' ({ctx.severity}, {ctx.event_count} events)."
    ]
    supporting_ids = [item.evidence_id for item in ev_set.items[:10]]
    citations: list[CodeCitationDraft] = []
    commit_hashes: list[str] = []

    top_symbol = None
    top_path = None
    seen_cits: set[tuple[str, int, int]] = set()
    for st in stack_analyses:
        for loc in (st.exception_location, st.probable_causal_location):
            if loc and loc.repo_path:
                s_line = loc.start_line or loc.frame.line_number
                e_line = loc.end_line or loc.frame.line_number
                key = (loc.repo_path, s_line, e_line)
                if key in seen_cits:
                    continue
                seen_cits.add(key)
                sym = loc.symbol_name or loc.frame.function_name
                if top_path is None:
                    top_path = loc.repo_path
                    top_symbol = sym
                citations.append(
                    CodeCitationDraft(
                        repository_name=repo_name,
                        file_path=loc.repo_path,
                        start_line=s_line,
                        end_line=e_line,
                        symbol_name=sym,
                    )
                )
        if citations:
            break

    if git_res and git_res.ranked_commits:
        top_commit = git_res.ranked_commits[0]
        if top_commit.file_overlap or top_commit.suspicion_score >= 0.40:
            commit_hashes.append(top_commit.commit.commit_hash)

    title = (
        f"Probable fault in {top_path} ({top_symbol})"
        if top_path
        else f"Telemetry anomaly in {ctx.primary_service}: {ctx.title[:120]}"
    )
    summary = (
        f"Deterministic evidence synthesis (no LLM): observed {len(ev_set.items)} evidence items "
        f"across {len(ev_set.types_present())} signal types for {ctx.primary_service}."
    )
    if top_path:
        summary += f" Stack trace maps to {top_path} ({top_symbol or 'unknown symbol'})."
    if commit_hashes:
        summary += f" Top correlated commit: {commit_hashes[0][:7]} (correlation, not proof of causality)."

    hyp = HypothesisDraft(
        title=title[:240],
        summary=summary[:2000],
        supporting_evidence_ids=supporting_ids,
        contradicting_evidence_ids=[],
        code_citations=citations,
        commit_hashes=commit_hashes,
        model_self_certainty="UNKNOWN",
        recommended_actions=["Inspect mapped code location and correlated telemetry before remediation"],
        recommended_tests=["Add regression test reproducing the observed incident condition"],
    )
    return StructuredInvestigationOutput(
        observed_facts=observed,
        hypotheses=[hyp],
        unknowns=list(ctx.missing_signals),
        missing_evidence=list(ctx.missing_signals),
    )


def _node_generate_hypotheses(state: InvestigationState, rt: InvestigationRuntime):
    ctx = state["context"]
    ev_set = state["evidence_set"]
    assert ctx is not None and ev_set is not None

    if not rt.llm_enabled or rt.llm_provider is None:
        fallback = _build_deterministic_fallback_output(state)
        return (
            {
                "raw_llm_output": fallback,
                "completed_without_llm": True,
                "provider_name": "deterministic_fallback",
                "model_name": None,
                "prompt_version": PROMPT_VERSION,
                "llm_usage": LLMUsage(),
            },
            {"llm_enabled": False, "evidence_count": len(ev_set.items)},
            {"completed_without_llm": True, "hypotheses": len(fallback.hypotheses)},
        )

    current_calls = int(state.get("llm_calls", 0))
    if current_calls >= rt.budgets.max_llm_calls:
        fallback = _build_deterministic_fallback_output(state)
        return (
            {
                "raw_llm_output": fallback,
                "completed_without_llm": True,
                "budget_exceeded": True,
                "abort_reason": "max_llm_calls_exceeded",
                "error_class": "InvestigationBudgetExceeded",
            },
            {"llm_calls": current_calls, "max_llm_calls": rt.budgets.max_llm_calls},
            {"aborted": "max_llm_calls_exceeded"},
        )

    try:
        built = build_investigation_prompt(
            context=ctx,
            evidence_set=ev_set,
            repository_name=state.get("repository_name"),
            indexed_commit_hash=state.get("indexed_commit_hash"),
        )
        response = rt.llm_provider.generate_structured(built.request)
        return (
            {
                "raw_llm_output": response.output,
                "llm_calls": current_calls + 1,
                "completed_without_llm": False,
                "provider_name": response.provider_name,
                "model_name": response.model_name,
                "prompt_version": response.prompt_version,
                "llm_usage": response.usage,
            },
            {
                "prompt_version": built.request.prompt_version,
                "prompt_bytes": built.prompt_bytes,
                "request_hash": built.request.request_hash[:16],
            },
            {
                "provider": response.provider_name,
                "model": response.model_name,
                "total_tokens": response.usage.total_tokens,
                "hypotheses": len(response.output.hypotheses),
            },
        )
    except (LLMProviderError, PromptRedactionError) as exc:
        err_cls = getattr(exc, "error_class", type(exc).__name__)
        logger.warning(
            "investigation_llm_fallback_triggered",
            extra={"investigation_id": state["investigation_id"], "error_class": err_cls},
        )
        fallback = _build_deterministic_fallback_output(state)
        return (
            {
                "raw_llm_output": fallback,
                "llm_calls": current_calls + 1,
                "completed_without_llm": True,
                "provider_name": rt.llm_provider.provider_name,
                "model_name": rt.llm_provider.model_name,
                "prompt_version": PROMPT_VERSION,
                "error_class": err_cls,
                "llm_usage": LLMUsage(),
            },
            {"llm_enabled": True, "provider": rt.llm_provider.provider_name},
            {"fallback": True, "error_class": err_cls},
        )


def _node_validate_hypotheses(state: InvestigationState, rt: InvestigationRuntime):
    ev_set = state["evidence_set"]
    raw_output = state.get("raw_llm_output")
    git_res = state.get("git_result")
    assert ev_set is not None

    valid_commits = [rc.commit.commit_hash for rc in git_res.ranked_commits] if git_res else []
    catalog = build_validation_catalog(
        evidence_set=ev_set,
        code_chunks=state.get("code_chunks", []),
        valid_commit_hashes=valid_commits,
        repository_id=state.get("repository_id"),
        indexed_commit_hash=state.get("indexed_commit_hash"),
    )

    if raw_output is None:
        validated = ValidatedInvestigationOutput(
            summary=INSUFFICIENT_EVIDENCE_MESSAGE,
            hypotheses=(),
            rejected_hypotheses=(),
            unknowns=(),
            security_notes=(),
            insufficient_evidence=True,
        )
    else:
        validated = validate_structured_output(raw_output, catalog)

    return (
        {"validated_output": validated},
        {"candidate_hypotheses": len(raw_output.hypotheses) if raw_output else 0},
        {
            "surviving_hypotheses": len(validated.hypotheses),
            "rejected_hypotheses": len(validated.rejected_hypotheses),
            "insufficient_evidence": validated.insufficient_evidence,
        },
    )


def _node_score_confidence(state: InvestigationState, rt: InvestigationRuntime):
    validated = state["validated_output"]
    ev_set = state["evidence_set"]
    ctx = state["context"]
    stack_analyses = state.get("stack_analyses", [])
    git_res = state.get("git_result")
    assert validated is not None and ev_set is not None and ctx is not None

    best_st_conf = None
    for st in stack_analyses:
        loc = st.probable_causal_location or st.exception_location
        if loc is not None:
            best_st_conf = loc.mapping_confidence
            break

    top_git_score = git_res.ranked_commits[0].suspicion_score if (git_res and git_res.ranked_commits) else 0.0
    ev_by_id = ev_set.by_id

    scored: list[ScoredHypothesis] = []
    for hyp in validated.hypotheses:
        cited_types = frozenset(
            ev_by_id[eid].evidence_type for eid in hyp.evidence_ids if eid in ev_by_id
        )
        has_mapped_code = bool(hyp.code_citations) or (
            InvestigationEvidenceType.SOURCE_CODE in cited_types and best_st_conf in {"EXACT", "HIGH", "MEDIUM"}
        )
        has_telemetry = bool(
            cited_types
            & {
                InvestigationEvidenceType.LOG,
                InvestigationEvidenceType.TRACE,
                InvestigationEvidenceType.METRIC,
                InvestigationEvidenceType.STACK_TRACE,
            }
        )
        signals = ConfidenceSignals(
            supporting_evidence_types=cited_types,
            stack_trace_mapping_confidence=best_st_conf if has_mapped_code else None,
            has_mapped_source_code=has_mapped_code,
            has_telemetry_signal=has_telemetry,
            trace_request_consistent=bool(ctx.trace_ids or ctx.request_ids),
            code_relationship_verified=bool(hyp.code_citations),
            git_change_relevance=top_git_score if hyp.commit_hashes else 0.0,
            temporal_consistent=True,
            contradicting_evidence_count=len(hyp.contradicting_evidence_ids),
            unresolved_contradiction=len(hyp.contradicting_evidence_ids) > 0,
            missing_information=ctx.missing_signals,
            llm_claimed_certainty=hyp.llm_certainty,
        )
        assessment = score_hypothesis_confidence(signals, clock=rt.clock)
        scored.append({"hypothesis": hyp, "assessment": assessment})

    scored.sort(key=lambda item: -item["assessment"].score)
    overall = (
        scored[0]["assessment"].level
        if scored
        else InvestigationConfidence.INSUFFICIENT
    )
    return (
        {"scored_hypotheses": scored, "overall_confidence": overall},
        {"validated_count": len(validated.hypotheses)},
        {"overall_confidence": overall.value, "scored_count": len(scored)},
    )


def _node_assemble_report(state: InvestigationState, rt: InvestigationRuntime):
    validated = state["validated_output"]
    scored = state.get("scored_hypotheses", [])
    ev_set = state["evidence_set"]
    ctx = state["context"]
    git_res = state.get("git_result")
    assert validated is not None and ev_set is not None and ctx is not None

    summary = (
        INSUFFICIENT_EVIDENCE_MESSAGE
        if not scored
        else sanitize_plain_text(validated.summary, max_length=2048)
    )
    report: dict[str, Any] = {
        "schema_version": 1,
        "graph_version": GRAPH_VERSION,
        "prompt_version": state.get("prompt_version") or PROMPT_VERSION,
        "completed_without_llm": bool(state.get("completed_without_llm", False)),
        "incident_id": ctx.incident_id,
        "primary_service": ctx.primary_service,
        "overall_confidence": state.get("overall_confidence", InvestigationConfidence.INSUFFICIENT).value,
        "summary": summary,
        "insufficient_evidence": len(scored) == 0,
        "observed_facts": [
            f"Service: {ctx.primary_service}",
            f"Events linked: {len(ctx.linked_events)} (total incident events: {ctx.event_count})",
            f"Evidence items collected: {len(ev_set.items)}",
        ],
        "unknowns": list(dict.fromkeys(list(validated.unknowns) + list(ctx.missing_signals)))[:20],
        "security_notes": list(validated.security_notes)[:10],
        "rejected_hypotheses": [
            {"title": r.title, "reasons": list(r.reasons)} for r in validated.rejected_hypotheses[:10]
        ],
        "dependency_context": state.get("dependency_notes", [])[:15],
        "git_summary": {
            "head_commit": git_res.head_commit if git_res else None,
            "commits_analyzed": git_res.commits_analyzed if git_res else 0,
            "top_commits": [
                {
                    "commit_hash": rc.commit.commit_hash,
                    "short_hash": rc.commit.short_hash,
                    "suspicion_score": rc.suspicion_score,
                    "is_causal_assertion": rc.is_causal_assertion,
                    "subject": rc.commit.subject,
                }
                for rc in (git_res.ranked_commits[:5] if git_res else ())
            ],
        },
        "truncation_notes": list(ctx.truncation_notes),
    }
    return (
        {"report": report, "summary": summary},
        {"scored_count": len(scored)},
        {"report_bytes": len(json.dumps(report).encode("utf-8")), "insufficient": len(scored) == 0},
    )


def _node_persist_results(state: InvestigationState, rt: InvestigationRuntime):
    inv = rt.db.get(Investigation, state["investigation_id"])
    if inv is None:
        raise ValueError(f"Investigation {state['investigation_id']} not found during persist")

    now = rt.clock.now()
    if state.get("cancelled"):
        inv.status = InvestigationStatus.CANCELLED
        inv.error_class = state.get("error_class") or "InvestigationCancelled"
        inv.finished_at = now
        inv.graph_steps = int(state.get("step_count", 0))
        rt.db.flush()
        return (
            {"final_status": InvestigationStatus.CANCELLED},
            {"status": "CANCELLED"},
            {"persisted_status": "CANCELLED"},
        )

    if state.get("budget_exceeded") or (state.get("abort_reason") and state.get("validated_output") is None):
        inv.status = InvestigationStatus.FAILED
        inv.error_class = state.get("error_class") or "InvestigationExecutionError"
        inv.finished_at = now
        inv.graph_steps = int(state.get("step_count", 0))
        inv.completed_without_llm = bool(state.get("completed_without_llm", False))
        rt.db.flush()
        return (
            {"final_status": InvestigationStatus.FAILED},
            {"status": "FAILED", "error_class": inv.error_class},
            {"persisted_status": "FAILED"},
        )

    ev_set = state.get("evidence_set")
    scored = state.get("scored_hypotheses", [])
    usage = state.get("llm_usage") or LLMUsage()

    # Persist evidence rows idempotently (skip already-persisted evidence_ids if resumed).
    existing_ev_ids = set(
        rt.db.scalars(
            select(InvestigationEvidence.evidence_id).where(
                InvestigationEvidence.investigation_id == inv.id
            )
        ).all()
    )
    if ev_set is not None:
        for item in ev_set.items:
            if item.evidence_id in existing_ev_ids:
                continue
            rt.db.add(
                InvestigationEvidence(
                    investigation_id=inv.id,
                    evidence_id=item.evidence_id,
                    evidence_type=item.evidence_type,
                    source_reference=item.source_reference[:512],
                    observed_at=item.timestamp,
                    repository_id=item.repository_id,
                    file_path=item.path,
                    start_line=item.start_line,
                    end_line=item.end_line,
                    relevance_score=item.relevance_score,
                    provenance_hash=item.provenance_hash,
                    explanation=item.explanation[:1000],
                    evidence_metadata={
                        "symbol_name": item.symbol_name,
                        "commit_hash": item.commit_hash,
                        "excerpt": item.excerpt[:800],
                    },
                )
            )

    # Persist ranked hypotheses (only if none exist yet for idempotency).
    existing_hyps = rt.db.scalar(
        select(InvestigationHypothesis.id)
        .where(InvestigationHypothesis.investigation_id == inv.id)
        .limit(1)
    )
    if existing_hyps is None:
        for rank_idx, item in enumerate(scored, start=1):
            hyp = item["hypothesis"]
            assessment = item["assessment"]
            rt.db.add(
                InvestigationHypothesis(
                    investigation_id=inv.id,
                    rank=rank_idx,
                    title=hyp.title[:240],
                    summary=hyp.summary,
                    confidence=assessment.level,
                    confidence_score=assessment.score,
                    confidence_breakdown=assessment.breakdown,
                    model_self_certainty=(hyp.llm_certainty[:32] if hyp.llm_certainty else None),
                    supporting_evidence_ids=list(hyp.evidence_ids),
                    contradicting_evidence_ids=list(hyp.contradicting_evidence_ids),
                    code_references=[
                        {
                            "path": c.path,
                            "start_line": c.start_line,
                            "end_line": c.end_line,
                            "symbol_name": c.symbol_name,
                            "commit_hash": c.commit_hash,
                        }
                        for c in hyp.code_citations
                    ],
                    commit_hashes=list(hyp.commit_hashes),
                    recommended_actions=list(hyp.recommended_actions),
                    recommended_tests=list(hyp.recommended_tests),
                )
            )

    inv.repository_id = state.get("repository_id")
    inv.status = InvestigationStatus.COMPLETED
    inv.completed_without_llm = bool(state.get("completed_without_llm", False))
    inv.provider_name = state.get("provider_name")
    inv.model_name = state.get("model_name")
    inv.prompt_version = state.get("prompt_version") or PROMPT_VERSION
    inv.graph_version = GRAPH_VERSION
    inv.prompt_tokens = usage.prompt_tokens
    inv.completion_tokens = usage.completion_tokens
    inv.total_tokens = usage.total_tokens
    inv.llm_calls = int(state.get("llm_calls", 0))
    inv.graph_steps = int(state.get("step_count", 0)) + 1
    inv.estimated_cost_usd = usage.estimated_cost_usd
    inv.confidence = state.get("overall_confidence", InvestigationConfidence.INSUFFICIENT)
    inv.summary = sanitize_plain_text(state.get("summary", INSUFFICIENT_EVIDENCE_MESSAGE), max_length=4000)
    inv.report = state.get("report", {})
    inv.error_class = state.get("error_class")
    inv.finished_at = now
    if ev_set is not None:
        _, snap_hash = _sha256_json([e.provenance_hash for e in ev_set.items])
        inv.evidence_snapshot_hash = snap_hash
    rt.db.flush()

    return (
        {"final_status": InvestigationStatus.COMPLETED},
        {"hypotheses": len(scored)},
        {"persisted_status": "COMPLETED", "confidence": inv.confidence.value},
    )


def _route_or_persist(next_node: str):
    def _router(state: InvestigationState) -> str:
        if state.get("cancelled") or state.get("budget_exceeded") or state.get("abort_reason"):
            return "persist_results"
        return next_node

    return _router


def build_investigation_graph(rt: InvestigationRuntime):
    """Compile the deterministic LangGraph StateGraph for one investigation run."""
    graph = StateGraph(InvestigationState)

    nodes = [
        ("load_incident", _node_load_incident),
        ("build_context", _node_build_context),
        ("collect_telemetry_evidence", _node_collect_telemetry_evidence),
        ("retrieve_code", _node_retrieve_code),
        ("analyze_stack_traces", _node_analyze_stack_traces),
        ("analyze_git", _node_analyze_git),
        ("build_dependency_context", _node_build_dependency_context),
        ("generate_hypotheses", _node_generate_hypotheses),
        ("validate_hypotheses", _node_validate_hypotheses),
        ("score_confidence", _node_score_confidence),
        ("assemble_report", _node_assemble_report),
        ("persist_results", _node_persist_results),
    ]
    for name, fn in nodes:
        graph.add_node(name, _wrap_node(name, rt, fn))

    graph.set_entry_point("load_incident")
    for idx in range(len(nodes) - 1):
        curr = nodes[idx][0]
        nxt = nodes[idx + 1][0]
        if nxt == "persist_results":
            graph.add_edge(curr, "persist_results")
        else:
            graph.add_conditional_edges(
                curr,
                _route_or_persist(nxt),
                {nxt: nxt, "persist_results": "persist_results"},
            )
    graph.add_edge("persist_results", END)
    return graph.compile()


def run_investigation(
    db: Session,
    investigation_id: int,
    *,
    clock: Clock | None = None,
    budgets: InvestigationBudgets | None = None,
    llm_provider: LLMProvider | None = None,
    llm_enabled: bool | None = None,
    retriever: HybridRetriever | None = None,
    git_analyzer: GitAnalyzer | None = None,
) -> InvestigationState:
    """Execute an investigation end-to-end via LangGraph and commit results atomically."""
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise ValueError(f"Investigation {investigation_id} not found")

    if inv.status in {
        InvestigationStatus.COMPLETED,
        InvestigationStatus.CANCELLED,
        InvestigationStatus.FAILED,
    }:
        return {"investigation_id": inv.id, "final_status": inv.status}

    active_clock = clock or _SystemUtcClock()
    if inv.started_at is None:
        inv.started_at = active_clock.now()
    inv.status = InvestigationStatus.RUNNING
    inv.graph_version = GRAPH_VERSION
    db.flush()

    rt = InvestigationRuntime(
        db=db,
        clock=active_clock,
        budgets=budgets or InvestigationBudgets.from_settings(),
        llm_provider=llm_provider,
        llm_enabled=settings.llm_enabled if llm_enabled is None else llm_enabled,
        retriever=retriever,
        git_analyzer=git_analyzer,
    )
    compiled = build_investigation_graph(rt)
    initial_state: InvestigationState = {
        "investigation_id": inv.id,
        "incident_id": inv.incident_id,
        "step_count": 0,
        "llm_calls": 0,
        "completed_without_llm": False,
        "cancelled": False,
        "budget_exceeded": False,
        "completed_nodes": [],
    }
    final_state = compiled.invoke(initial_state)
    db.commit()
    return final_state
