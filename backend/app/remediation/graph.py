"""Phase 5 12-node LangGraph Remediation Proposal Workflow (D1-D12).

Nodes (deterministic routing, zero LLM tools):
 1. load_investigation
 2. check_eligibility
 3. verify_version
 4. retrieve_context
 5. build_plan
 6. generate_edits
 7. extract_tests
 8. build_diff
 9. validate_patch
10. assess_risk
11. package_artifacts
12. persist_proposal

Guarantees:
- Never modifies registered repositories, incidents, or investigations.
- Never executes generated code or tests.
- Never fabricates a patch when LLM is disabled or fails (D4: FAILED with safe error_class).
- Checks cancel_requested, step budget, and wall-clock timeout between nodes.
- Writes one append-only RemediationToolAudit row per node (sizes + hashes only).
- Resumable after worker restart; idempotent no-op on redelivery of terminal proposals.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import logging
import time
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.detection.clock import Clock
from app.investigation.llm.provider import LLMProviderError
from app.models.investigation import (
    Investigation,
    InvestigationEvidence,
    InvestigationEvidenceType,
    InvestigationFeedback,
    InvestigationFeedbackType,
    InvestigationHypothesis,
    Repository,
)
from app.models.remediation import (
    EligibilityStatus,
    LifecycleActorType,
    PatchArtifact,
    PatchArtifactType,
    PatchValidationResult,
    PatchVersion,
    ProposalStatus,
    RegressionTestArtifact,
    RemediationPlan,
    RemediationProposal,
    RemediationRiskLevel,
)
from app.rag.retriever import HybridRetriever
from app.remediation.diff_engine import AppliedPatch, PatchApplyError, apply_structured_edits
from app.remediation.eligibility import (
    EligibilityDecision,
    EligibilityInput,
    derive_base_commit,
    evaluate_eligibility,
)
from app.remediation.lifecycle import (
    TERMINAL_PROPOSAL_STATUSES,
    record_remediation_node_audit,
    transition_proposal_status,
)
from app.remediation.llm_provider import RemediationLLMResponse, RemediationProvider
from app.remediation.planner import RemediationPlanDraft, build_remediation_plan
from app.remediation.prompts import (
    REMEDIATION_PROMPT_VERSION,
    RemediationPromptBuildError,
    build_remediation_prompt,
)
from app.remediation.risk_engine import (
    RiskAssessmentInput,
    RiskAssessmentResult,
    assess_remediation_risk,
)
from app.remediation.schemas import FileEditDraft, RegressionTestDraft
from app.remediation.sensitive_policy import PolicyConfig
from app.remediation.source_reader import (
    BaseCommitSourceReader,
    SourceReadError,
    SourceReadSecurityError,
)
from app.remediation.validation_pipeline import (
    ValidationPipelineResult,
    run_validation_pipeline,
)

logger = logging.getLogger(__name__)

REMEDIATION_GRAPH_VERSION = "phase5-graph-v1"

REMEDIATION_GRAPH_NODES: tuple[str, ...] = (
    "load_investigation",
    "check_eligibility",
    "verify_version",
    "retrieve_context",
    "build_plan",
    "generate_edits",
    "extract_tests",
    "build_diff",
    "validate_patch",
    "assess_risk",
    "package_artifacts",
    "persist_proposal",
)


class _UtcClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class RemediationGraphState(TypedDict, total=False):
    proposal_id: int
    incident_id: int
    investigation_id: int
    hypothesis_id: int | None
    repository_id: int | None
    repository_name: str | None
    base_commit_hash: str | None
    next_version_number: int
    plan_id: int | None
    requested_by: int
    has_admin_security_override: bool
    has_confirm_root_cause: bool
    hypothesis_title: str
    hypothesis_summary: str
    hypothesis_code_references: list[dict[str, Any]]
    hypothesis_recommended_actions: list[str]
    hypothesis_recommended_tests: list[str]
    evidence_summaries: list[dict[str, Any]]
    source_code_evidence_commits: list[str | None]
    cited_files: tuple[str, ...]
    cited_symbols: tuple[str, ...]
    eligibility_decision: EligibilityDecision | None
    base_files: dict[str, str]
    retrieved_snippets: list[dict[str, Any]]
    rag_degraded: bool
    plan: RemediationPlanDraft | None
    llm_response: RemediationLLMResponse | None
    edits: list[FileEditDraft]
    regression_tests: list[RegressionTestDraft]
    applied_patch: AppliedPatch | None
    validation_result: ValidationPipelineResult | None
    risk_result: RiskAssessmentResult | None
    packaged_artifacts: list[dict[str, Any]]
    version_sha256: str | None
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    estimated_cost_usd: float
    llm_calls: int
    step_index: int
    started_monotonic: float
    halted: bool
    halt_reason: str | None
    final_status: str | None
    error_class: str | None


@dataclass
class _RuntimeDeps:
    session_factory: sessionmaker[Session]
    provider: RemediationProvider | None
    llm_enabled: bool
    source_reader: BaseCommitSourceReader
    retriever: HybridRetriever | None
    clock: Clock
    policy: PolicyConfig
    max_graph_steps: int
    max_llm_calls: int
    wall_clock_timeout_seconds: float
    on_before_node: Callable[[str], None] | None = None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_cancel_or_budget(db: Session, state: RemediationGraphState, deps: _RuntimeDeps, node_name: str) -> bool:
    """Return True if execution must halt due to cancellation, step cap, or wall-clock timeout."""
    proposal = db.get(RemediationProposal, state["proposal_id"])
    if proposal is None:
        state["halted"] = True
        state["halt_reason"] = "proposal_not_found"
        return True

    if proposal.cancel_requested:
        if proposal.status not in TERMINAL_PROPOSAL_STATUSES:
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.CANCELLED,
                actor_type=LifecycleActorType.USER,
                trigger="cancel_checkpoint",
                reason=f"Cancelled before node '{node_name}'.",
                clock=deps.clock,
            )
            db.commit()
        state["halted"] = True
        state["halt_reason"] = "cancelled"
        state["final_status"] = ProposalStatus.CANCELLED.value
        return True

    steps = int(state.get("step_index", 0))
    if steps >= deps.max_graph_steps:
        if proposal.status not in TERMINAL_PROPOSAL_STATUSES:
            proposal.error_class = "StepBudgetExceeded"
            proposal.error_message = f"Exceeded max_graph_steps ({deps.max_graph_steps})"
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.FAILED,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="budget_exceeded",
                reason=proposal.error_message,
                clock=deps.clock,
            )
            db.commit()
        state["halted"] = True
        state["halt_reason"] = "step_budget_exceeded"
        state["final_status"] = ProposalStatus.FAILED.value
        state["error_class"] = "StepBudgetExceeded"
        return True

    elapsed = time.monotonic() - float(state.get("started_monotonic", time.monotonic()))
    if elapsed > deps.wall_clock_timeout_seconds:
        if proposal.status not in TERMINAL_PROPOSAL_STATUSES:
            proposal.error_class = "WallClockTimeoutExceeded"
            proposal.error_message = f"Exceeded wall_clock_timeout_seconds ({deps.wall_clock_timeout_seconds}s)"
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.FAILED,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="timeout_exceeded",
                reason=proposal.error_message,
                clock=deps.clock,
            )
            db.commit()
        state["halted"] = True
        state["halt_reason"] = "wall_clock_timeout"
        state["final_status"] = ProposalStatus.FAILED.value
        state["error_class"] = "WallClockTimeoutExceeded"
        return True

    return False


def _route_continue(next_node: str) -> Callable[[RemediationGraphState], str]:
    def _router(state: RemediationGraphState) -> str:
        if state.get("halted"):
            return END
        return next_node

    return _router


def build_remediation_graph(deps: _RuntimeDeps):
    """Compile the 12-node deterministic LangGraph workflow."""

    def _wrap_node(
        node_name: str,
        fn: Callable[[Session, RemediationGraphState], tuple[dict[str, Any], dict[str, Any]]],
    ) -> Callable[[RemediationGraphState], RemediationGraphState]:
        def _runner(state: RemediationGraphState) -> RemediationGraphState:
            if state.get("halted"):
                return state
            if deps.on_before_node is not None:
                deps.on_before_node(node_name)

            t0 = time.perf_counter()
            step_idx = int(state.get("step_index", 0))
            with deps.session_factory() as db:
                if _check_cancel_or_budget(db, state, deps, node_name):
                    return state

                in_meta: dict[str, Any] = {"proposal_id": state["proposal_id"], "node": node_name}
                out_meta: dict[str, Any] = {}
                err_cls: str | None = None
                node_status = "ok"
                try:
                    in_meta, out_meta = fn(db, state)
                except Exception as exc:
                    err_cls = type(exc).__name__
                    node_status = "failed"
                    out_meta = {"error_class": err_cls}
                    proposal = db.get(RemediationProposal, state["proposal_id"])
                    if proposal is not None and proposal.status not in TERMINAL_PROPOSAL_STATUSES:
                        proposal.error_class = err_cls
                        proposal.error_message = f"Node '{node_name}' failed: {err_cls}"
                        transition_proposal_status(
                            db,
                            proposal,
                            ProposalStatus.FAILED,
                            actor_type=LifecycleActorType.SYSTEM,
                            trigger=f"node_{node_name}_error",
                            reason=proposal.error_message,
                            clock=deps.clock,
                        )
                    state["halted"] = True
                    state["halt_reason"] = f"error:{err_cls}"
                    state["final_status"] = ProposalStatus.FAILED.value
                    state["error_class"] = err_cls
                finally:
                    dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    proposal = db.get(RemediationProposal, state["proposal_id"])
                    if proposal is not None:
                        proposal.graph_steps = step_idx + 1
                        record_remediation_node_audit(
                            db,
                            proposal_id=proposal.id,
                            node_name=node_name,
                            step_index=step_idx,
                            input_summary=in_meta,
                            output_summary=out_meta,
                            duration_ms=dur_ms,
                            status=node_status,
                            error_class=err_cls,
                        )
                    db.commit()
            state["step_index"] = step_idx + 1
            return state

        return _runner

    # Node 1: load_investigation
    def _node_load_investigation(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        proposal = db.get(RemediationProposal, state["proposal_id"])
        if proposal is None:
            state["halted"] = True
            state["halt_reason"] = "proposal_not_found"
            return {"proposal_id": state["proposal_id"]}, {"found": False}

        # Idempotent no-op if already in a terminal state (e.g., RabbitMQ redelivery)
        if proposal.status in TERMINAL_PROPOSAL_STATUSES or proposal.status == ProposalStatus.REVIEW_REQUIRED:
            state["halted"] = True
            state["halt_reason"] = "already_terminal_or_ready"
            state["final_status"] = proposal.status.value
            return {"proposal_id": proposal.id}, {"skipped": True, "status": proposal.status.value}

        # Resumability: if a prior worker crashed mid-run (e.g., in ELIGIBILITY_CHECK/PLANNING/GENERATING),
        # transition cleanly into ELIGIBILITY_CHECK only from REQUESTED; otherwise resume from current state.
        if proposal.status == ProposalStatus.REQUESTED:
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.ELIGIBILITY_CHECK,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="worker_start",
                reason="Started Phase 5 remediation workflow.",
                clock=deps.clock,
            )

        inv = db.get(Investigation, proposal.investigation_id)
        if inv is None:
            proposal.eligibility_status = EligibilityStatus.REJECTED
            proposal.eligibility_reason = f"Investigation {proposal.investigation_id} not found."
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.REJECTED,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="investigation_missing",
                reason=proposal.eligibility_reason,
                clock=deps.clock,
            )
            state["halted"] = True
            state["final_status"] = ProposalStatus.REJECTED.value
            return {"proposal_id": proposal.id}, {"investigation_found": False}

        hyp: InvestigationHypothesis | None = None
        if proposal.hypothesis_id is not None:
            hyp = db.get(InvestigationHypothesis, proposal.hypothesis_id)
        else:
            hyp = db.scalar(
                select(InvestigationHypothesis)
                .where(InvestigationHypothesis.investigation_id == inv.id)
                .order_by(InvestigationHypothesis.rank.asc())
                .limit(1)
            )
            if hyp is not None:
                proposal.hypothesis_id = hyp.id

        ev_rows = list(
            db.scalars(
                select(InvestigationEvidence)
                .where(InvestigationEvidence.investigation_id == inv.id)
                .order_by(InvestigationEvidence.id.asc())
                .limit(30)
            )
        )
        src_commits: list[str | None] = []
        ev_summaries: list[dict[str, Any]] = []
        for ev in ev_rows:
            if ev.evidence_type == InvestigationEvidenceType.SOURCE_CODE:
                meta = ev.evidence_metadata if isinstance(ev.evidence_metadata, dict) else {}
                c = meta.get("commit_hash")
                if isinstance(c, str) and c.strip():
                    src_commits.append(c.strip())
            ev_summaries.append(
                {
                    "evidence_id": ev.evidence_id,
                    "type": ev.evidence_type.value,
                    "source_reference": ev.source_reference[:200],
                    "file_path": ev.file_path,
                    "explanation": ev.explanation[:300],
                }
            )

        confirm_fb = db.scalar(
            select(InvestigationFeedback.id)
            .where(
                InvestigationFeedback.investigation_id == inv.id,
                InvestigationFeedback.feedback_type == InvestigationFeedbackType.CONFIRM_ROOT_CAUSE,
            )
            .limit(1)
        )

        repo_id = proposal.repository_id or inv.repository_id
        repo = db.get(Repository, repo_id) if repo_id is not None else None
        if repo is not None and proposal.repository_id is None:
            proposal.repository_id = repo.id

        code_refs = list(hyp.code_references or []) if hyp is not None else []
        cited_files = tuple(
            dict.fromkeys(
                r["file_path"].strip()
                for r in code_refs
                if isinstance(r, dict) and isinstance(r.get("file_path"), str) and r["file_path"].strip()
            )
        )
        cited_symbols = tuple(
            dict.fromkeys(
                r["symbol_name"].strip()
                for r in code_refs
                if isinstance(r, dict) and isinstance(r.get("symbol_name"), str) and r["symbol_name"].strip()
            )
        )

        state["incident_id"] = proposal.incident_id
        state["investigation_id"] = inv.id
        state["hypothesis_id"] = hyp.id if hyp is not None else None
        state["repository_id"] = repo.id if repo is not None else None
        state["repository_name"] = repo.name if repo is not None else None
        state["requested_by"] = proposal.requested_by
        state["has_admin_security_override"] = proposal.security_override_by is not None
        state["has_confirm_root_cause"] = confirm_fb is not None
        state["hypothesis_title"] = hyp.title if hyp is not None else ""
        state["hypothesis_summary"] = hyp.summary if hyp is not None else ""
        state["hypothesis_code_references"] = code_refs
        state["hypothesis_recommended_actions"] = list(hyp.recommended_actions or []) if hyp is not None else []
        state["hypothesis_recommended_tests"] = list(hyp.recommended_tests or []) if hyp is not None else []
        state["evidence_summaries"] = ev_summaries
        state["source_code_evidence_commits"] = src_commits
        state["cited_files"] = cited_files
        state["cited_symbols"] = cited_symbols
        state["next_version_number"] = proposal.current_version_number + 1
        state["llm_calls"] = 0
        state["prompt_tokens"] = 0
        state["completion_tokens"] = 0
        state["total_tokens"] = 0
        state["estimated_cost_usd"] = 0.0

        return (
            {"proposal_id": proposal.id, "investigation_id": inv.id},
            {"hypothesis_id": state["hypothesis_id"], "cited_files_count": len(cited_files)},
        )

    # Node 2: check_eligibility
    def _node_check_eligibility(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        proposal = db.get(RemediationProposal, state["proposal_id"])
        inv = db.get(Investigation, state["investigation_id"])
        hyp = db.get(InvestigationHypothesis, state["hypothesis_id"]) if state.get("hypothesis_id") else None
        repo = db.get(Repository, state["repository_id"]) if state.get("repository_id") else None
        assert proposal is not None and inv is not None

        derivation = derive_base_commit(
            hypothesis_code_references=state.get("hypothesis_code_references", []),
            source_code_evidence_commits=state.get("source_code_evidence_commits", []),
        )

        ver_result = None
        if derivation.ok and repo is not None and repo.indexed_commit and state.get("cited_files"):
            file_syms: dict[str, list[str]] = {}
            for ref in state.get("hypothesis_code_references", []):
                if isinstance(ref, dict) and ref.get("file_path") and ref.get("symbol_name"):
                    file_syms.setdefault(str(ref["file_path"]), []).append(str(ref["symbol_name"]))
            ver_result = deps.source_reader.verify_repository_version_and_symbols(
                repo_name=repo.name,
                base_commit=derivation.commit_hash or "",
                indexed_commit=repo.indexed_commit,
                cited_files=state.get("cited_files", ()),
                cited_file_symbols=file_syms,
            )

        decision = evaluate_eligibility(
            EligibilityInput(
                incident_id=proposal.incident_id,
                investigation_id=inv.id,
                investigation_incident_id=inv.incident_id,
                investigation_status=inv.status,
                hypothesis_id=hyp.id if hyp is not None else None,
                hypothesis_confidence=hyp.confidence if hyp is not None else None,
                has_confirm_root_cause_feedback=bool(state.get("has_confirm_root_cause")),
                repository_id=repo.id if repo is not None else None,
                repository_index_status=repo.index_status if repo is not None else None,
                repository_indexed_commit=repo.indexed_commit if repo is not None else None,
                cited_files=state.get("cited_files", ()),
                cited_symbols=state.get("cited_symbols", ()),
                base_commit_derivation=derivation,
                version_verification=ver_result,
                has_admin_security_override=bool(state.get("has_admin_security_override")),
                policy=deps.policy,
            ),
            clock=deps.clock,
        )

        proposal.eligibility_status = decision.status
        proposal.eligibility_reason = decision.reason[:1000]
        if decision.base_commit_hash:
            proposal.base_commit_hash = decision.base_commit_hash
            state["base_commit_hash"] = decision.base_commit_hash
        state["eligibility_decision"] = decision

        if not decision.eligible:
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.REJECTED,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="eligibility_blocked",
                reason=f"{decision.status.value}: {decision.reason}",
                clock=deps.clock,
            )
            state["halted"] = True
            state["halt_reason"] = f"ineligible:{decision.status.value}"
            state["final_status"] = ProposalStatus.REJECTED.value

        return (
            {"proposal_id": proposal.id, "cited_files": list(state.get("cited_files", ()))},
            {"eligible": decision.eligible, "eligibility_status": decision.status.value},
        )

    # Node 3: verify_version (read base-commit files safely via git show)
    def _node_verify_version(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        proposal = db.get(RemediationProposal, state["proposal_id"])
        assert proposal is not None
        repo_name = state.get("repository_name") or ""
        base_commit = state.get("base_commit_hash") or ""
        base_files: dict[str, str] = {}

        for rel_path in state.get("cited_files", ()):
            try:
                bf = deps.source_reader.read_file(repo_name, base_commit, rel_path)
                base_files[bf.path] = bf.content
            except (SourceReadError, SourceReadSecurityError) as exc:
                proposal.eligibility_status = EligibilityStatus.REPOSITORY_VERSION_MISMATCH
                proposal.eligibility_reason = str(exc)[:1000]
                transition_proposal_status(
                    db,
                    proposal,
                    ProposalStatus.REJECTED,
                    actor_type=LifecycleActorType.SYSTEM,
                    trigger="source_read_blocked",
                    reason=str(exc),
                    clock=deps.clock,
                )
                state["halted"] = True
                state["final_status"] = ProposalStatus.REJECTED.value
                return {"repo": repo_name, "commit": base_commit}, {"ok": False}

        state["base_files"] = base_files
        return (
            {"repo": repo_name, "commit": base_commit},
            {"files_loaded": len(base_files)},
        )

    # Node 4: retrieve_context (optional Phase 4 RAG; degrades gracefully if Qdrant is down)
    def _node_retrieve_context(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        snippets: list[dict[str, Any]] = []
        degraded = False
        if deps.retriever is not None and state.get("repository_id") and state.get("base_commit_hash"):
            try:
                query = f"{state.get('hypothesis_title', '')} {' '.join(state.get('cited_symbols', ()))}".strip()
                if query:
                    hits = deps.retriever.search(
                        db=db,
                        repository_id=int(state["repository_id"]),
                        commit_hash=str(state["base_commit_hash"]),
                        query=query,
                        top_k=5,
                    )
                    for hit in hits[:5]:
                        snippets.append(
                            {
                                "path": getattr(hit, "path", ""),
                                "symbol_name": getattr(hit, "symbol_name", None),
                                "score": float(getattr(hit, "score", 0.0) or 0.0),
                            }
                        )
            except Exception as exc:
                degraded = True
                logger.warning(
                    "remediation_rag_context_degraded",
                    extra={"proposal_id": state["proposal_id"], "error_class": type(exc).__name__},
                )

        state["retrieved_snippets"] = snippets
        state["rag_degraded"] = degraded
        return (
            {"repository_id": state.get("repository_id")},
            {"snippets_count": len(snippets), "rag_degraded": degraded},
        )

    # Node 5: build_plan (persisted before generation; resumable if already persisted)
    def _node_build_plan(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        proposal = db.get(RemediationProposal, state["proposal_id"])
        assert proposal is not None
        if proposal.status == ProposalStatus.ELIGIBILITY_CHECK:
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.PLANNING,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="planning_start",
                reason="Building deterministic remediation plan.",
                clock=deps.clock,
            )

        plan_draft = build_remediation_plan(
            base_commit_hash=str(state["base_commit_hash"]),
            hypothesis_title=state.get("hypothesis_title", ""),
            hypothesis_summary=state.get("hypothesis_summary", ""),
            code_references=state.get("hypothesis_code_references", []),
            recommended_actions=state.get("hypothesis_recommended_actions", []),
            recommended_tests=state.get("hypothesis_recommended_tests", []),
            policy=deps.policy,
        )

        ver_num = int(state["next_version_number"])
        existing_plan = db.scalar(
            select(RemediationPlan).where(
                RemediationPlan.proposal_id == proposal.id,
                RemediationPlan.version_number == ver_num,
            )
        )
        if existing_plan is None:
            plan_row = RemediationPlan(
                proposal_id=proposal.id,
                version_number=ver_num,
                base_commit_hash=plan_draft.base_commit_hash,
                summary=plan_draft.summary,
                allowed_files=list(plan_draft.allowed_files),
                target_symbols=list(plan_draft.target_symbols),
                file_justifications=dict(plan_draft.file_justifications),
                out_of_scope=list(plan_draft.out_of_scope),
                expected_behavior=plan_draft.expected_behavior,
                side_effects=list(plan_draft.side_effects),
                security_considerations=list(plan_draft.security_considerations),
                test_requirements=list(plan_draft.test_requirements),
                plan_sha256=plan_draft.plan_sha256,
            )
            db.add(plan_row)
            db.flush()
            plan_id = plan_row.id
        else:
            plan_id = existing_plan.id

        state["plan"] = plan_draft
        state["plan_id"] = plan_id
        return (
            {"version_number": ver_num},
            {"plan_id": plan_id, "allowed_files": list(plan_draft.allowed_files), "plan_sha256": plan_draft.plan_sha256},
        )

    # Node 6: generate_edits (D4: controlled failure when LLM disabled or provider fails; zero templates)
    def _node_generate_edits(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        proposal = db.get(RemediationProposal, state["proposal_id"])
        assert proposal is not None
        if proposal.status == ProposalStatus.PLANNING:
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.GENERATING,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="generation_start",
                reason="Requesting structured edits from zero-tool LLM provider.",
                clock=deps.clock,
            )

        if not deps.llm_enabled or deps.provider is None:
            proposal.error_class = "LLM_UNAVAILABLE"
            proposal.error_message = (
                "LLM generation is disabled or no provider is configured; "
                "Phase 5 never fabricates patches from templates."
            )
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.FAILED,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="llm_unavailable",
                reason=proposal.error_message,
                clock=deps.clock,
            )
            state["halted"] = True
            state["halt_reason"] = "llm_unavailable"
            state["final_status"] = ProposalStatus.FAILED.value
            state["error_class"] = "LLM_UNAVAILABLE"
            return {"llm_enabled": deps.llm_enabled}, {"status": "LLM_UNAVAILABLE"}

        if int(state.get("llm_calls", 0)) >= deps.max_llm_calls:
            proposal.error_class = "LLMCallBudgetExceeded"
            proposal.error_message = f"Exceeded remediation_max_llm_calls ({deps.max_llm_calls})"
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.FAILED,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="llm_budget_exceeded",
                reason=proposal.error_message,
                clock=deps.clock,
            )
            state["halted"] = True
            state["final_status"] = ProposalStatus.FAILED.value
            state["error_class"] = "LLMCallBudgetExceeded"
            return {"llm_calls": state.get("llm_calls", 0)}, {"status": "LLMCallBudgetExceeded"}

        plan = state["plan"]
        assert plan is not None
        try:
            built_prompt = build_remediation_prompt(
                plan=plan,
                base_files=state.get("base_files", {}),
                hypothesis_title=state.get("hypothesis_title", ""),
                hypothesis_summary=state.get("hypothesis_summary", ""),
                evidence_summaries=state.get("evidence_summaries", []),
            )
        except RemediationPromptBuildError as exc:
            proposal.error_class = "PromptBuildError"
            proposal.error_message = str(exc)[:1000]
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.FAILED,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="prompt_build_failed",
                reason=proposal.error_message,
                clock=deps.clock,
            )
            state["halted"] = True
            state["final_status"] = ProposalStatus.FAILED.value
            state["error_class"] = "PromptBuildError"
            return {"plan_sha256": plan.plan_sha256}, {"error_class": "PromptBuildError"}

        # Retry transient provider errors up to max_llm_calls budget
        last_exc: LLMProviderError | None = None
        llm_resp: RemediationLLMResponse | None = None
        while int(state.get("llm_calls", 0)) < deps.max_llm_calls:
            state["llm_calls"] = int(state.get("llm_calls", 0)) + 1
            try:
                llm_resp = deps.provider.generate_remediation(built_prompt.request)
                break
            except LLMProviderError as exc:
                last_exc = exc
                if exc.error_class in ("LLMInvalidOutputError", "LLMAuthenticationError", "LLMModelNotFoundError"):
                    break

        if llm_resp is None:
            err_cls = last_exc.error_class if last_exc is not None else "LLMProviderError"
            proposal.error_class = err_cls
            proposal.error_message = f"LLM provider failed safely ({err_cls}); no patch generated."
            proposal.llm_calls = int(state.get("llm_calls", 0))
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.FAILED,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="llm_provider_failed",
                reason=proposal.error_message,
                clock=deps.clock,
            )
            state["halted"] = True
            state["final_status"] = ProposalStatus.FAILED.value
            state["error_class"] = err_cls
            return (
                {"request_hash": built_prompt.request.request_hash[:16]},
                {"error_class": err_cls, "llm_calls": state["llm_calls"]},
            )

        state["llm_response"] = llm_resp
        state["edits"] = list(llm_resp.output.edits)
        state["prompt_tokens"] = llm_resp.usage.prompt_tokens
        state["completion_tokens"] = llm_resp.usage.completion_tokens
        state["total_tokens"] = llm_resp.usage.total_tokens
        state["estimated_cost_usd"] = llm_resp.usage.estimated_cost_usd

        return (
            {"request_hash": built_prompt.request.request_hash[:16], "prompt_bytes": built_prompt.prompt_bytes},
            {
                "provider": llm_resp.provider_name,
                "edits_count": len(llm_resp.output.edits),
                "total_tokens": llm_resp.usage.total_tokens,
            },
        )

    # Node 7: extract_tests
    def _node_extract_tests(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        proposal = db.get(RemediationProposal, state["proposal_id"])
        assert proposal is not None
        if proposal.status == ProposalStatus.GENERATING:
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.TEST_GENERATING,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="test_extraction",
                reason="Extracting structured regression test artifacts (never executed).",
                clock=deps.clock,
            )
        llm_resp = state["llm_response"]
        assert llm_resp is not None
        tests = list(llm_resp.output.regression_tests)
        state["regression_tests"] = tests
        return {"edits_count": len(state.get("edits", []))}, {"tests_count": len(tests)}

    # Node 8: build_diff
    def _node_build_diff(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        base_files = state.get("base_files", {})
        edits = state.get("edits", [])
        try:
            applied = apply_structured_edits(base_files, edits)
        except PatchApplyError as exc:
            state["applied_patch"] = None
            return {"edits_count": len(edits)}, {"applied": False, "error": type(exc).__name__}
        state["applied_patch"] = applied
        return (
            {"edits_count": len(edits)},
            {
                "applied": True,
                "changed_files": list(applied.changed_files),
                "changed_lines": applied.changed_lines_count,
                "diff_sha256": applied.diff_sha256[:16],
            },
        )

    # Node 9: validate_patch (D5 A-H + D6)
    def _node_validate_patch(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        proposal = db.get(RemediationProposal, state["proposal_id"])
        assert proposal is not None
        if proposal.status in (ProposalStatus.GENERATING, ProposalStatus.TEST_GENERATING):
            transition_proposal_status(
                db,
                proposal,
                ProposalStatus.VALIDATING,
                actor_type=LifecycleActorType.SYSTEM,
                trigger="validation_start",
                reason="Running deterministic 9-stage validation pipeline.",
                clock=deps.clock,
            )

        plan = state["plan"]
        assert plan is not None
        val_res = run_validation_pipeline(
            plan=plan,
            base_commit_hash=str(state["base_commit_hash"]),
            base_files=state.get("base_files", {}),
            edits=state.get("edits", []),
            regression_tests=state.get("regression_tests", []),
            clock=deps.clock,
            policy=deps.policy,
            has_admin_security_override=bool(state.get("has_admin_security_override")),
        )
        state["validation_result"] = val_res
        if val_res.applied_patch is not None:
            state["applied_patch"] = val_res.applied_patch
        return (
            {"edits_count": len(state.get("edits", [])), "tests_count": len(state.get("regression_tests", []))},
            {"all_passed": val_res.all_passed, "failed_stages": [s.value for s in val_res.failed_stages]},
        )

    # Node 10: assess_risk (D7)
    def _node_assess_risk(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        applied = state.get("applied_patch")
        val_res = state.get("validation_result")
        changed_files = applied.changed_files if applied is not None else tuple(
            sorted({e.path for e in state.get("edits", [])})
        )
        changed_lines = applied.changed_lines_count if applied is not None else 0
        patched_files = applied.patched_files if applied is not None else {}
        sec_findings = val_res.security_findings if val_res is not None else ()
        dep_changed = any(str(f.get("code", "")).startswith("new_dependency_import_") for f in sec_findings)

        risk_res = assess_remediation_risk(
            RiskAssessmentInput(
                changed_files=changed_files,
                changed_lines_count=changed_lines,
                base_files=state.get("base_files", {}),
                patched_files=patched_files,
                target_symbols=state.get("cited_symbols", ()),
                security_findings=sec_findings,
                dependency_changed=dep_changed,
                policy=deps.policy,
            ),
            clock=deps.clock,
        )
        state["risk_result"] = risk_res
        return (
            {"changed_files_count": len(changed_files)},
            {"risk_level": risk_res.risk_level.value, "risk_score": risk_res.risk_score},
        )

    # Node 11: package_artifacts
    def _node_package_artifacts(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        applied = state.get("applied_patch")
        artifacts: list[dict[str, Any]] = []
        if applied is not None and applied.unified_diff:
            diff_bytes = applied.unified_diff.encode("utf-8")
            artifacts.append(
                {
                    "artifact_type": PatchArtifactType.UNIFIED_DIFF,
                    "file_path": "patch.diff",
                    "operation": "diff",
                    "content": applied.unified_diff,
                    "content_bytes": len(diff_bytes),
                    "sha256": applied.diff_sha256,
                }
            )
            for path, content in applied.patched_files.items():
                c_bytes = content.encode("utf-8")
                artifacts.append(
                    {
                        "artifact_type": PatchArtifactType.PATCHED_FILE,
                        "file_path": path,
                        "operation": applied.file_operations.get(path, "modify"),
                        "content": content,
                        "content_bytes": len(c_bytes),
                        "sha256": _sha256_bytes(c_bytes),
                    }
                )

        version_manifest = {
            "proposal_id": state["proposal_id"],
            "version_number": state["next_version_number"],
            "base_commit_hash": state["base_commit_hash"],
            "diff_sha256": applied.diff_sha256 if applied is not None else _sha256_bytes(b""),
            "artifact_hashes": [a["sha256"] for a in artifacts],
        }
        state["packaged_artifacts"] = artifacts
        state["version_sha256"] = _sha256_bytes(
            json.dumps(version_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        return {"applied": applied is not None}, {"artifacts_count": len(artifacts)}

    # Node 12: persist_proposal (immutable PatchVersion, artifacts, validation rows, final transition)
    def _node_persist_proposal(db: Session, state: RemediationGraphState) -> tuple[dict[str, Any], dict[str, Any]]:
        proposal = db.get(RemediationProposal, state["proposal_id"])
        assert proposal is not None
        llm_resp = state["llm_response"]
        val_res = state["validation_result"]
        risk_res = state["risk_result"]
        applied = state.get("applied_patch")
        assert llm_resp is not None and val_res is not None and risk_res is not None

        ver_num = int(state["next_version_number"])
        unified_diff = applied.unified_diff if applied is not None else ""
        diff_sha = applied.diff_sha256 if applied is not None else _sha256_bytes(b"")
        changed_files = list(applied.changed_files) if applied is not None else []
        changed_lines = applied.changed_lines_count if applied is not None else 0
        patch_bytes = applied.patch_bytes if applied is not None else 0

        uncertainties = list(llm_resp.output.uncertainties)
        if state.get("rag_degraded"):
            uncertainties.append(
                "Additional RAG code context unavailable (Qdrant degraded); "
                "patch generated from base-commit cited files only."
            )

        version_row = PatchVersion(
            proposal_id=proposal.id,
            plan_id=state.get("plan_id"),
            version_number=ver_num,
            base_commit_hash=str(state["base_commit_hash"]),
            provider_name=llm_resp.provider_name,
            model_name=llm_resp.model_name,
            prompt_version=llm_resp.prompt_version or REMEDIATION_PROMPT_VERSION,
            structured_edits=[e.model_dump() for e in llm_resp.output.edits],
            unified_diff=unified_diff,
            diff_sha256=diff_sha,
            changed_files=changed_files,
            changed_lines_count=changed_lines,
            patch_bytes=patch_bytes,
            risk_level=risk_res.risk_level,
            risk_score=risk_res.risk_score,
            risk_assessment=risk_res.to_dict(),
            uncertainties=uncertainties,
            expected_behavior=llm_resp.output.expected_behavior,
            validation_passed=val_res.all_passed,
            prompt_tokens=int(state.get("prompt_tokens", 0)),
            completion_tokens=int(state.get("completion_tokens", 0)),
            total_tokens=int(state.get("total_tokens", 0)),
            estimated_cost_usd=float(state.get("estimated_cost_usd", 0.0)),
            version_sha256=str(state["version_sha256"]),
            created_by=proposal.requested_by,
        )
        db.add(version_row)
        db.flush()

        for art in state.get("packaged_artifacts", []):
            db.add(
                PatchArtifact(
                    proposal_id=proposal.id,
                    patch_version_id=version_row.id,
                    artifact_type=art["artifact_type"],
                    file_path=art["file_path"],
                    operation=art["operation"],
                    content=art["content"],
                    content_bytes=art["content_bytes"],
                    sha256=art["sha256"],
                )
            )

        outcome_map = {o.test_id: o for o in val_res.test_outcomes}
        for td in state.get("regression_tests", []):
            outcome = outcome_map.get(td.test_id)
            code_bytes = td.code.encode("utf-8")
            db.add(
                RegressionTestArtifact(
                    proposal_id=proposal.id,
                    patch_version_id=version_row.id,
                    test_id=td.test_id,
                    hypothesis_id=proposal.hypothesis_id,
                    file_path=td.file_path,
                    framework="pytest",
                    defect_description=td.defect,
                    expected_result=td.expected_result,
                    why_reproduces=td.why_reproduces,
                    code=td.code,
                    fixtures=list(td.fixtures),
                    dependencies=list(td.dependencies),
                    requires_phase6_verification=True,
                    structural_valid=bool(outcome and outcome.valid),
                    validation_issues=list(outcome.issues) if outcome else [],
                    sha256=_sha256_bytes(code_bytes),
                )
            )

        for stage_res in val_res.stages:
            db.add(
                PatchValidationResult(
                    proposal_id=proposal.id,
                    patch_version_id=version_row.id,
                    stage=stage_res.stage,
                    stage_order=stage_res.stage_order,
                    passed=stage_res.passed,
                    blocking=stage_res.blocking,
                    summary=stage_res.summary[:1000],
                    findings=list(stage_res.findings),
                    duration_ms=stage_res.duration_ms,
                )
            )

        proposal.current_version_number = ver_num
        proposal.risk_level = risk_res.risk_level
        proposal.prompt_tokens += int(state.get("prompt_tokens", 0))
        proposal.completion_tokens += int(state.get("completion_tokens", 0))
        proposal.total_tokens += int(state.get("total_tokens", 0))
        proposal.llm_calls += int(state.get("llm_calls", 0))
        proposal.estimated_cost_usd = round(
            proposal.estimated_cost_usd + float(state.get("estimated_cost_usd", 0.0)), 6
        )

        if val_res.all_passed:
            target_status = ProposalStatus.REVIEW_REQUIRED
            reason = (
                f"Version {ver_num} passed all 9 static validation stages (risk={risk_res.risk_level.value}); "
                "awaiting human review before Phase 6 sandbox."
            )
        else:
            target_status = ProposalStatus.REJECTED
            failed_str = ", ".join(s.value for s in val_res.failed_stages)
            reason = f"Version {ver_num} blocked by validation stage(s): {failed_str}"

        transition_proposal_status(
            db,
            proposal,
            target_status,
            actor_type=LifecycleActorType.SYSTEM,
            trigger="validation_complete",
            reason=reason,
            patch_version_id=version_row.id,
            version_number=ver_num,
            clock=deps.clock,
        )
        state["final_status"] = target_status.value
        return (
            {"version_number": ver_num},
            {"patch_version_id": version_row.id, "final_status": target_status.value},
        )

    builder = StateGraph(RemediationGraphState)
    node_funcs = [
        ("load_investigation", _node_load_investigation),
        ("check_eligibility", _node_check_eligibility),
        ("verify_version", _node_verify_version),
        ("retrieve_context", _node_retrieve_context),
        ("build_plan", _node_build_plan),
        ("generate_edits", _node_generate_edits),
        ("extract_tests", _node_extract_tests),
        ("build_diff", _node_build_diff),
        ("validate_patch", _node_validate_patch),
        ("assess_risk", _node_assess_risk),
        ("package_artifacts", _node_package_artifacts),
        ("persist_proposal", _node_persist_proposal),
    ]
    for name, fn in node_funcs:
        builder.add_node(name, _wrap_node(name, fn))

    builder.add_edge(START, "load_investigation")
    for idx in range(len(node_funcs) - 1):
        curr = node_funcs[idx][0]
        nxt = node_funcs[idx + 1][0]
        builder.add_conditional_edges(curr, _route_continue(nxt), {nxt: nxt, END: END})
    builder.add_edge("persist_proposal", END)

    return builder.compile()


def run_remediation_proposal(
    *,
    proposal_id: int,
    session_factory: sessionmaker[Session],
    provider: RemediationProvider | None = None,
    llm_enabled: bool | None = None,
    source_reader: BaseCommitSourceReader | None = None,
    retriever: HybridRetriever | None = None,
    clock: Clock | None = None,
    policy: PolicyConfig | None = None,
    max_graph_steps: int | None = None,
    max_llm_calls: int | None = None,
    wall_clock_timeout_seconds: float | None = None,
    on_before_node: Callable[[str], None] | None = None,
) -> RemediationGraphState:
    """Execute the 12-node Phase 5 remediation LangGraph for one proposal."""
    cfg = get_settings()
    deps = _RuntimeDeps(
        session_factory=session_factory,
        provider=provider,
        llm_enabled=cfg.llm_enabled if llm_enabled is None else llm_enabled,
        source_reader=source_reader or BaseCommitSourceReader(),
        retriever=retriever,
        clock=clock or _UtcClock(),
        policy=policy or PolicyConfig.from_settings(),
        max_graph_steps=max_graph_steps if max_graph_steps is not None else cfg.remediation_max_graph_steps,
        max_llm_calls=max_llm_calls if max_llm_calls is not None else cfg.remediation_max_llm_calls,
        wall_clock_timeout_seconds=(
            wall_clock_timeout_seconds
            if wall_clock_timeout_seconds is not None
            else float(cfg.remediation_wall_clock_timeout_seconds)
        ),
        on_before_node=on_before_node,
    )
    graph = build_remediation_graph(deps)
    initial_state: RemediationGraphState = {
        "proposal_id": int(proposal_id),
        "step_index": 0,
        "started_monotonic": time.monotonic(),
        "halted": False,
    }
    return graph.invoke(initial_state)
