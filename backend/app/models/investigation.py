"""Phase 4 AI Investigation Engine persistence models.

All JSONB byte-cap checks and TSVECTOR/GIN definitions are PostgreSQL-specific
so the in-memory SQLite unit test schema remains portable. Runtime schemas also
enforce the same byte caps and invariants.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum as SAEnum,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, TSVECTOR
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base

JSON_TYPE = JSON().with_variant(JSONB(astext_type=Text()), "postgresql")
TSVECTOR_TYPE = Text().with_variant(TSVECTOR(), "postgresql")

MAX_SMALL_JSON_BYTES = 8_192
MAX_MEDIUM_JSON_BYTES = 16_384
MAX_LARGE_JSON_BYTES = 32_768
MAX_REPORT_JSON_BYTES = 65_536
MAX_SUMMARY_BYTES = 8_192
MAX_CHUNK_CONTENT_BYTES = 65_536


class RepositoryProviderType(str, Enum):
    LOCAL_GIT = "local_git"


class RepositoryIndexStatus(str, Enum):
    PENDING = "PENDING"
    INDEXING = "INDEXING"
    READY = "READY"
    FAILED = "FAILED"


class IndexRunStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class CodeSymbolType(str, Enum):
    MODULE = "MODULE"
    CLASS = "CLASS"
    FUNCTION = "FUNCTION"
    METHOD = "METHOD"
    DOCUMENTATION = "DOCUMENTATION"
    OTHER = "OTHER"


class InvestigationStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class InvestigationConfidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INSUFFICIENT = "INSUFFICIENT"


class InvestigationEvidenceType(str, Enum):
    LOG = "LOG"
    TRACE = "TRACE"
    METRIC = "METRIC"
    SOURCE_CODE = "SOURCE_CODE"
    STACK_TRACE = "STACK_TRACE"
    GIT_COMMIT = "GIT_COMMIT"
    GIT_DIFF = "GIT_DIFF"
    SERVICE_DEPENDENCY = "SERVICE_DEPENDENCY"
    DOCUMENTATION = "DOCUMENTATION"


class InvestigationFeedbackType(str, Enum):
    USEFUL = "USEFUL"
    INCORRECT = "INCORRECT"
    NEEDS_MORE_INVESTIGATION = "NEEDS_MORE_INVESTIGATION"
    CONFIRM_ROOT_CAUSE = "CONFIRM_ROOT_CAUSE"


def _enum_type(enum_class: type[Enum], *, name: str) -> SAEnum:
    return SAEnum(
        enum_class,
        name=name,
        native_enum=False,
        create_constraint=True,
        values_callable=lambda members: [member.value for member in members],
    )


def _json_size_check(column_name: str, max_bytes: int, *, name: str) -> CheckConstraint:
    return CheckConstraint(
        f"octet_length({column_name}::text) <= {max_bytes}",
        name=name,
    ).ddl_if(dialect="postgresql")


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (
        UniqueConstraint("name", name="uq_repositories_name"),
        CheckConstraint(
            "indexed_commit IS NULL OR (length(indexed_commit) >= 7 AND length(indexed_commit) <= 40)",
            name="ck_repositories_indexed_commit_len",
        ),
        _json_size_check("languages", MAX_SMALL_JSON_BYTES, name="ck_repositories_languages_bytes"),
        _json_size_check("path_mappings", MAX_MEDIUM_JSON_BYTES, name="ck_repositories_path_mappings_bytes"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    provider: Mapped[RepositoryProviderType] = mapped_column(
        _enum_type(RepositoryProviderType, name="repository_provider_type"),
        nullable=False,
        default=RepositoryProviderType.LOCAL_GIT,
        server_default=RepositoryProviderType.LOCAL_GIT.value,
    )
    default_branch: Mapped[str] = mapped_column(
        String(100), nullable=False, default="main", server_default="main"
    )
    indexed_commit: Mapped[str | None] = mapped_column(String(40), nullable=True)
    languages: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    index_status: Mapped[RepositoryIndexStatus] = mapped_column(
        _enum_type(RepositoryIndexStatus, name="repository_index_status"),
        nullable=False,
        default=RepositoryIndexStatus.PENDING,
        server_default=RepositoryIndexStatus.PENDING.value,
    )
    path_mappings: Mapped[dict[str, str]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    last_indexed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_class: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class CodeChunk(Base):
    __tablename__ = "code_chunks"
    __table_args__ = (
        CheckConstraint("length(chunk_id) = 64", name="ck_code_chunks_id_sha256_len"),
        CheckConstraint(
            "length(commit_hash) >= 7 AND length(commit_hash) <= 40",
            name="ck_code_chunks_commit_len",
        ),
        CheckConstraint("length(content_hash) = 64", name="ck_code_chunks_content_hash_len"),
        CheckConstraint("start_line >= 1 AND end_line >= start_line", name="ck_code_chunks_line_range"),
        CheckConstraint(
            f"octet_length(content) <= {MAX_CHUNK_CONTENT_BYTES}",
            name="ck_code_chunks_content_bytes",
        ).ddl_if(dialect="postgresql"),
        # Supports repository + commit isolation and incremental per-file indexing/deletion.
        Index("ix_code_chunks_repo_commit_path", "repository_id", "commit_hash", "path"),
        # Supports stack-trace frame symbol lookup scoped to a repository and commit.
        Index("ix_code_chunks_repo_commit_symbol", "repository_id", "commit_hash", "symbol_name"),
        # Full-text keyword search over indexed code chunks (PostgreSQL GIN).
        Index(
            "ix_code_chunks_search_vector_gin",
            "search_vector",
            postgresql_using="gin",
        ),
    )

    chunk_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="RESTRICT"), nullable=False
    )
    commit_hash: Mapped[str] = mapped_column(String(40), nullable=False)
    path: Mapped[str] = mapped_column(String(512), nullable=False)
    symbol_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    symbol_type: Mapped[CodeSymbolType] = mapped_column(
        _enum_type(CodeSymbolType, name="code_symbol_type"),
        nullable=False,
        default=CodeSymbolType.MODULE,
        server_default=CodeSymbolType.MODULE.value,
    )
    language: Mapped[str] = mapped_column(String(32), nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    search_vector: Mapped[str | None] = mapped_column(TSVECTOR_TYPE, nullable=True)
    indexed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RepositoryIndexRun(Base):
    __tablename__ = "repository_index_runs"
    __table_args__ = (
        CheckConstraint(
            "length(commit_hash) >= 7 AND length(commit_hash) <= 40",
            name="ck_repo_index_runs_commit_len",
        ),
        CheckConstraint(
            "files_scanned >= 0 AND files_indexed >= 0 AND files_skipped >= 0 "
            "AND files_deleted >= 0 AND chunks_upserted >= 0 AND chunks_deleted >= 0",
            name="ck_repo_index_runs_nonnegative_counts",
        ),
        # Supports fetching latest index run status for a repository.
        Index("ix_repo_index_runs_repo_created", "repository_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="RESTRICT"), nullable=False
    )
    commit_hash: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[IndexRunStatus] = mapped_column(
        _enum_type(IndexRunStatus, name="repository_index_run_status"),
        nullable=False,
        default=IndexRunStatus.QUEUED,
        server_default=IndexRunStatus.QUEUED.value,
    )
    files_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    files_indexed: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    files_skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    files_deleted: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    chunks_upserted: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    chunks_deleted: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    error_class: Mapped[str | None] = mapped_column(String(255), nullable=True)
    triggered_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint(
            "prompt_tokens >= 0 AND completion_tokens >= 0 AND total_tokens >= 0 "
            "AND llm_calls >= 0 AND graph_steps >= 0 AND estimated_cost_usd >= 0",
            name="ck_investigations_nonnegative_usage",
        ),
        CheckConstraint(
            "evidence_snapshot_hash IS NULL OR length(evidence_snapshot_hash) = 64",
            name="ck_investigations_snapshot_hash_len",
        ),
        CheckConstraint(
            f"summary IS NULL OR octet_length(summary) <= {MAX_SUMMARY_BYTES}",
            name="ck_investigations_summary_bytes",
        ).ddl_if(dialect="postgresql"),
        _json_size_check("report", MAX_REPORT_JSON_BYTES, name="ck_investigations_report_bytes"),
        # D10: Database-enforced invariant of at most one active investigation per incident.
        Index(
            "uq_investigations_active_incident",
            "incident_id",
            unique=True,
            postgresql_where=text("status IN ('QUEUED', 'RUNNING')"),
            sqlite_where=text("status IN ('QUEUED', 'RUNNING')"),
        ),
        # List investigations for an incident ordered by recency.
        Index("ix_investigations_incident_created", "incident_id", "created_at"),
        # Filter investigations by status ordered by recency.
        Index("ix_investigations_status_created", "status", "created_at"),
        # D13: Enforce per-user daily investigation cap efficiently.
        Index("ix_investigations_triggered_by_created", "triggered_by", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False
    )
    repository_id: Mapped[int | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="RESTRICT"), nullable=True
    )
    status: Mapped[InvestigationStatus] = mapped_column(
        _enum_type(InvestigationStatus, name="investigation_status"),
        nullable=False,
        default=InvestigationStatus.QUEUED,
        server_default=InvestigationStatus.QUEUED.value,
    )
    completed_without_llm: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    trigger_reason: Mapped[str] = mapped_column(
        String(64), nullable=False, default="manual", server_default="manual"
    )
    triggered_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    evidence_snapshot_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    provider_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    prompt_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    graph_version: Mapped[str] = mapped_column(
        String(64), nullable=False, default="v1", server_default="v1"
    )
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    total_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    llm_calls: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    graph_steps: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    estimated_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    confidence: Mapped[InvestigationConfidence | None] = mapped_column(
        _enum_type(InvestigationConfidence, name="investigation_confidence"),
        nullable=True,
    )
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    report: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    error_class: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_test: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class InvestigationHypothesis(Base):
    __tablename__ = "investigation_hypotheses"
    __table_args__ = (
        CheckConstraint("rank >= 1", name="ck_investigation_hypotheses_rank_pos"),
        CheckConstraint(
            "confidence_score >= 0 AND confidence_score <= 1",
            name="ck_investigation_hypotheses_score_bounds",
        ),
        _json_size_check(
            "confidence_breakdown",
            MAX_MEDIUM_JSON_BYTES,
            name="ck_investigation_hypotheses_breakdown_bytes",
        ),
        _json_size_check(
            "supporting_evidence_ids",
            MAX_MEDIUM_JSON_BYTES,
            name="ck_investigation_hypotheses_supporting_bytes",
        ),
        _json_size_check(
            "contradicting_evidence_ids",
            MAX_MEDIUM_JSON_BYTES,
            name="ck_investigation_hypotheses_contradicting_bytes",
        ),
        _json_size_check(
            "code_references",
            MAX_LARGE_JSON_BYTES,
            name="ck_investigation_hypotheses_code_refs_bytes",
        ),
        _json_size_check(
            "commit_hashes",
            MAX_SMALL_JSON_BYTES,
            name="ck_investigation_hypotheses_commits_bytes",
        ),
        _json_size_check(
            "recommended_actions",
            MAX_MEDIUM_JSON_BYTES,
            name="ck_investigation_hypotheses_actions_bytes",
        ),
        _json_size_check(
            "recommended_tests",
            MAX_MEDIUM_JSON_BYTES,
            name="ck_investigation_hypotheses_tests_bytes",
        ),
        # Ordered retrieval of ranked hypotheses for an investigation.
        Index("ix_investigation_hypotheses_inv_rank", "investigation_id", "rank"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    rank: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[InvestigationConfidence] = mapped_column(
        _enum_type(InvestigationConfidence, name="investigation_hypothesis_confidence"),
        nullable=False,
    )
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_breakdown: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    model_self_certainty: Mapped[str | None] = mapped_column(String(32), nullable=True)
    supporting_evidence_ids: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    contradicting_evidence_ids: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    code_references: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    commit_hashes: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    recommended_actions: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    recommended_tests: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class InvestigationEvidence(Base):
    __tablename__ = "investigation_evidence"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "evidence_id",
            name="uq_investigation_evidence_inv_evid",
        ),
        CheckConstraint(
            "start_line IS NULL OR start_line >= 1",
            name="ck_investigation_evidence_start_line",
        ),
        CheckConstraint(
            "end_line IS NULL OR (start_line IS NOT NULL AND end_line >= start_line)",
            name="ck_investigation_evidence_line_range",
        ),
        CheckConstraint(
            "relevance_score >= 0 AND relevance_score <= 1",
            name="ck_investigation_evidence_relevance_bounds",
        ),
        CheckConstraint(
            "length(provenance_hash) = 64",
            name="ck_investigation_evidence_provenance_len",
        ),
        _json_size_check(
            "metadata",
            MAX_MEDIUM_JSON_BYTES,
            name="ck_investigation_evidence_metadata_bytes",
        ),
        # Filter evidence items by investigation and evidence type.
        Index("ix_investigation_evidence_inv_type", "investigation_id", "evidence_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_type: Mapped[InvestigationEvidenceType] = mapped_column(
        _enum_type(InvestigationEvidenceType, name="investigation_evidence_type"),
        nullable=False,
    )
    source_reference: Mapped[str] = mapped_column(String(512), nullable=False)
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    repository_id: Mapped[int | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="RESTRICT"), nullable=True
    )
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    relevance_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    provenance_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    explanation: Mapped[str] = mapped_column(String(1000), nullable=False)
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata",
        JSON_TYPE,
        nullable=False,
        default=dict,
        server_default=text("'{}'"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class InvestigationFeedback(Base):
    __tablename__ = "investigation_feedback"
    __table_args__ = (
        # Chronological feedback lookup per investigation.
        Index("ix_investigation_feedback_inv_created", "investigation_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    hypothesis_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigation_hypotheses.id", ondelete="RESTRICT"), nullable=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    feedback_type: Mapped[InvestigationFeedbackType] = mapped_column(
        _enum_type(InvestigationFeedbackType, name="investigation_feedback_type"),
        nullable=False,
    )
    comment: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class InvestigationToolAudit(Base):
    __tablename__ = "investigation_tool_audit"
    __table_args__ = (
        CheckConstraint(
            "step_index >= 0 AND input_bytes >= 0 AND output_bytes >= 0 AND duration_ms >= 0",
            name="ck_investigation_tool_audit_nonnegative",
        ),
        CheckConstraint(
            "length(input_sha256) = 64 AND length(output_sha256) = 64",
            name="ck_investigation_tool_audit_sha256_len",
        ),
        # Ordered audit trail lookup per investigation.
        Index("ix_investigation_tool_audit_inv_step", "investigation_id", "step_index"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    node_name: Mapped[str] = mapped_column(String(100), nullable=False)
    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    input_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    output_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    input_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    output_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    error_class: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
