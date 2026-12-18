"""add phase 4 investigation schema

Revision ID: a4f9c2e8b103
Revises: 1813a1f6ffed
Create Date: 2026-12-16 14:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "a4f9c2e8b103"
down_revision: Union[str, Sequence[str], None] = "1813a1f6ffed"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Additive Phase 4 schema: repositories, code chunks, investigations, evidence, audit."""
    op.create_table(
        "repositories",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column(
            "provider",
            sa.Enum(
                "local_git",
                name="repository_provider_type",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="local_git",
            nullable=False,
        ),
        sa.Column("default_branch", sa.String(length=100), server_default="main", nullable=False),
        sa.Column("indexed_commit", sa.String(length=40), nullable=True),
        sa.Column(
            "languages",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "index_status",
            sa.Enum(
                "PENDING",
                "INDEXING",
                "READY",
                "FAILED",
                name="repository_index_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="PENDING",
            nullable=False,
        ),
        sa.Column(
            "path_mappings",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("last_indexed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_class", sa.String(length=255), nullable=True),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "indexed_commit IS NULL OR (length(indexed_commit) >= 7 AND length(indexed_commit) <= 40)",
            name="ck_repositories_indexed_commit_len",
        ),
        sa.CheckConstraint("octet_length(languages::text) <= 8192", name="ck_repositories_languages_bytes"),
        sa.CheckConstraint(
            "octet_length(path_mappings::text) <= 16384",
            name="ck_repositories_path_mappings_bytes",
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_repositories_name"),
    )

    op.create_table(
        "code_chunks",
        sa.Column("chunk_id", sa.String(length=64), nullable=False),
        sa.Column("repository_id", sa.Integer(), nullable=False),
        sa.Column("commit_hash", sa.String(length=40), nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False),
        sa.Column("symbol_name", sa.String(length=255), nullable=True),
        sa.Column(
            "symbol_type",
            sa.Enum(
                "MODULE",
                "CLASS",
                "FUNCTION",
                "METHOD",
                "DOCUMENTATION",
                "OTHER",
                name="code_symbol_type",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="MODULE",
            nullable=False,
        ),
        sa.Column("language", sa.String(length=32), nullable=False),
        sa.Column("start_line", sa.Integer(), nullable=False),
        sa.Column("end_line", sa.Integer(), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("search_vector", postgresql.TSVECTOR(), nullable=True),
        sa.Column("indexed_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("length(chunk_id) = 64", name="ck_code_chunks_id_sha256_len"),
        sa.CheckConstraint(
            "length(commit_hash) >= 7 AND length(commit_hash) <= 40",
            name="ck_code_chunks_commit_len",
        ),
        sa.CheckConstraint("length(content_hash) = 64", name="ck_code_chunks_content_hash_len"),
        sa.CheckConstraint("start_line >= 1 AND end_line >= start_line", name="ck_code_chunks_line_range"),
        sa.CheckConstraint("octet_length(content) <= 65536", name="ck_code_chunks_content_bytes"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("chunk_id"),
    )
    # Supports repository/commit isolation and incremental per-file diffing/deletion.
    op.create_index(
        "ix_code_chunks_repo_commit_path",
        "code_chunks",
        ["repository_id", "commit_hash", "path"],
        unique=False,
    )
    # Supports stack-trace frame symbol lookup within a repository and commit.
    op.create_index(
        "ix_code_chunks_repo_commit_symbol",
        "code_chunks",
        ["repository_id", "commit_hash", "symbol_name"],
        unique=False,
    )
    # Supports hybrid keyword search over path, symbol name, and chunk content (D8).
    op.create_index(
        "ix_code_chunks_search_vector_gin",
        "code_chunks",
        ["search_vector"],
        unique=False,
        postgresql_using="gin",
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION update_code_chunks_search_vector()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            NEW.search_vector :=
                setweight(to_tsvector('simple', coalesce(NEW.path, '')), 'A') ||
                setweight(to_tsvector('simple', coalesce(NEW.symbol_name, '')), 'A') ||
                setweight(to_tsvector('simple', coalesce(NEW.content, '')), 'B');
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_code_chunks_search_vector
        BEFORE INSERT OR UPDATE OF path, symbol_name, content ON code_chunks
        FOR EACH ROW EXECUTE FUNCTION update_code_chunks_search_vector()
        """
    )

    op.create_table(
        "repository_index_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repository_id", sa.Integer(), nullable=False),
        sa.Column("commit_hash", sa.String(length=40), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "QUEUED",
                "RUNNING",
                "COMPLETED",
                "FAILED",
                name="repository_index_run_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="QUEUED",
            nullable=False,
        ),
        sa.Column("files_scanned", sa.Integer(), server_default="0", nullable=False),
        sa.Column("files_indexed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("files_skipped", sa.Integer(), server_default="0", nullable=False),
        sa.Column("files_deleted", sa.Integer(), server_default="0", nullable=False),
        sa.Column("chunks_upserted", sa.Integer(), server_default="0", nullable=False),
        sa.Column("chunks_deleted", sa.Integer(), server_default="0", nullable=False),
        sa.Column("error_class", sa.String(length=255), nullable=True),
        sa.Column("triggered_by", sa.Integer(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "length(commit_hash) >= 7 AND length(commit_hash) <= 40",
            name="ck_repo_index_runs_commit_len",
        ),
        sa.CheckConstraint(
            "files_scanned >= 0 AND files_indexed >= 0 AND files_skipped >= 0 "
            "AND files_deleted >= 0 AND chunks_upserted >= 0 AND chunks_deleted >= 0",
            name="ck_repo_index_runs_nonnegative_counts",
        ),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["triggered_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # Supports latest index-run status queries per repository.
    op.create_index(
        "ix_repo_index_runs_repo_created",
        "repository_index_runs",
        ["repository_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "investigations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("repository_id", sa.Integer(), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "QUEUED",
                "RUNNING",
                "COMPLETED",
                "FAILED",
                "CANCELLED",
                name="investigation_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="QUEUED",
            nullable=False,
        ),
        sa.Column("completed_without_llm", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("cancel_requested", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("trigger_reason", sa.String(length=64), server_default="manual", nullable=False),
        sa.Column("triggered_by", sa.Integer(), nullable=True),
        sa.Column("evidence_snapshot_hash", sa.String(length=64), nullable=True),
        sa.Column("provider_name", sa.String(length=64), nullable=True),
        sa.Column("model_name", sa.String(length=128), nullable=True),
        sa.Column("prompt_version", sa.String(length=64), nullable=True),
        sa.Column("graph_version", sa.String(length=64), server_default="v1", nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("completion_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("total_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("llm_calls", sa.Integer(), server_default="0", nullable=False),
        sa.Column("graph_steps", sa.Integer(), server_default="0", nullable=False),
        sa.Column("estimated_cost_usd", sa.Float(), server_default="0", nullable=False),
        sa.Column(
            "confidence",
            sa.Enum(
                "HIGH",
                "MEDIUM",
                "LOW",
                "INSUFFICIENT",
                name="investigation_confidence",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=True,
        ),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column(
            "report",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("error_class", sa.String(length=255), nullable=True),
        sa.Column("is_test", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "prompt_tokens >= 0 AND completion_tokens >= 0 AND total_tokens >= 0 "
            "AND llm_calls >= 0 AND graph_steps >= 0 AND estimated_cost_usd >= 0",
            name="ck_investigations_nonnegative_usage",
        ),
        sa.CheckConstraint(
            "evidence_snapshot_hash IS NULL OR length(evidence_snapshot_hash) = 64",
            name="ck_investigations_snapshot_hash_len",
        ),
        sa.CheckConstraint(
            "summary IS NULL OR octet_length(summary) <= 8192",
            name="ck_investigations_summary_bytes",
        ),
        sa.CheckConstraint("octet_length(report::text) <= 65536", name="ck_investigations_report_bytes"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["triggered_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # D10: Enforces at most one active (QUEUED or RUNNING) investigation per incident.
    op.create_index(
        "uq_investigations_active_incident",
        "investigations",
        ["incident_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('QUEUED', 'RUNNING')"),
    )
    # Supports listing investigations for a specific incident by recency.
    op.create_index(
        "ix_investigations_incident_created",
        "investigations",
        ["incident_id", "created_at"],
        unique=False,
    )
    # Supports paginated listing filtered by status ordered by recency.
    op.create_index(
        "ix_investigations_status_created",
        "investigations",
        ["status", "created_at"],
        unique=False,
    )
    # D13: Supports per-user daily investigation cap lookup.
    op.create_index(
        "ix_investigations_triggered_by_created",
        "investigations",
        ["triggered_by", "created_at"],
        unique=False,
    )

    op.create_table(
        "investigation_hypotheses",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("investigation_id", sa.Integer(), nullable=False),
        sa.Column("rank", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column(
            "confidence",
            sa.Enum(
                "HIGH",
                "MEDIUM",
                "LOW",
                "INSUFFICIENT",
                name="investigation_hypothesis_confidence",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column(
            "confidence_breakdown",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("model_self_certainty", sa.String(length=32), nullable=True),
        sa.Column(
            "supporting_evidence_ids",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "contradicting_evidence_ids",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "code_references",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "commit_hashes",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "recommended_actions",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "recommended_tests",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("rank >= 1", name="ck_investigation_hypotheses_rank_pos"),
        sa.CheckConstraint(
            "confidence_score >= 0 AND confidence_score <= 1",
            name="ck_investigation_hypotheses_score_bounds",
        ),
        sa.CheckConstraint(
            "octet_length(confidence_breakdown::text) <= 16384",
            name="ck_investigation_hypotheses_breakdown_bytes",
        ),
        sa.CheckConstraint(
            "octet_length(supporting_evidence_ids::text) <= 16384",
            name="ck_investigation_hypotheses_supporting_bytes",
        ),
        sa.CheckConstraint(
            "octet_length(contradicting_evidence_ids::text) <= 16384",
            name="ck_investigation_hypotheses_contradicting_bytes",
        ),
        sa.CheckConstraint(
            "octet_length(code_references::text) <= 32768",
            name="ck_investigation_hypotheses_code_refs_bytes",
        ),
        sa.CheckConstraint(
            "octet_length(commit_hashes::text) <= 8192",
            name="ck_investigation_hypotheses_commits_bytes",
        ),
        sa.CheckConstraint(
            "octet_length(recommended_actions::text) <= 16384",
            name="ck_investigation_hypotheses_actions_bytes",
        ),
        sa.CheckConstraint(
            "octet_length(recommended_tests::text) <= 16384",
            name="ck_investigation_hypotheses_tests_bytes",
        ),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # Supports ordered retrieval of ranked hypotheses for an investigation.
    op.create_index(
        "ix_investigation_hypotheses_inv_rank",
        "investigation_hypotheses",
        ["investigation_id", "rank"],
        unique=False,
    )

    op.create_table(
        "investigation_evidence",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("investigation_id", sa.Integer(), nullable=False),
        sa.Column("evidence_id", sa.String(length=64), nullable=False),
        sa.Column(
            "evidence_type",
            sa.Enum(
                "LOG",
                "TRACE",
                "METRIC",
                "SOURCE_CODE",
                "STACK_TRACE",
                "GIT_COMMIT",
                "GIT_DIFF",
                "SERVICE_DEPENDENCY",
                "DOCUMENTATION",
                name="investigation_evidence_type",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("source_reference", sa.String(length=512), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("repository_id", sa.Integer(), nullable=True),
        sa.Column("file_path", sa.String(length=512), nullable=True),
        sa.Column("start_line", sa.Integer(), nullable=True),
        sa.Column("end_line", sa.Integer(), nullable=True),
        sa.Column("relevance_score", sa.Float(), server_default="0", nullable=False),
        sa.Column("provenance_hash", sa.String(length=64), nullable=False),
        sa.Column("explanation", sa.String(length=1000), nullable=False),
        sa.Column(
            "metadata",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "start_line IS NULL OR start_line >= 1",
            name="ck_investigation_evidence_start_line",
        ),
        sa.CheckConstraint(
            "end_line IS NULL OR (start_line IS NOT NULL AND end_line >= start_line)",
            name="ck_investigation_evidence_line_range",
        ),
        sa.CheckConstraint(
            "relevance_score >= 0 AND relevance_score <= 1",
            name="ck_investigation_evidence_relevance_bounds",
        ),
        sa.CheckConstraint("length(provenance_hash) = 64", name="ck_investigation_evidence_provenance_len"),
        sa.CheckConstraint(
            "octet_length(metadata::text) <= 16384",
            name="ck_investigation_evidence_metadata_bytes",
        ),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "investigation_id",
            "evidence_id",
            name="uq_investigation_evidence_inv_evid",
        ),
    )
    # Supports filtering evidence records by investigation and evidence type.
    op.create_index(
        "ix_investigation_evidence_inv_type",
        "investigation_evidence",
        ["investigation_id", "evidence_type"],
        unique=False,
    )

    op.create_table(
        "investigation_feedback",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("investigation_id", sa.Integer(), nullable=False),
        sa.Column("hypothesis_id", sa.Integer(), nullable=True),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column(
            "feedback_type",
            sa.Enum(
                "USEFUL",
                "INCORRECT",
                "NEEDS_MORE_INVESTIGATION",
                "CONFIRM_ROOT_CAUSE",
                name="investigation_feedback_type",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("comment", sa.String(length=2000), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["hypothesis_id"], ["investigation_hypotheses.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # Supports chronological feedback listing per investigation.
    op.create_index(
        "ix_investigation_feedback_inv_created",
        "investigation_feedback",
        ["investigation_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "investigation_tool_audit",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("investigation_id", sa.Integer(), nullable=False),
        sa.Column("node_name", sa.String(length=100), nullable=False),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("input_bytes", sa.Integer(), nullable=False),
        sa.Column("output_bytes", sa.Integer(), nullable=False),
        sa.Column("input_sha256", sa.String(length=64), nullable=False),
        sa.Column("output_sha256", sa.String(length=64), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("error_class", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "step_index >= 0 AND input_bytes >= 0 AND output_bytes >= 0 AND duration_ms >= 0",
            name="ck_investigation_tool_audit_nonnegative",
        ),
        sa.CheckConstraint(
            "length(input_sha256) = 64 AND length(output_sha256) = 64",
            name="ck_investigation_tool_audit_sha256_len",
        ),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # Supports ordered per-node audit trail retrieval for an investigation.
    op.create_index(
        "ix_investigation_tool_audit_inv_step",
        "investigation_tool_audit",
        ["investigation_id", "step_index"],
        unique=False,
    )
    # Append-only immutability triggers matching incident_history (Phase 3).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION reject_investigation_tool_audit_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'investigation_tool_audit is append-only'
                USING ERRCODE = '55000';
            RETURN NULL;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_investigation_tool_audit_append_only
        BEFORE UPDATE OR DELETE ON investigation_tool_audit
        FOR EACH ROW EXECUTE FUNCTION reject_investigation_tool_audit_mutation()
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_investigation_tool_audit_reject_truncate
        BEFORE TRUNCATE ON investigation_tool_audit
        FOR EACH STATEMENT EXECUTE FUNCTION reject_investigation_tool_audit_mutation()
        """
    )


def downgrade() -> None:
    """Drop Phase 4 investigation schema objects cleanly without touching Phase 1-3 tables."""
    op.execute("DROP TRIGGER IF EXISTS trg_investigation_tool_audit_reject_truncate ON investigation_tool_audit")
    op.execute("DROP TRIGGER IF EXISTS trg_investigation_tool_audit_append_only ON investigation_tool_audit")
    op.execute("DROP FUNCTION IF EXISTS reject_investigation_tool_audit_mutation()")
    op.drop_index("ix_investigation_tool_audit_inv_step", table_name="investigation_tool_audit")
    op.drop_table("investigation_tool_audit")

    op.drop_index("ix_investigation_feedback_inv_created", table_name="investigation_feedback")
    op.drop_table("investigation_feedback")

    op.drop_index("ix_investigation_evidence_inv_type", table_name="investigation_evidence")
    op.drop_table("investigation_evidence")

    op.drop_index("ix_investigation_hypotheses_inv_rank", table_name="investigation_hypotheses")
    op.drop_table("investigation_hypotheses")

    op.drop_index("ix_investigations_triggered_by_created", table_name="investigations")
    op.drop_index("ix_investigations_status_created", table_name="investigations")
    op.drop_index("ix_investigations_incident_created", table_name="investigations")
    op.drop_index(
        "uq_investigations_active_incident",
        table_name="investigations",
        postgresql_where=sa.text("status IN ('QUEUED', 'RUNNING')"),
    )
    op.drop_table("investigations")

    op.drop_index("ix_repo_index_runs_repo_created", table_name="repository_index_runs")
    op.drop_table("repository_index_runs")

    op.execute("DROP TRIGGER IF EXISTS trg_code_chunks_search_vector ON code_chunks")
    op.execute("DROP FUNCTION IF EXISTS update_code_chunks_search_vector()")
    op.drop_index("ix_code_chunks_search_vector_gin", table_name="code_chunks", postgresql_using="gin")
    op.drop_index("ix_code_chunks_repo_commit_symbol", table_name="code_chunks")
    op.drop_index("ix_code_chunks_repo_commit_path", table_name="code_chunks")
    op.drop_table("code_chunks")

    op.drop_table("repositories")
