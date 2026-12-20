"""add phase 5 remediation schema

Revision ID: b7e3d1f4c902
Revises: a4f9c2e8b103
Create Date: 2026-12-19 11:15:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "b7e3d1f4c902"
down_revision: Union[str, Sequence[str], None] = "a4f9c2e8b103"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_APPEND_ONLY_TABLES: tuple[str, ...] = (
    "patch_versions",
    "patch_artifacts",
    "regression_test_artifacts",
    "patch_validation_results",
    "proposal_lifecycle_history",
    "proposal_reviews",
    "remediation_tool_audit",
)


def upgrade() -> None:
    """Additive Phase 5 schema: remediation proposals, plans, versions, artifacts, validation, reviews, audit."""
    op.create_table(
        "remediation_proposals",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("investigation_id", sa.Integer(), nullable=False),
        sa.Column("hypothesis_id", sa.Integer(), nullable=True),
        sa.Column("repository_id", sa.Integer(), nullable=True),
        sa.Column("base_commit_hash", sa.String(length=40), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "REQUESTED",
                "ELIGIBILITY_CHECK",
                "PLANNING",
                "GENERATING",
                "TEST_GENERATING",
                "VALIDATING",
                "REVIEW_REQUIRED",
                "VALIDATED_FOR_SANDBOX",
                "REJECTED",
                "FAILED",
                "CANCELLED",
                "SUPERSEDED",
                name="remediation_proposal_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="REQUESTED",
            nullable=False,
        ),
        sa.Column(
            "eligibility_status",
            sa.Enum(
                "ELIGIBLE",
                "NEEDS_MORE_EVIDENCE",
                "REPOSITORY_VERSION_MISMATCH",
                "INSUFFICIENT_CONFIDENCE",
                "SECURITY_RESTRICTED",
                "INVESTIGATION_INCOMPLETE",
                "REJECTED",
                name="remediation_eligibility_status",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=True,
        ),
        sa.Column("eligibility_reason", sa.String(length=1000), nullable=True),
        sa.Column("security_override_by", sa.Integer(), nullable=True),
        sa.Column("security_override_reason", sa.String(length=1000), nullable=True),
        sa.Column("current_version_number", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "risk_level",
            sa.Enum(
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL",
                name="remediation_risk_level",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=True,
        ),
        sa.Column("cancel_requested", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("requested_by", sa.Integer(), nullable=False),
        sa.Column("is_test", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("error_class", sa.String(length=255), nullable=True),
        sa.Column("error_message", sa.String(length=1000), nullable=True),
        sa.Column("graph_version", sa.String(length=64), server_default="phase5-graph-v1", nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("completion_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("total_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("llm_calls", sa.Integer(), server_default="0", nullable=False),
        sa.Column("graph_steps", sa.Integer(), server_default="0", nullable=False),
        sa.Column("estimated_cost_usd", sa.Float(), server_default="0", nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "base_commit_hash IS NULL OR (length(base_commit_hash) >= 7 AND length(base_commit_hash) <= 40)",
            name="ck_remediation_proposals_commit_len",
        ),
        sa.CheckConstraint(
            "current_version_number >= 0 AND prompt_tokens >= 0 AND completion_tokens >= 0 "
            "AND total_tokens >= 0 AND llm_calls >= 0 AND graph_steps >= 0 AND estimated_cost_usd >= 0",
            name="ck_remediation_proposals_nonnegative_usage",
        ),
        sa.ForeignKeyConstraint(["hypothesis_id"], ["investigation_hypotheses.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["security_override_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # D8: Enforces at most one active proposal per (incident, hypothesis, base commit),
    # including when hypothesis_id or base_commit_hash is NULL.
    op.create_index(
        "uq_remediation_proposals_active_scope",
        "remediation_proposals",
        ["incident_id", "hypothesis_id", "base_commit_hash"],
        unique=True,
        postgresql_nulls_not_distinct=True,
        postgresql_where=sa.text(
            "status IN ('REQUESTED', 'ELIGIBILITY_CHECK', 'PLANNING', "
            "'GENERATING', 'TEST_GENERATING', 'VALIDATING', 'REVIEW_REQUIRED')"
        ),
    )
    # Supports listing proposals for an incident ordered by recency.
    op.create_index(
        "ix_remediation_proposals_incident_created",
        "remediation_proposals",
        ["incident_id", "created_at"],
        unique=False,
    )
    # Supports looking up proposals derived from a specific Phase 4 investigation.
    op.create_index(
        "ix_remediation_proposals_investigation_created",
        "remediation_proposals",
        ["investigation_id", "created_at"],
        unique=False,
    )
    # Supports paginated listing filtered by lifecycle status.
    op.create_index(
        "ix_remediation_proposals_status_created",
        "remediation_proposals",
        ["status", "created_at"],
        unique=False,
    )
    # D10: Supports per-user daily generation cap enforcement.
    op.create_index(
        "ix_remediation_proposals_requested_by_created",
        "remediation_proposals",
        ["requested_by", "created_at"],
        unique=False,
    )

    op.create_table(
        "remediation_plans",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("base_commit_hash", sa.String(length=40), nullable=False),
        sa.Column("summary", sa.String(length=2000), nullable=False),
        sa.Column(
            "allowed_files",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "target_symbols",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "file_justifications",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "out_of_scope",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("expected_behavior", sa.String(length=4000), nullable=False),
        sa.Column(
            "side_effects",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "security_considerations",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "test_requirements",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("plan_sha256", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("version_number >= 1", name="ck_remediation_plans_version_pos"),
        sa.CheckConstraint(
            "length(base_commit_hash) >= 7 AND length(base_commit_hash) <= 40",
            name="ck_remediation_plans_commit_len",
        ),
        sa.CheckConstraint("length(plan_sha256) = 64", name="ck_remediation_plans_sha256_len"),
        sa.CheckConstraint("octet_length(allowed_files::text) <= 16384", name="ck_remediation_plans_files_bytes"),
        sa.CheckConstraint("octet_length(target_symbols::text) <= 16384", name="ck_remediation_plans_symbols_bytes"),
        sa.CheckConstraint(
            "octet_length(file_justifications::text) <= 32768", name="ck_remediation_plans_justif_bytes"
        ),
        sa.CheckConstraint("octet_length(out_of_scope::text) <= 16384", name="ck_remediation_plans_oos_bytes"),
        sa.CheckConstraint("octet_length(side_effects::text) <= 16384", name="ck_remediation_plans_side_fx_bytes"),
        sa.CheckConstraint(
            "octet_length(security_considerations::text) <= 16384", name="ck_remediation_plans_sec_bytes"
        ),
        sa.CheckConstraint(
            "octet_length(test_requirements::text) <= 16384", name="ck_remediation_plans_tests_bytes"
        ),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("proposal_id", "version_number", name="uq_remediation_plans_proposal_version"),
    )

    op.create_table(
        "patch_versions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("plan_id", sa.Integer(), nullable=True),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("base_commit_hash", sa.String(length=40), nullable=False),
        sa.Column("provider_name", sa.String(length=64), nullable=False),
        sa.Column("model_name", sa.String(length=128), nullable=True),
        sa.Column("prompt_version", sa.String(length=64), nullable=False),
        sa.Column(
            "structured_edits",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("unified_diff", sa.Text(), nullable=False),
        sa.Column("diff_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "changed_files",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("changed_lines_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("patch_bytes", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "risk_level",
            sa.Enum(
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL",
                name="patch_version_risk_level",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("risk_score", sa.Float(), server_default="0", nullable=False),
        sa.Column(
            "risk_assessment",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "uncertainties",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("expected_behavior", sa.String(length=4000), nullable=False),
        sa.Column("validation_passed", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("completion_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("total_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("estimated_cost_usd", sa.Float(), server_default="0", nullable=False),
        sa.Column("version_sha256", sa.String(length=64), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("version_number >= 1", name="ck_patch_versions_version_pos"),
        sa.CheckConstraint(
            "length(base_commit_hash) >= 7 AND length(base_commit_hash) <= 40",
            name="ck_patch_versions_commit_len",
        ),
        sa.CheckConstraint(
            "length(diff_sha256) = 64 AND length(version_sha256) = 64",
            name="ck_patch_versions_sha256_len",
        ),
        sa.CheckConstraint(
            "changed_lines_count >= 0 AND patch_bytes >= 0 AND risk_score >= 0 AND risk_score <= 1 "
            "AND prompt_tokens >= 0 AND completion_tokens >= 0 AND total_tokens >= 0 AND estimated_cost_usd >= 0",
            name="ck_patch_versions_nonnegative",
        ),
        sa.CheckConstraint("octet_length(unified_diff) <= 131072", name="ck_patch_versions_diff_bytes"),
        sa.CheckConstraint("octet_length(structured_edits::text) <= 65536", name="ck_patch_versions_edits_bytes"),
        sa.CheckConstraint("octet_length(changed_files::text) <= 16384", name="ck_patch_versions_files_bytes"),
        sa.CheckConstraint("octet_length(risk_assessment::text) <= 32768", name="ck_patch_versions_risk_bytes"),
        sa.CheckConstraint("octet_length(uncertainties::text) <= 16384", name="ck_patch_versions_uncert_bytes"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["plan_id"], ["remediation_plans.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("proposal_id", "version_number", name="uq_patch_versions_proposal_version"),
    )

    op.create_table(
        "patch_artifacts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=False),
        sa.Column(
            "artifact_type",
            sa.Enum(
                "UNIFIED_DIFF",
                "PATCHED_FILE",
                "HANDOFF_MANIFEST",
                name="patch_artifact_type",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("file_path", sa.String(length=512), nullable=False),
        sa.Column("operation", sa.String(length=16), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("content_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "operation IN ('modify', 'add', 'diff', 'manifest')",
            name="ck_patch_artifacts_operation",
        ),
        sa.CheckConstraint("content_bytes >= 0", name="ck_patch_artifacts_bytes_nonneg"),
        sa.CheckConstraint("length(sha256) = 64", name="ck_patch_artifacts_sha256_len"),
        sa.CheckConstraint("octet_length(content) <= 262144", name="ck_patch_artifacts_content_bytes"),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # Supports retrieving artifacts for a specific patch version filtered by type.
    op.create_index(
        "ix_patch_artifacts_version_type",
        "patch_artifacts",
        ["patch_version_id", "artifact_type"],
        unique=False,
    )
    # Supports chronological listing of all artifacts across a proposal.
    op.create_index(
        "ix_patch_artifacts_proposal_created",
        "patch_artifacts",
        ["proposal_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "regression_test_artifacts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=False),
        sa.Column("test_id", sa.String(length=64), nullable=False),
        sa.Column("hypothesis_id", sa.Integer(), nullable=True),
        sa.Column("file_path", sa.String(length=512), nullable=False),
        sa.Column("framework", sa.String(length=32), server_default="pytest", nullable=False),
        sa.Column("defect_description", sa.String(length=2000), nullable=False),
        sa.Column("expected_result", sa.String(length=2000), nullable=False),
        sa.Column("why_reproduces", sa.String(length=2000), nullable=False),
        sa.Column("code", sa.Text(), nullable=False),
        sa.Column(
            "fixtures",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "dependencies",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("requires_phase6_verification", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("structural_valid", sa.Boolean(), server_default="false", nullable=False),
        sa.Column(
            "validation_issues",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("length(sha256) = 64", name="ck_regression_tests_sha256_len"),
        sa.CheckConstraint("octet_length(code) <= 131072", name="ck_regression_tests_code_bytes"),
        sa.CheckConstraint("octet_length(fixtures::text) <= 16384", name="ck_regression_tests_fixtures_bytes"),
        sa.CheckConstraint("octet_length(dependencies::text) <= 8192", name="ck_regression_tests_deps_bytes"),
        sa.CheckConstraint(
            "octet_length(validation_issues::text) <= 16384", name="ck_regression_tests_issues_bytes"
        ),
        sa.ForeignKeyConstraint(["hypothesis_id"], ["investigation_hypotheses.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("patch_version_id", "test_id", name="uq_regression_tests_version_test_id"),
    )
    # Supports listing generated regression tests for a proposal/version (GET /{id}/tests).
    op.create_index(
        "ix_regression_tests_proposal_version",
        "regression_test_artifacts",
        ["proposal_id", "patch_version_id"],
        unique=False,
    )

    op.create_table(
        "patch_validation_results",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=False),
        sa.Column(
            "stage",
            sa.Enum(
                "DIFF_CONSTRUCTION",
                "PATH_VALIDATION",
                "BASE_VERIFICATION",
                "IN_MEMORY_APPLY",
                "SCOPE_VALIDATION",
                "SYNTAX_VALIDATION",
                "SECURITY_SCAN",
                "QUALITY_CHECK",
                "REGRESSION_TEST_VALIDATION",
                name="patch_validation_stage",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("stage_order", sa.Integer(), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("blocking", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("summary", sa.String(length=1000), nullable=False),
        sa.Column(
            "findings",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("duration_ms", sa.Float(), server_default="0", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("stage_order >= 1 AND duration_ms >= 0", name="ck_patch_validation_bounds"),
        sa.CheckConstraint("octet_length(findings::text) <= 32768", name="ck_patch_validation_findings_bytes"),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("patch_version_id", "stage", name="uq_patch_validation_version_stage"),
    )
    # Supports ordered stage validation lookup per proposal/version (GET /{id}/validation).
    op.create_index(
        "ix_patch_validation_proposal_version",
        "patch_validation_results",
        ["proposal_id", "patch_version_id"],
        unique=False,
    )

    op.create_table(
        "proposal_lifecycle_history",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=True),
        sa.Column(
            "from_status",
            sa.Enum(
                "REQUESTED",
                "ELIGIBILITY_CHECK",
                "PLANNING",
                "GENERATING",
                "TEST_GENERATING",
                "VALIDATING",
                "REVIEW_REQUIRED",
                "VALIDATED_FOR_SANDBOX",
                "REJECTED",
                "FAILED",
                "CANCELLED",
                "SUPERSEDED",
                name="proposal_lifecycle_from_status",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=True,
        ),
        sa.Column(
            "to_status",
            sa.Enum(
                "REQUESTED",
                "ELIGIBILITY_CHECK",
                "PLANNING",
                "GENERATING",
                "TEST_GENERATING",
                "VALIDATING",
                "REVIEW_REQUIRED",
                "VALIDATED_FOR_SANDBOX",
                "REJECTED",
                "FAILED",
                "CANCELLED",
                "SUPERSEDED",
                name="proposal_lifecycle_to_status",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column(
            "actor_type",
            sa.Enum(
                "SYSTEM",
                "USER",
                name="proposal_lifecycle_actor_type",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("actor_user_id", sa.Integer(), nullable=True),
        sa.Column("trigger", sa.String(length=100), nullable=False),
        sa.Column("reason", sa.String(length=1000), nullable=True),
        sa.Column("version_number", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("version_number >= 0", name="ck_proposal_lifecycle_version_nonneg"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # Supports chronological lifecycle audit timeline per proposal.
    op.create_index(
        "ix_proposal_lifecycle_proposal_created",
        "proposal_lifecycle_history",
        ["proposal_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "proposal_reviews",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=True),
        sa.Column("reviewer_id", sa.Integer(), nullable=False),
        sa.Column(
            "decision",
            sa.Enum(
                "ACCEPT_FOR_SANDBOX",
                "REJECT",
                "COMMENT",
                "SECURITY_OVERRIDE",
                name="proposal_review_decision",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("reason", sa.String(length=2000), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["reviewer_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # Supports chronological review/comment history and separation-of-duties verification.
    op.create_index(
        "ix_proposal_reviews_proposal_created",
        "proposal_reviews",
        ["proposal_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "remediation_tool_audit",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=True),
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
            name="ck_remediation_tool_audit_nonnegative",
        ),
        sa.CheckConstraint(
            "length(input_sha256) = 64 AND length(output_sha256) = 64",
            name="ck_remediation_tool_audit_sha256_len",
        ),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    # Supports ordered per-node workflow audit retrieval per proposal.
    op.create_index(
        "ix_remediation_tool_audit_proposal_step",
        "remediation_tool_audit",
        ["proposal_id", "step_index"],
        unique=False,
    )

    # Append-only immutability function & triggers (UPDATE, DELETE, TRUNCATE rejected).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION reject_remediation_append_only_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION '% is append-only', TG_TABLE_NAME
                USING ERRCODE = '55000';
            RETURN NULL;
        END;
        $$
        """
    )
    for table_name in _APPEND_ONLY_TABLES:
        op.execute(
            f"""
            CREATE TRIGGER trg_{table_name}_append_only
            BEFORE UPDATE OR DELETE ON {table_name}
            FOR EACH ROW EXECUTE FUNCTION reject_remediation_append_only_mutation()
            """
        )
        op.execute(
            f"""
            CREATE TRIGGER trg_{table_name}_reject_truncate
            BEFORE TRUNCATE ON {table_name}
            FOR EACH STATEMENT EXECUTE FUNCTION reject_remediation_append_only_mutation()
            """
        )


def downgrade() -> None:
    """Drop Phase 5 remediation schema objects cleanly without touching Phase 1-4 tables."""
    for table_name in reversed(_APPEND_ONLY_TABLES):
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table_name}_reject_truncate ON {table_name}")
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table_name}_append_only ON {table_name}")
    op.execute("DROP FUNCTION IF EXISTS reject_remediation_append_only_mutation()")

    op.drop_index("ix_remediation_tool_audit_proposal_step", table_name="remediation_tool_audit")
    op.drop_table("remediation_tool_audit")

    op.drop_index("ix_proposal_reviews_proposal_created", table_name="proposal_reviews")
    op.drop_table("proposal_reviews")

    op.drop_index("ix_proposal_lifecycle_proposal_created", table_name="proposal_lifecycle_history")
    op.drop_table("proposal_lifecycle_history")

    op.drop_index("ix_patch_validation_proposal_version", table_name="patch_validation_results")
    op.drop_table("patch_validation_results")

    op.drop_index("ix_regression_tests_proposal_version", table_name="regression_test_artifacts")
    op.drop_table("regression_test_artifacts")

    op.drop_index("ix_patch_artifacts_proposal_created", table_name="patch_artifacts")
    op.drop_index("ix_patch_artifacts_version_type", table_name="patch_artifacts")
    op.drop_table("patch_artifacts")

    op.drop_table("patch_versions")
    op.drop_table("remediation_plans")

    op.drop_index("ix_remediation_proposals_requested_by_created", table_name="remediation_proposals")
    op.drop_index("ix_remediation_proposals_status_created", table_name="remediation_proposals")
    op.drop_index("ix_remediation_proposals_investigation_created", table_name="remediation_proposals")
    op.drop_index("ix_remediation_proposals_incident_created", table_name="remediation_proposals")
    op.drop_index(
        "uq_remediation_proposals_active_scope",
        table_name="remediation_proposals",
        postgresql_nulls_not_distinct=True,
        postgresql_where=sa.text(
            "status IN ('REQUESTED', 'ELIGIBILITY_CHECK', 'PLANNING', "
            "'GENERATING', 'TEST_GENERATING', 'VALIDATING', 'REVIEW_REQUIRED')"
        ),
    )
    op.drop_table("remediation_proposals")
