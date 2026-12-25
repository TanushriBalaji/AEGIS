"""add phase 7 github publishing schema

Revision ID: e2a8f4c1b705
Revises: c9d4e2a7f318
Create Date: 2026-12-22 10:15:00.000000

Additive Phase 7 schema for GitHub App integration and PR publishing:
- 9 new tables:
  1. github_installations
  2. github_repositories (unique immutable github_repo_id + FK to repositories)
  3. github_webhook_deliveries (unique delivery_id)
  4. github_publications (partial unique active index NULLS NOT DISTINCT + unique repo/branch)
  5. github_publication_authorizations (immutable once decided via append-only triggers)
  6. github_pull_requests
  7. github_pull_request_reviews
  8. github_check_runs
  9. github_audit_events (append-only via UPDATE/DELETE/TRUNCATE triggers)
- All foreign keys use ON DELETE RESTRICT.
- No Phase 1-6 tables are altered or dropped.
- No token, private key, or webhook secret columns exist.
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "e2a8f4c1b705"
down_revision: str | Sequence[str] | None = "c9d4e2a7f318"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_APPEND_ONLY_TABLES: tuple[str, ...] = (
    "github_publication_authorizations",
    "github_audit_events",
)


def upgrade() -> None:
    # 1. github_installations
    op.create_table(
        "github_installations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("github_installation_id", sa.BigInteger(), nullable=False),
        sa.Column("account_login", sa.String(length=255), nullable=False),
        sa.Column("account_type", sa.String(length=32), server_default="Organization", nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "ACTIVE",
                "SUSPENDED",
                "REVOKED",
                name="github_installation_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="ACTIVE",
            nullable=False,
        ),
        sa.Column(
            "permissions_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("connected_by", sa.Integer(), nullable=True),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["connected_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_installation_id", name="uq_github_installations_gh_id"),
        sa.CheckConstraint("github_installation_id > 0", name="ck_github_installations_gh_id_pos"),
        sa.CheckConstraint(
            "octet_length(permissions_snapshot::text) <= 16384",
            name="ck_github_installations_perms_bytes",
        ),
    )
    op.create_index(
        "ix_github_installations_status_created",
        "github_installations",
        ["status", "created_at"],
        unique=False,
    )

    # 2. github_repositories
    op.create_table(
        "github_repositories",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("installation_id", sa.Integer(), nullable=False),
        sa.Column("github_repo_id", sa.BigInteger(), nullable=False),
        sa.Column("local_repository_id", sa.Integer(), nullable=True),
        sa.Column("owner", sa.String(length=255), nullable=False),
        sa.Column("repo_name", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=512), nullable=False),
        sa.Column("default_branch", sa.String(length=255), server_default="main", nullable=False),
        sa.Column("is_private", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("connected_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["installation_id"], ["github_installations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["local_repository_id"], ["repositories.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["connected_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_repo_id", name="uq_github_repositories_gh_repo_id"),
        sa.UniqueConstraint("local_repository_id", name="uq_github_repositories_local_repo_id"),
        sa.CheckConstraint("github_repo_id > 0", name="ck_github_repositories_gh_repo_id_pos"),
    )
    op.create_index(
        "ix_github_repositories_installation_active",
        "github_repositories",
        ["installation_id", "is_active"],
        unique=False,
    )
    op.create_index(
        "ix_github_repositories_full_name",
        "github_repositories",
        ["full_name"],
        unique=False,
    )

    # 3. github_webhook_deliveries
    op.create_table(
        "github_webhook_deliveries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("delivery_id", sa.String(length=128), nullable=False),
        sa.Column("event_name", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=True),
        sa.Column("github_installation_id", sa.BigInteger(), nullable=True),
        sa.Column("github_repo_id", sa.BigInteger(), nullable=True),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("payload_bytes", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "RECEIVED",
                "PROCESSED",
                "IGNORED",
                "FAILED",
                name="github_webhook_delivery_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="RECEIVED",
            nullable=False,
        ),
        sa.Column("error_class", sa.String(length=255), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("delivery_id", name="uq_github_webhook_deliveries_delivery_id"),
        sa.CheckConstraint("length(payload_sha256) = 64", name="ck_github_webhook_deliveries_sha_len"),
        sa.CheckConstraint("payload_bytes >= 0", name="ck_github_webhook_deliveries_bytes_nonneg"),
    )
    op.create_index(
        "ix_github_webhook_deliveries_event_received",
        "github_webhook_deliveries",
        ["event_name", "received_at"],
        unique=False,
    )
    op.create_index(
        "ix_github_webhook_deliveries_status_received",
        "github_webhook_deliveries",
        ["status", "received_at"],
        unique=False,
    )

    # 4. github_publications
    op.create_table(
        "github_publications",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("publication_key", sa.String(length=64), nullable=False),
        sa.Column("github_repository_id", sa.Integer(), nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("investigation_id", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "DRAFT",
                "ELIGIBILITY_CHECK",
                "AWAITING_APPROVAL",
                "APPROVED",
                "PUBLISHING",
                "PUBLISHED",
                "REJECTED",
                "EXPIRED",
                "REVOKED",
                "BLOCKED",
                "FAILED",
                "CANCELLED",
                "CONFLICT",
                "SUPERSEDED",
                name="github_publication_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="DRAFT",
            nullable=False,
        ),
        sa.Column(
            "eligibility_outcome",
            sa.Enum(
                "ELIGIBLE",
                "INELIGIBLE",
                "REQUIRES_ADDITIONAL_APPROVAL",
                "STALE_VALIDATION",
                "INTEGRITY_FAILURE",
                "REPOSITORY_UNAVAILABLE",
                name="github_publication_eligibility_outcome",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=True,
        ),
        sa.Column(
            "eligibility_reasons",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("base_branch", sa.String(length=255), nullable=False),
        sa.Column("base_commit_sha", sa.String(length=40), nullable=False),
        sa.Column("branch_name", sa.String(length=255), nullable=False),
        sa.Column("patch_sha256", sa.String(length=64), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column("validation_outcome", sa.String(length=64), nullable=False),
        sa.Column("development_only_isolation", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("branch_created", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("commit_created", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("pr_created", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("published_commit_sha", sa.String(length=40), nullable=True),
        sa.Column("published_tree_sha", sa.String(length=40), nullable=True),
        sa.Column("pr_number", sa.Integer(), nullable=True),
        sa.Column("pr_url", sa.String(length=512), nullable=True),
        sa.Column("requested_by", sa.Integer(), nullable=False),
        sa.Column("is_test", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("error_class", sa.String(length=255), nullable=True),
        sa.Column("error_message", sa.String(length=1000), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["github_repository_id"], ["github_repositories.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["validation_run_id", "proposal_id", "patch_version_id"],
            ["validation_runs.id", "validation_runs.proposal_id", "validation_runs.patch_version_id"],
            ondelete="RESTRICT",
            name="fk_github_publications_run_proposal_version",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("publication_key", name="uq_github_publications_key"),
        sa.UniqueConstraint("github_repository_id", "branch_name", name="uq_github_publications_repo_branch"),
        sa.CheckConstraint(
            "position(publication_key in branch_name) > 0",
            name="ck_github_publications_branch_has_key",
        ),
        sa.CheckConstraint(
            "length(base_commit_sha) >= 7 AND length(base_commit_sha) <= 40",
            name="ck_github_publications_base_sha_len",
        ),
        sa.CheckConstraint(
            "length(patch_sha256) = 64 AND length(report_sha256) = 64",
            name="ck_github_publications_hashes_len",
        ),
        sa.CheckConstraint(
            "(published_commit_sha IS NULL OR (length(published_commit_sha) >= 7 AND length(published_commit_sha) <= 40)) "
            "AND (published_tree_sha IS NULL OR (length(published_tree_sha) >= 7 AND length(published_tree_sha) <= 40))",
            name="ck_github_publications_pub_shas_len",
        ),
        sa.CheckConstraint(
            "octet_length(eligibility_reasons::text) <= 16384",
            name="ck_github_publications_elig_reasons_bytes",
        ),
    )
    op.create_index(
        "uq_github_publications_active_repo_version",
        "github_publications",
        ["github_repository_id", "patch_version_id"],
        unique=True,
        postgresql_nulls_not_distinct=True,
        postgresql_where=sa.text(
            "status IN ('DRAFT', 'ELIGIBILITY_CHECK', 'AWAITING_APPROVAL', 'APPROVED', 'PUBLISHING')"
        ),
    )
    op.create_index(
        "ix_github_publications_status_created",
        "github_publications",
        ["status", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_github_publications_proposal_created",
        "github_publications",
        ["proposal_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_github_publications_requested_by_created",
        "github_publications",
        ["requested_by", "created_at"],
        unique=False,
    )

    # 5. github_publication_authorizations (immutable once decided)
    op.create_table(
        "github_publication_authorizations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("publication_id", sa.Integer(), nullable=False),
        sa.Column(
            "decision",
            sa.Enum(
                "APPROVED",
                "REJECTED",
                "REVOKED",
                name="github_authorization_decision",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("github_repo_id", sa.BigInteger(), nullable=False),
        sa.Column("base_commit_sha", sa.String(length=40), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=False),
        sa.Column("patch_sha256", sa.String(length=64), nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column("validation_outcome", sa.String(length=64), nullable=False),
        sa.Column("dev_isolation_acknowledged", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("actor_user_id", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(length=1000), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["publication_id"], ["github_publications.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint("github_repo_id > 0", name="ck_github_pub_auth_gh_repo_id_pos"),
        sa.CheckConstraint(
            "length(base_commit_sha) >= 7 AND length(base_commit_sha) <= 40",
            name="ck_github_pub_auth_base_sha_len",
        ),
        sa.CheckConstraint(
            "length(patch_sha256) = 64 AND length(report_sha256) = 64",
            name="ck_github_pub_auth_hashes_len",
        ),
    )
    op.create_index(
        "uq_github_pub_auth_one_decision",
        "github_publication_authorizations",
        ["publication_id"],
        unique=True,
        postgresql_where=sa.text("decision IN ('APPROVED', 'REJECTED')"),
    )
    op.create_index(
        "ix_github_pub_auth_pub_created",
        "github_publication_authorizations",
        ["publication_id", "created_at"],
        unique=False,
    )

    # 6. github_pull_requests
    op.create_table(
        "github_pull_requests",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("publication_id", sa.Integer(), nullable=False),
        sa.Column("github_repository_id", sa.Integer(), nullable=False),
        sa.Column("github_pr_id", sa.BigInteger(), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("html_url", sa.String(length=512), nullable=False),
        sa.Column("head_branch", sa.String(length=255), nullable=False),
        sa.Column("head_sha", sa.String(length=40), nullable=False),
        sa.Column("base_branch", sa.String(length=255), nullable=False),
        sa.Column("base_sha", sa.String(length=40), nullable=False),
        sa.Column(
            "state",
            sa.Enum(
                "OPEN",
                "DRAFT",
                "CLOSED",
                "MERGED",
                name="github_pull_request_state",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="DRAFT",
            nullable=False,
        ),
        sa.Column("review_state", sa.String(length=64), server_default="PENDING", nullable=False),
        sa.Column("checks_state", sa.String(length=64), server_default="PENDING", nullable=False),
        sa.Column("is_draft", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("merged_externally", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("merged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("github_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["publication_id"], ["github_publications.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["github_repository_id"], ["github_repositories.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("publication_id", name="uq_github_pull_requests_publication_id"),
        sa.UniqueConstraint("github_pr_id", name="uq_github_pull_requests_gh_pr_id"),
        sa.UniqueConstraint("github_repository_id", "pr_number", name="uq_github_pull_requests_repo_number"),
        sa.CheckConstraint("github_pr_id > 0 AND pr_number > 0", name="ck_github_pull_requests_ids_pos"),
        sa.CheckConstraint("NOT merged_externally OR state = 'MERGED'", name="ck_github_pull_requests_merged_state"),
    )
    op.create_index(
        "ix_github_pull_requests_state_updated",
        "github_pull_requests",
        ["state", "updated_at"],
        unique=False,
    )

    # 7. github_pull_request_reviews
    op.create_table(
        "github_pull_request_reviews",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("pull_request_id", sa.Integer(), nullable=False),
        sa.Column("github_review_id", sa.BigInteger(), nullable=False),
        sa.Column("reviewer_login", sa.String(length=255), nullable=False),
        sa.Column("state", sa.String(length=64), nullable=False),
        sa.Column("commit_sha", sa.String(length=40), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["pull_request_id"], ["github_pull_requests.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_review_id", name="uq_github_pr_reviews_gh_review_id"),
        sa.CheckConstraint("github_review_id > 0", name="ck_github_pr_reviews_gh_id_pos"),
    )
    op.create_index(
        "ix_github_pr_reviews_pr_submitted",
        "github_pull_request_reviews",
        ["pull_request_id", "submitted_at"],
        unique=False,
    )

    # 8. github_check_runs
    op.create_table(
        "github_check_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("pull_request_id", sa.Integer(), nullable=False),
        sa.Column("github_check_run_id", sa.BigInteger(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("head_sha", sa.String(length=40), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("conclusion", sa.String(length=64), nullable=True),
        sa.Column("details_url", sa.String(length=512), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["pull_request_id"], ["github_pull_requests.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("github_check_run_id", name="uq_github_check_runs_gh_check_id"),
        sa.CheckConstraint("github_check_run_id > 0", name="ck_github_check_runs_gh_id_pos"),
    )
    op.create_index(
        "ix_github_check_runs_pr_sha",
        "github_check_runs",
        ["pull_request_id", "head_sha"],
        unique=False,
    )

    # 9. github_audit_events (append-only)
    op.create_table(
        "github_audit_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("actor_type", sa.String(length=16), nullable=False),
        sa.Column("actor_user_id", sa.Integer(), nullable=True),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("outcome", sa.String(length=64), nullable=False),
        sa.Column("installation_id", sa.Integer(), nullable=True),
        sa.Column("github_repository_id", sa.Integer(), nullable=True),
        sa.Column("publication_id", sa.Integer(), nullable=True),
        sa.Column("pull_request_id", sa.Integer(), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["installation_id"], ["github_installations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["github_repository_id"], ["github_repositories.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["publication_id"], ["github_publications.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["pull_request_id"], ["github_pull_requests.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint("actor_type IN ('USER', 'SYSTEM', 'WEBHOOK')", name="ck_github_audit_actor_type"),
        sa.CheckConstraint("octet_length(details::text) <= 16384", name="ck_github_audit_details_bytes"),
    )
    op.create_index(
        "ix_github_audit_events_pub_created",
        "github_audit_events",
        ["publication_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_github_audit_events_action_created",
        "github_audit_events",
        ["action", "created_at"],
        unique=False,
    )

    # Append-only triggers (UPDATE, DELETE, TRUNCATE rejected) on authorizations & audit events
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_phase7_append_only_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION '% is append-only: % is not permitted', TG_TABLE_NAME, TG_OP;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    for table_name in _APPEND_ONLY_TABLES:
        op.execute(
            f"""
            CREATE TRIGGER trg_{table_name}_no_update_delete
            BEFORE UPDATE OR DELETE ON {table_name}
            FOR EACH ROW
            EXECUTE FUNCTION prevent_phase7_append_only_mutation();
            """
        )
        op.execute(
            f"""
            CREATE TRIGGER trg_{table_name}_no_truncate
            BEFORE TRUNCATE ON {table_name}
            FOR EACH STATEMENT
            EXECUTE FUNCTION prevent_phase7_append_only_mutation();
            """
        )


def downgrade() -> None:
    for table_name in _APPEND_ONLY_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table_name}_no_truncate ON {table_name};")
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table_name}_no_update_delete ON {table_name};")
    op.execute("DROP FUNCTION IF EXISTS prevent_phase7_append_only_mutation();")

    op.drop_index("ix_github_audit_events_action_created", table_name="github_audit_events")
    op.drop_index("ix_github_audit_events_pub_created", table_name="github_audit_events")
    op.drop_table("github_audit_events")

    op.drop_index("ix_github_check_runs_pr_sha", table_name="github_check_runs")
    op.drop_table("github_check_runs")

    op.drop_index("ix_github_pr_reviews_pr_submitted", table_name="github_pull_request_reviews")
    op.drop_table("github_pull_request_reviews")

    op.drop_index("ix_github_pull_requests_state_updated", table_name="github_pull_requests")
    op.drop_table("github_pull_requests")

    op.drop_index("ix_github_pub_auth_pub_created", table_name="github_publication_authorizations")
    op.drop_index("uq_github_pub_auth_one_decision", table_name="github_publication_authorizations")
    op.drop_table("github_publication_authorizations")

    op.drop_index("ix_github_publications_requested_by_created", table_name="github_publications")
    op.drop_index("ix_github_publications_proposal_created", table_name="github_publications")
    op.drop_index("ix_github_publications_status_created", table_name="github_publications")
    op.drop_index("uq_github_publications_active_repo_version", table_name="github_publications")
    op.drop_table("github_publications")

    op.drop_index("ix_github_webhook_deliveries_status_received", table_name="github_webhook_deliveries")
    op.drop_index("ix_github_webhook_deliveries_event_received", table_name="github_webhook_deliveries")
    op.drop_table("github_webhook_deliveries")

    op.drop_index("ix_github_repositories_full_name", table_name="github_repositories")
    op.drop_index("ix_github_repositories_installation_active", table_name="github_repositories")
    op.drop_table("github_repositories")

    op.drop_index("ix_github_installations_status_created", table_name="github_installations")
    op.drop_table("github_installations")
