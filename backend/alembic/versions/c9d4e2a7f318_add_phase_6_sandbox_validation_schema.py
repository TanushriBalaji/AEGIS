"""add phase 6 sandbox validation schema

Revision ID: c9d4e2a7f318
Revises: b7e3d1f4c902
Create Date: 2026-12-20 15:40:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "c9d4e2a7f318"
down_revision: Union[str, Sequence[str], None] = "b7e3d1f4c902"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_APPEND_ONLY_TABLES: tuple[str, ...] = (
    "test_executions",
    "test_case_results",
    "security_findings",
    "sandbox_audit_events",
    "validation_reports",
    "execution_lifecycle_history",
)

_ACTIVE_VALIDATION_WHERE = (
    "status IN ('REQUESTED', 'PACKAGE_VERIFICATION', 'SANDBOX_PROVISIONING', "
    "'BASELINE_TESTING', 'PATCH_APPLICATION', 'REGRESSION_TESTING', "
    "'FULL_TESTING', 'SECURITY_SCANNING', 'RESULT_ANALYSIS', 'CLEANUP')"
)


def upgrade() -> None:
    """Additive Phase 6 schema: validation runs, sandbox executions, test results, findings, reports, audit, history."""
    op.create_table(
        "validation_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("retry_of_run_id", sa.Integer(), nullable=True),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("investigation_id", sa.Integer(), nullable=False),
        sa.Column("repository_id", sa.Integer(), nullable=True),
        sa.Column("base_commit_hash", sa.String(length=40), nullable=True),
        sa.Column("profile_name", sa.String(length=64), nullable=False),
        sa.Column("isolation_mode", sa.String(length=64), server_default="unverified", nullable=False),
        sa.Column("development_only_isolation", sa.Boolean(), server_default="true", nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "REQUESTED",
                "PACKAGE_VERIFICATION",
                "SANDBOX_PROVISIONING",
                "BASELINE_TESTING",
                "PATCH_APPLICATION",
                "REGRESSION_TESTING",
                "FULL_TESTING",
                "SECURITY_SCANNING",
                "RESULT_ANALYSIS",
                "CLEANUP",
                "COMPLETED",
                "FAILED",
                "BLOCKED",
                "CANCELLED",
                name="validation_lifecycle_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="REQUESTED",
            nullable=False,
        ),
        sa.Column(
            "outcome",
            sa.Enum(
                "VERIFIED",
                "VERIFIED_WITH_WARNINGS",
                "FAILED",
                "BLOCKED",
                "INCONCLUSIVE",
                "CANCELLED",
                "ENVIRONMENT_FAILURE",
                name="validation_outcome",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=True,
        ),
        sa.Column("handoff_payload_sha256", sa.String(length=64), nullable=True),
        sa.Column("checkout_manifest_sha256", sa.String(length=64), nullable=True),
        sa.Column("patched_diff_sha256", sa.String(length=64), nullable=True),
        sa.Column("cancel_requested", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("requested_by", sa.Integer(), nullable=False),
        sa.Column("is_test", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("error_class", sa.String(length=255), nullable=True),
        sa.Column("error_message", sa.String(length=1000), nullable=True),
        sa.Column(
            "warnings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column(
            "decision_reasons",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "retry_of_run_id IS NULL OR retry_of_run_id <> id",
            name="ck_validation_runs_no_self_retry",
        ),
        sa.CheckConstraint(
            "base_commit_hash IS NULL OR (length(base_commit_hash) >= 7 AND length(base_commit_hash) <= 40)",
            name="ck_validation_runs_commit_len",
        ),
        sa.CheckConstraint(
            "(handoff_payload_sha256 IS NULL OR length(handoff_payload_sha256) = 64) "
            "AND (checkout_manifest_sha256 IS NULL OR length(checkout_manifest_sha256) = 64) "
            "AND (patched_diff_sha256 IS NULL OR length(patched_diff_sha256) = 64)",
            name="ck_validation_runs_sha256_len",
        ),
        sa.CheckConstraint("octet_length(warnings::text) <= 16384", name="ck_validation_runs_warnings_bytes"),
        sa.CheckConstraint("octet_length(decision_reasons::text) <= 16384", name="ck_validation_runs_reasons_bytes"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["retry_of_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "proposal_id", "patch_version_id", name="uq_validation_runs_id_proposal_version"),
    )
    op.create_index(
        "uq_validation_runs_active_proposal_version",
        "validation_runs",
        ["proposal_id", "patch_version_id"],
        unique=True,
        postgresql_nulls_not_distinct=True,
        postgresql_where=sa.text(_ACTIVE_VALIDATION_WHERE),
    )
    op.create_index("ix_validation_runs_proposal_created", "validation_runs", ["proposal_id", "created_at"], unique=False)
    op.create_index("ix_validation_runs_status_created", "validation_runs", ["status", "created_at"], unique=False)
    op.create_index("ix_validation_runs_requested_by_created", "validation_runs", ["requested_by", "created_at"], unique=False)
    op.create_index("ix_validation_runs_repo_status", "validation_runs", ["repository_id", "status"], unique=False)
    op.create_index("ix_validation_runs_retry_of", "validation_runs", ["retry_of_run_id"], unique=False)

    op.create_table(
        "sandbox_executions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("stage_name", sa.String(length=64), nullable=False),
        sa.Column("profile_name", sa.String(length=64), nullable=False),
        sa.Column("image_ref", sa.String(length=255), nullable=False),
        sa.Column("isolation_mode", sa.String(length=64), nullable=False),
        sa.Column("development_only_isolation", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("container_id", sa.String(length=128), nullable=True),
        sa.Column("workspace_volume_name", sa.String(length=128), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "PROVISIONING",
                "RUNNING",
                "COMPLETED",
                "TIMED_OUT",
                "OOM_KILLED",
                "CANCELLED",
                "FAILED",
                "CLEANED_UP",
                "CLEANUP_FAILED",
                name="sandbox_execution_status",
                native_enum=False,
                create_constraint=True,
            ),
            server_default="PROVISIONING",
            nullable=False,
        ),
        sa.Column("inspect_verified", sa.Boolean(), server_default="false", nullable=False),
        sa.Column(
            "inspect_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("oom_killed", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("timed_out", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("duration_ms", sa.Float(), server_default="0", nullable=False),
        sa.Column("stdout_excerpt", sa.Text(), nullable=True),
        sa.Column("stderr_excerpt", sa.Text(), nullable=True),
        sa.Column("log_sha256", sa.String(length=64), nullable=True),
        sa.Column("log_truncated", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("cleanup_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("cleanup_error", sa.String(length=1000), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cleaned_up_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("duration_ms >= 0 AND cleanup_attempts >= 0", name="ck_sandbox_executions_nonnegative"),
        sa.CheckConstraint("log_sha256 IS NULL OR length(log_sha256) = 64", name="ck_sandbox_executions_log_sha256_len"),
        sa.CheckConstraint("octet_length(inspect_snapshot::text) <= 16384", name="ck_sandbox_exec_inspect_bytes"),
        sa.CheckConstraint("stdout_excerpt IS NULL OR octet_length(stdout_excerpt) <= 65536", name="ck_sandbox_exec_stdout_bytes"),
        sa.CheckConstraint("stderr_excerpt IS NULL OR octet_length(stderr_excerpt) <= 65536", name="ck_sandbox_exec_stderr_bytes"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_sandbox_executions_run_created", "sandbox_executions", ["validation_run_id", "created_at"], unique=False)
    op.create_index("ix_sandbox_executions_status_expires", "sandbox_executions", ["status", "expires_at"], unique=False)
    op.create_index("ix_sandbox_executions_container_id", "sandbox_executions", ["container_id"], unique=False)

    op.create_table(
        "test_executions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("sandbox_execution_id", sa.Integer(), nullable=True),
        sa.Column(
            "run_kind",
            sa.Enum(
                "BASELINE_REGRESSION",
                "PATCHED_REGRESSION",
                "BASELINE_FULL_SUITE",
                "PATCHED_FULL_SUITE",
                name="test_run_kind",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column(
            "classification",
            sa.Enum(
                "EXPECTED_FAILURE",
                "DEFECT_NOT_REPRODUCED",
                "UNEXPECTED_FAILURE",
                "TEST_ENVIRONMENT_FAILURE",
                "CRASH",
                "TIMEOUT",
                "PASSES",
                "STILL_FAILS",
                "NO_BASELINE_TESTS",
                name="regression_classification",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("tests_collected", sa.Integer(), server_default="0", nullable=False),
        sa.Column("tests_passed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("tests_failed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("tests_errored", sa.Integer(), server_default="0", nullable=False),
        sa.Column("tests_skipped", sa.Integer(), server_default="0", nullable=False),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Float(), server_default="0", nullable=False),
        sa.Column("junit_sha256", sa.String(length=64), nullable=True),
        sa.Column("summary", sa.String(length=2000), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "tests_collected >= 0 AND tests_passed >= 0 AND tests_failed >= 0 "
            "AND tests_errored >= 0 AND tests_skipped >= 0 AND duration_ms >= 0",
            name="ck_test_executions_nonnegative",
        ),
        sa.CheckConstraint("junit_sha256 IS NULL OR length(junit_sha256) = 64", name="ck_test_executions_junit_sha256_len"),
        sa.ForeignKeyConstraint(["sandbox_execution_id"], ["sandbox_executions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("validation_run_id", "run_kind", name="uq_test_executions_run_kind"),
    )
    op.create_index("ix_test_executions_run_created", "test_executions", ["validation_run_id", "created_at"], unique=False)

    op.create_table(
        "test_case_results",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("test_execution_id", sa.Integer(), nullable=False),
        sa.Column("node_id", sa.String(length=512), nullable=False),
        sa.Column("classname", sa.String(length=255), nullable=True),
        sa.Column("test_name", sa.String(length=255), nullable=False),
        sa.Column(
            "outcome",
            sa.Enum(
                "PASSED",
                "FAILED",
                "ERROR",
                "SKIPPED",
                "XFAIL",
                "XPASS",
                name="test_case_outcome",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("duration_ms", sa.Float(), server_default="0", nullable=False),
        sa.Column("failure_type", sa.String(length=255), nullable=True),
        sa.Column("message", sa.String(length=2000), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("duration_ms >= 0", name="ck_test_case_results_duration_nonneg"),
        sa.ForeignKeyConstraint(["test_execution_id"], ["test_executions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_test_case_results_exec_outcome", "test_case_results", ["test_execution_id", "outcome"], unique=False)
    op.create_index("ix_test_case_results_run_node", "test_case_results", ["validation_run_id", "node_id"], unique=False)

    op.create_table(
        "security_findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("sandbox_execution_id", sa.Integer(), nullable=True),
        sa.Column("scanner", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=False),
        sa.Column("file_path", sa.String(length=512), nullable=False),
        sa.Column("start_line", sa.Integer(), nullable=True),
        sa.Column("end_line", sa.Integer(), nullable=True),
        sa.Column(
            "severity",
            sa.Enum(
                "INFO",
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL",
                name="security_finding_severity",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column(
            "comparison_status",
            sa.Enum(
                "NEW",
                "EXISTING",
                "RESOLVED",
                name="finding_comparison_status",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("description", sa.String(length=2000), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("scanner_version", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "(start_line IS NULL OR start_line >= 1) AND (end_line IS NULL OR end_line >= 1)",
            name="ck_security_findings_lines_pos",
        ),
        sa.CheckConstraint("length(fingerprint) = 64", name="ck_security_findings_fingerprint_len"),
        sa.ForeignKeyConstraint(["sandbox_execution_id"], ["sandbox_executions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_security_findings_run_status_sev",
        "security_findings",
        ["validation_run_id", "comparison_status", "severity"],
        unique=False,
    )
    op.create_index("ix_security_findings_run_fingerprint", "security_findings", ["validation_run_id", "fingerprint"], unique=False)

    op.create_table(
        "sandbox_audit_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("sandbox_execution_id", sa.Integer(), nullable=True),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("stage_name", sa.String(length=100), nullable=False),
        sa.Column("action", sa.String(length=100), nullable=False),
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
            name="ck_sandbox_audit_events_nonnegative",
        ),
        sa.CheckConstraint(
            "length(input_sha256) = 64 AND length(output_sha256) = 64",
            name="ck_sandbox_audit_events_sha256_len",
        ),
        sa.ForeignKeyConstraint(["sandbox_execution_id"], ["sandbox_executions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_sandbox_audit_events_run_step", "sandbox_audit_events", ["validation_run_id", "step_index"], unique=False)

    op.create_table(
        "validation_reports",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("patch_version_id", sa.Integer(), nullable=False),
        sa.Column(
            "outcome",
            sa.Enum(
                "VERIFIED",
                "VERIFIED_WITH_WARNINGS",
                "FAILED",
                "BLOCKED",
                "INCONCLUSIVE",
                "CANCELLED",
                "ENVIRONMENT_FAILURE",
                name="validation_report_outcome",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("isolation_mode", sa.String(length=64), nullable=False),
        sa.Column("development_only_isolation", sa.Boolean(), nullable=False),
        sa.Column("report_version", sa.String(length=64), server_default="phase6-report-v1", nullable=False),
        sa.Column("report_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "scanner_manifest",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("length(report_sha256) = 64", name="ck_validation_reports_sha256_len"),
        sa.CheckConstraint("octet_length(report_payload::text) <= 65536", name="ck_validation_reports_payload_bytes"),
        sa.CheckConstraint("octet_length(scanner_manifest::text) <= 16384", name="ck_validation_reports_manifest_bytes"),
        sa.ForeignKeyConstraint(["patch_version_id"], ["patch_versions.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["validation_run_id", "proposal_id", "patch_version_id"],
            ["validation_runs.id", "validation_runs.proposal_id", "validation_runs.patch_version_id"],
            ondelete="RESTRICT",
            name="fk_validation_reports_run_proposal_version",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("validation_run_id", name="uq_validation_reports_run_id"),
    )
    op.create_index("ix_validation_reports_proposal_created", "validation_reports", ["proposal_id", "created_at"], unique=False)

    op.create_table(
        "execution_lifecycle_history",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column(
            "from_status",
            sa.Enum(
                "REQUESTED",
                "PACKAGE_VERIFICATION",
                "SANDBOX_PROVISIONING",
                "BASELINE_TESTING",
                "PATCH_APPLICATION",
                "REGRESSION_TESTING",
                "FULL_TESTING",
                "SECURITY_SCANNING",
                "RESULT_ANALYSIS",
                "CLEANUP",
                "COMPLETED",
                "FAILED",
                "BLOCKED",
                "CANCELLED",
                name="exec_lifecycle_from_status",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=True,
        ),
        sa.Column(
            "to_status",
            sa.Enum(
                "REQUESTED",
                "PACKAGE_VERIFICATION",
                "SANDBOX_PROVISIONING",
                "BASELINE_TESTING",
                "PATCH_APPLICATION",
                "REGRESSION_TESTING",
                "FULL_TESTING",
                "SECURITY_SCANNING",
                "RESULT_ANALYSIS",
                "CLEANUP",
                "COMPLETED",
                "FAILED",
                "BLOCKED",
                "CANCELLED",
                name="exec_lifecycle_to_status",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("actor_type", sa.String(length=16), nullable=False),
        sa.Column("actor_user_id", sa.Integer(), nullable=True),
        sa.Column("trigger", sa.String(length=100), nullable=False),
        sa.Column("reason", sa.String(length=1000), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("actor_type IN ('SYSTEM', 'USER')", name="ck_exec_lifecycle_actor_type"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["validation_run_id"], ["validation_runs.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_exec_lifecycle_run_created", "execution_lifecycle_history", ["validation_run_id", "created_at"], unique=False)

    # Append-only immutability function & triggers (UPDATE, DELETE, TRUNCATE rejected).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION reject_validation_append_only_mutation()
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
            FOR EACH ROW EXECUTE FUNCTION reject_validation_append_only_mutation()
            """
        )
        op.execute(
            f"""
            CREATE TRIGGER trg_{table_name}_reject_truncate
            BEFORE TRUNCATE ON {table_name}
            FOR EACH STATEMENT EXECUTE FUNCTION reject_validation_append_only_mutation()
            """
        )

    # Outcome immutability trigger on validation_runs (once outcome is non-NULL, it cannot change).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION reject_validation_run_outcome_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF OLD.outcome IS NOT NULL AND NEW.outcome IS DISTINCT FROM OLD.outcome THEN
                RAISE EXCEPTION 'validation_runs.outcome is immutable once set'
                    USING ERRCODE = '55000';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_validation_runs_outcome_immutable
        BEFORE UPDATE ON validation_runs
        FOR EACH ROW EXECUTE FUNCTION reject_validation_run_outcome_mutation()
        """
    )


def downgrade() -> None:
    """Drop Phase 6 validation schema objects cleanly without touching Phase 1-5 tables."""
    op.execute("DROP TRIGGER IF EXISTS trg_validation_runs_outcome_immutable ON validation_runs")
    op.execute("DROP FUNCTION IF EXISTS reject_validation_run_outcome_mutation()")

    for table_name in reversed(_APPEND_ONLY_TABLES):
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table_name}_reject_truncate ON {table_name}")
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table_name}_append_only ON {table_name}")
    op.execute("DROP FUNCTION IF EXISTS reject_validation_append_only_mutation()")

    op.drop_index("ix_exec_lifecycle_run_created", table_name="execution_lifecycle_history")
    op.drop_table("execution_lifecycle_history")

    op.drop_index("ix_validation_reports_proposal_created", table_name="validation_reports")
    op.drop_table("validation_reports")

    op.drop_index("ix_sandbox_audit_events_run_step", table_name="sandbox_audit_events")
    op.drop_table("sandbox_audit_events")

    op.drop_index("ix_security_findings_run_fingerprint", table_name="security_findings")
    op.drop_index("ix_security_findings_run_status_sev", table_name="security_findings")
    op.drop_table("security_findings")

    op.drop_index("ix_test_case_results_run_node", table_name="test_case_results")
    op.drop_index("ix_test_case_results_exec_outcome", table_name="test_case_results")
    op.drop_table("test_case_results")

    op.drop_index("ix_test_executions_run_created", table_name="test_executions")
    op.drop_table("test_executions")

    op.drop_index("ix_sandbox_executions_container_id", table_name="sandbox_executions")
    op.drop_index("ix_sandbox_executions_status_expires", table_name="sandbox_executions")
    op.drop_index("ix_sandbox_executions_run_created", table_name="sandbox_executions")
    op.drop_table("sandbox_executions")

    op.drop_index("ix_validation_runs_retry_of", table_name="validation_runs")
    op.drop_index("ix_validation_runs_repo_status", table_name="validation_runs")
    op.drop_index("ix_validation_runs_requested_by_created", table_name="validation_runs")
    op.drop_index("ix_validation_runs_status_created", table_name="validation_runs")
    op.drop_index("ix_validation_runs_proposal_created", table_name="validation_runs")
    op.drop_index(
        "uq_validation_runs_active_proposal_version",
        table_name="validation_runs",
        postgresql_nulls_not_distinct=True,
        postgresql_where=sa.text(_ACTIVE_VALIDATION_WHERE),
    )
    op.drop_table("validation_runs")
