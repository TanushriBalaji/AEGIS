"""Phase 6 Sandbox Execution and Patch Validation persistence models.

All JSONB and text byte-cap checks are PostgreSQL-specific so the in-memory
SQLite unit test schema remains portable. No declarative class defines a column
named ``metadata``. All foreign keys use ``ondelete="RESTRICT"``.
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
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base

JSON_TYPE = JSON().with_variant(JSONB(astext_type=Text()), "postgresql")

MAX_VALIDATION_MEDIUM_JSON_BYTES = 16_384
MAX_VALIDATION_REPORT_JSON_BYTES = 65_536
MAX_SANDBOX_LOG_EXCERPT_BYTES = 65_536


class ValidationLifecycleStatus(str, Enum):
    REQUESTED = "REQUESTED"
    PACKAGE_VERIFICATION = "PACKAGE_VERIFICATION"
    SANDBOX_PROVISIONING = "SANDBOX_PROVISIONING"
    BASELINE_TESTING = "BASELINE_TESTING"
    PATCH_APPLICATION = "PATCH_APPLICATION"
    REGRESSION_TESTING = "REGRESSION_TESTING"
    FULL_TESTING = "FULL_TESTING"
    SECURITY_SCANNING = "SECURITY_SCANNING"
    RESULT_ANALYSIS = "RESULT_ANALYSIS"
    CLEANUP = "CLEANUP"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    CANCELLED = "CANCELLED"


ACTIVE_VALIDATION_STATUSES: tuple[ValidationLifecycleStatus, ...] = (
    ValidationLifecycleStatus.REQUESTED,
    ValidationLifecycleStatus.PACKAGE_VERIFICATION,
    ValidationLifecycleStatus.SANDBOX_PROVISIONING,
    ValidationLifecycleStatus.BASELINE_TESTING,
    ValidationLifecycleStatus.PATCH_APPLICATION,
    ValidationLifecycleStatus.REGRESSION_TESTING,
    ValidationLifecycleStatus.FULL_TESTING,
    ValidationLifecycleStatus.SECURITY_SCANNING,
    ValidationLifecycleStatus.RESULT_ANALYSIS,
    ValidationLifecycleStatus.CLEANUP,
)


class ValidationOutcome(str, Enum):
    VERIFIED = "VERIFIED"
    VERIFIED_WITH_WARNINGS = "VERIFIED_WITH_WARNINGS"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    INCONCLUSIVE = "INCONCLUSIVE"
    CANCELLED = "CANCELLED"
    ENVIRONMENT_FAILURE = "ENVIRONMENT_FAILURE"


class SandboxExecutionStatus(str, Enum):
    PROVISIONING = "PROVISIONING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    TIMED_OUT = "TIMED_OUT"
    OOM_KILLED = "OOM_KILLED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"
    CLEANED_UP = "CLEANED_UP"
    CLEANUP_FAILED = "CLEANUP_FAILED"


class TestRunKind(str, Enum):
    __test__ = False
    BASELINE_REGRESSION = "BASELINE_REGRESSION"
    PATCHED_REGRESSION = "PATCHED_REGRESSION"
    BASELINE_FULL_SUITE = "BASELINE_FULL_SUITE"
    PATCHED_FULL_SUITE = "PATCHED_FULL_SUITE"


class RegressionClassification(str, Enum):
    EXPECTED_FAILURE = "EXPECTED_FAILURE"
    DEFECT_NOT_REPRODUCED = "DEFECT_NOT_REPRODUCED"
    UNEXPECTED_FAILURE = "UNEXPECTED_FAILURE"
    TEST_ENVIRONMENT_FAILURE = "TEST_ENVIRONMENT_FAILURE"
    CRASH = "CRASH"
    TIMEOUT = "TIMEOUT"
    PASSES = "PASSES"
    STILL_FAILS = "STILL_FAILS"
    NO_BASELINE_TESTS = "NO_BASELINE_TESTS"


class TestCaseOutcome(str, Enum):
    __test__ = False
    PASSED = "PASSED"
    FAILED = "FAILED"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"
    XFAIL = "XFAIL"
    XPASS = "XPASS"


class FindingComparisonStatus(str, Enum):
    NEW = "NEW"
    EXISTING = "EXISTING"
    RESOLVED = "RESOLVED"


class FindingSeverity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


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


def _text_size_check(column_name: str, max_bytes: int, *, name: str) -> CheckConstraint:
    return CheckConstraint(
        f"{column_name} IS NULL OR octet_length({column_name}) <= {max_bytes}",
        name=name,
    ).ddl_if(dialect="postgresql")


class ValidationRun(Base):
    """Parent lifecycle and outcome record for one sandbox validation attempt.

    Invariants enforced at the PostgreSQL layer:
    - ``outcome`` is immutable once set to a non-NULL value (trigger
      ``trg_validation_runs_outcome_immutable``).
    - Retrying a validation ALWAYS creates a new ``validation_runs`` row
      referencing the prior run via ``retry_of_run_id`` rather than mutating or
      re-inserting results into an existing run.
    - At most one active run may exist per ``(proposal_id, patch_version_id)``
      (partial unique index ``uq_validation_runs_active_proposal_version``).
    """

    __tablename__ = "validation_runs"
    __table_args__ = (
        UniqueConstraint("id", "proposal_id", "patch_version_id", name="uq_validation_runs_id_proposal_version"),
        CheckConstraint(
            "retry_of_run_id IS NULL OR retry_of_run_id <> id",
            name="ck_validation_runs_no_self_retry",
        ),
        CheckConstraint(
            "base_commit_hash IS NULL OR (length(base_commit_hash) >= 7 AND length(base_commit_hash) <= 40)",
            name="ck_validation_runs_commit_len",
        ),
        CheckConstraint(
            "(handoff_payload_sha256 IS NULL OR length(handoff_payload_sha256) = 64) "
            "AND (checkout_manifest_sha256 IS NULL OR length(checkout_manifest_sha256) = 64) "
            "AND (patched_diff_sha256 IS NULL OR length(patched_diff_sha256) = 64)",
            name="ck_validation_runs_sha256_len",
        ),
        _json_size_check("warnings", MAX_VALIDATION_MEDIUM_JSON_BYTES, name="ck_validation_runs_warnings_bytes"),
        _json_size_check("decision_reasons", MAX_VALIDATION_MEDIUM_JSON_BYTES, name="ck_validation_runs_reasons_bytes"),
        Index(
            "uq_validation_runs_active_proposal_version",
            "proposal_id",
            "patch_version_id",
            unique=True,
            postgresql_nulls_not_distinct=True,
            postgresql_where=text(
                "status IN ('REQUESTED', 'PACKAGE_VERIFICATION', 'SANDBOX_PROVISIONING', "
                "'BASELINE_TESTING', 'PATCH_APPLICATION', 'REGRESSION_TESTING', "
                "'FULL_TESTING', 'SECURITY_SCANNING', 'RESULT_ANALYSIS', 'CLEANUP')"
            ),
            sqlite_where=text(
                "status IN ('REQUESTED', 'PACKAGE_VERIFICATION', 'SANDBOX_PROVISIONING', "
                "'BASELINE_TESTING', 'PATCH_APPLICATION', 'REGRESSION_TESTING', "
                "'FULL_TESTING', 'SECURITY_SCANNING', 'RESULT_ANALYSIS', 'CLEANUP')"
            ),
        ),
        Index("ix_validation_runs_proposal_created", "proposal_id", "created_at"),
        Index("ix_validation_runs_status_created", "status", "created_at"),
        Index("ix_validation_runs_requested_by_created", "requested_by", "created_at"),
        Index("ix_validation_runs_repo_status", "repository_id", "status"),
        Index("ix_validation_runs_retry_of", "retry_of_run_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    retry_of_run_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=True
    )
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=False
    )
    incident_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    repository_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("repositories.id", ondelete="RESTRICT"), nullable=True
    )
    base_commit_hash: Mapped[str | None] = mapped_column(String(40), nullable=True)
    profile_name: Mapped[str] = mapped_column(String(64), nullable=False)
    isolation_mode: Mapped[str] = mapped_column(
        String(64), nullable=False, default="unverified", server_default="unverified"
    )
    development_only_isolation: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    status: Mapped[ValidationLifecycleStatus] = mapped_column(
        _enum_type(ValidationLifecycleStatus, name="validation_lifecycle_status"),
        nullable=False,
        default=ValidationLifecycleStatus.REQUESTED,
        server_default=ValidationLifecycleStatus.REQUESTED.value,
    )
    outcome: Mapped[ValidationOutcome | None] = mapped_column(
        _enum_type(ValidationOutcome, name="validation_outcome"),
        nullable=True,
    )
    handoff_payload_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    checkout_manifest_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    patched_diff_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    requested_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    is_test: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    error_class: Mapped[str | None] = mapped_column(String(255), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    warnings: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    decision_reasons: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class SandboxExecution(Base):
    __tablename__ = "sandbox_executions"
    __table_args__ = (
        CheckConstraint(
            "duration_ms >= 0 AND cleanup_attempts >= 0",
            name="ck_sandbox_executions_nonnegative",
        ),
        CheckConstraint(
            "log_sha256 IS NULL OR length(log_sha256) = 64",
            name="ck_sandbox_executions_log_sha256_len",
        ),
        _json_size_check("inspect_snapshot", MAX_VALIDATION_MEDIUM_JSON_BYTES, name="ck_sandbox_exec_inspect_bytes"),
        _text_size_check("stdout_excerpt", MAX_SANDBOX_LOG_EXCERPT_BYTES, name="ck_sandbox_exec_stdout_bytes"),
        _text_size_check("stderr_excerpt", MAX_SANDBOX_LOG_EXCERPT_BYTES, name="ck_sandbox_exec_stderr_bytes"),
        Index("ix_sandbox_executions_run_created", "validation_run_id", "created_at"),
        Index("ix_sandbox_executions_status_expires", "status", "expires_at"),
        Index("ix_sandbox_executions_container_id", "container_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    stage_name: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_name: Mapped[str] = mapped_column(String(64), nullable=False)
    image_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    isolation_mode: Mapped[str] = mapped_column(String(64), nullable=False)
    development_only_isolation: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    container_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    workspace_volume_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[SandboxExecutionStatus] = mapped_column(
        _enum_type(SandboxExecutionStatus, name="sandbox_execution_status"),
        nullable=False,
        default=SandboxExecutionStatus.PROVISIONING,
        server_default=SandboxExecutionStatus.PROVISIONING.value,
    )
    inspect_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    inspect_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    oom_killed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    timed_out: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    stdout_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    stderr_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    log_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    log_truncated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    cleanup_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    cleanup_error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    cleaned_up_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class TestExecution(Base):
    __test__ = False
    __tablename__ = "test_executions"
    __table_args__ = (
        UniqueConstraint("validation_run_id", "run_kind", name="uq_test_executions_run_kind"),
        CheckConstraint(
            "tests_collected >= 0 AND tests_passed >= 0 AND tests_failed >= 0 "
            "AND tests_errored >= 0 AND tests_skipped >= 0 AND duration_ms >= 0",
            name="ck_test_executions_nonnegative",
        ),
        CheckConstraint(
            "junit_sha256 IS NULL OR length(junit_sha256) = 64",
            name="ck_test_executions_junit_sha256_len",
        ),
        Index("ix_test_executions_run_created", "validation_run_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    sandbox_execution_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("sandbox_executions.id", ondelete="RESTRICT"), nullable=True
    )
    run_kind: Mapped[TestRunKind] = mapped_column(
        _enum_type(TestRunKind, name="test_run_kind"),
        nullable=False,
    )
    classification: Mapped[RegressionClassification] = mapped_column(
        _enum_type(RegressionClassification, name="regression_classification"),
        nullable=False,
    )
    tests_collected: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    tests_passed: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    tests_failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    tests_errored: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    tests_skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    junit_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(String(2000), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class TestCaseResult(Base):
    __test__ = False
    __tablename__ = "test_case_results"
    __table_args__ = (
        CheckConstraint("duration_ms >= 0", name="ck_test_case_results_duration_nonneg"),
        Index("ix_test_case_results_exec_outcome", "test_execution_id", "outcome"),
        Index("ix_test_case_results_run_node", "validation_run_id", "node_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    test_execution_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("test_executions.id", ondelete="RESTRICT"), nullable=False
    )
    node_id: Mapped[str] = mapped_column(String(512), nullable=False)
    classname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    test_name: Mapped[str] = mapped_column(String(255), nullable=False)
    outcome: Mapped[TestCaseOutcome] = mapped_column(
        _enum_type(TestCaseOutcome, name="test_case_outcome"),
        nullable=False,
    )
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    failure_type: Mapped[str | None] = mapped_column(String(255), nullable=True)
    message: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    __table_args__ = (
        CheckConstraint(
            "(start_line IS NULL OR start_line >= 1) AND (end_line IS NULL OR end_line >= 1)",
            name="ck_security_findings_lines_pos",
        ),
        CheckConstraint("length(fingerprint) = 64", name="ck_security_findings_fingerprint_len"),
        Index("ix_security_findings_run_status_sev", "validation_run_id", "comparison_status", "severity"),
        Index("ix_security_findings_run_fingerprint", "validation_run_id", "fingerprint"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    sandbox_execution_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("sandbox_executions.id", ondelete="RESTRICT"), nullable=True
    )
    scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity: Mapped[FindingSeverity] = mapped_column(
        _enum_type(FindingSeverity, name="security_finding_severity"),
        nullable=False,
    )
    comparison_status: Mapped[FindingComparisonStatus] = mapped_column(
        _enum_type(FindingComparisonStatus, name="finding_comparison_status"),
        nullable=False,
    )
    description: Mapped[str] = mapped_column(String(2000), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    scanner_version: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SandboxAuditEvent(Base):
    __tablename__ = "sandbox_audit_events"
    __table_args__ = (
        CheckConstraint(
            "step_index >= 0 AND input_bytes >= 0 AND output_bytes >= 0 AND duration_ms >= 0",
            name="ck_sandbox_audit_events_nonnegative",
        ),
        CheckConstraint(
            "length(input_sha256) = 64 AND length(output_sha256) = 64",
            name="ck_sandbox_audit_events_sha256_len",
        ),
        Index("ix_sandbox_audit_events_run_step", "validation_run_id", "step_index"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    sandbox_execution_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("sandbox_executions.id", ondelete="RESTRICT"), nullable=True
    )
    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    stage_name: Mapped[str] = mapped_column(String(100), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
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


class ValidationReport(Base):
    __tablename__ = "validation_reports"
    __table_args__ = (
        UniqueConstraint("validation_run_id", name="uq_validation_reports_run_id"),
        ForeignKeyConstraint(
            ["validation_run_id", "proposal_id", "patch_version_id"],
            ["validation_runs.id", "validation_runs.proposal_id", "validation_runs.patch_version_id"],
            ondelete="RESTRICT",
            name="fk_validation_reports_run_proposal_version",
        ),
        CheckConstraint("length(report_sha256) = 64", name="ck_validation_reports_sha256_len"),
        _json_size_check("report_payload", MAX_VALIDATION_REPORT_JSON_BYTES, name="ck_validation_reports_payload_bytes"),
        _json_size_check("scanner_manifest", MAX_VALIDATION_MEDIUM_JSON_BYTES, name="ck_validation_reports_manifest_bytes"),
        Index("ix_validation_reports_proposal_created", "proposal_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=False
    )
    outcome: Mapped[ValidationOutcome] = mapped_column(
        _enum_type(ValidationOutcome, name="validation_report_outcome"),
        nullable=False,
    )
    isolation_mode: Mapped[str] = mapped_column(String(64), nullable=False)
    development_only_isolation: Mapped[bool] = mapped_column(Boolean, nullable=False)
    report_version: Mapped[str] = mapped_column(
        String(64), nullable=False, default="phase6-report-v1", server_default="phase6-report-v1"
    )
    report_payload: Mapped[dict[str, Any]] = mapped_column(JSON_TYPE, nullable=False)
    report_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    scanner_manifest: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ExecutionLifecycleHistory(Base):
    __tablename__ = "execution_lifecycle_history"
    __table_args__ = (
        CheckConstraint("actor_type IN ('SYSTEM', 'USER')", name="ck_exec_lifecycle_actor_type"),
        Index("ix_exec_lifecycle_run_created", "validation_run_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    from_status: Mapped[ValidationLifecycleStatus | None] = mapped_column(
        _enum_type(ValidationLifecycleStatus, name="exec_lifecycle_from_status"),
        nullable=True,
    )
    to_status: Mapped[ValidationLifecycleStatus] = mapped_column(
        _enum_type(ValidationLifecycleStatus, name="exec_lifecycle_to_status"),
        nullable=False,
    )
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    trigger: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
