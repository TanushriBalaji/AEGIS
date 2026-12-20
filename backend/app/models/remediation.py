"""Phase 5 Remediation Proposal Engine persistence models.

All JSONB byte-cap checks are PostgreSQL-specific so the in-memory SQLite unit
test schema remains portable. No declarative class defines a column named
``metadata``. All foreign keys use ``ondelete="RESTRICT"``.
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
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base

JSON_TYPE = JSON().with_variant(JSONB(astext_type=Text()), "postgresql")

MAX_REMEDIATION_SMALL_JSON_BYTES = 8_192
MAX_REMEDIATION_MEDIUM_JSON_BYTES = 16_384
MAX_REMEDIATION_LARGE_JSON_BYTES = 32_768
MAX_REMEDIATION_EDITS_JSON_BYTES = 65_536
MAX_UNIFIED_DIFF_BYTES = 131_072
MAX_TEST_CODE_BYTES = 131_072
MAX_PATCH_ARTIFACT_BYTES = 262_144


class ProposalStatus(str, Enum):
    REQUESTED = "REQUESTED"
    ELIGIBILITY_CHECK = "ELIGIBILITY_CHECK"
    PLANNING = "PLANNING"
    GENERATING = "GENERATING"
    TEST_GENERATING = "TEST_GENERATING"
    VALIDATING = "VALIDATING"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    VALIDATED_FOR_SANDBOX = "VALIDATED_FOR_SANDBOX"
    REJECTED = "REJECTED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    SUPERSEDED = "SUPERSEDED"


class EligibilityStatus(str, Enum):
    ELIGIBLE = "ELIGIBLE"
    NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
    REPOSITORY_VERSION_MISMATCH = "REPOSITORY_VERSION_MISMATCH"
    INSUFFICIENT_CONFIDENCE = "INSUFFICIENT_CONFIDENCE"
    SECURITY_RESTRICTED = "SECURITY_RESTRICTED"
    INVESTIGATION_INCOMPLETE = "INVESTIGATION_INCOMPLETE"
    REJECTED = "REJECTED"


class RemediationRiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class PatchArtifactType(str, Enum):
    UNIFIED_DIFF = "UNIFIED_DIFF"
    PATCHED_FILE = "PATCHED_FILE"
    HANDOFF_MANIFEST = "HANDOFF_MANIFEST"


class ValidationStage(str, Enum):
    DIFF_CONSTRUCTION = "DIFF_CONSTRUCTION"
    PATH_VALIDATION = "PATH_VALIDATION"
    BASE_VERIFICATION = "BASE_VERIFICATION"
    IN_MEMORY_APPLY = "IN_MEMORY_APPLY"
    SCOPE_VALIDATION = "SCOPE_VALIDATION"
    SYNTAX_VALIDATION = "SYNTAX_VALIDATION"
    SECURITY_SCAN = "SECURITY_SCAN"
    QUALITY_CHECK = "QUALITY_CHECK"
    REGRESSION_TEST_VALIDATION = "REGRESSION_TEST_VALIDATION"


class LifecycleActorType(str, Enum):
    SYSTEM = "SYSTEM"
    USER = "USER"


class ReviewDecision(str, Enum):
    ACCEPT_FOR_SANDBOX = "ACCEPT_FOR_SANDBOX"
    REJECT = "REJECT"
    COMMENT = "COMMENT"
    SECURITY_OVERRIDE = "SECURITY_OVERRIDE"


ACTIVE_PROPOSAL_STATUSES: tuple[ProposalStatus, ...] = (
    ProposalStatus.REQUESTED,
    ProposalStatus.ELIGIBILITY_CHECK,
    ProposalStatus.PLANNING,
    ProposalStatus.GENERATING,
    ProposalStatus.TEST_GENERATING,
    ProposalStatus.VALIDATING,
    ProposalStatus.REVIEW_REQUIRED,
)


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
        f"octet_length({column_name}) <= {max_bytes}",
        name=name,
    ).ddl_if(dialect="postgresql")


class RemediationProposal(Base):
    __tablename__ = "remediation_proposals"
    __table_args__ = (
        CheckConstraint(
            "base_commit_hash IS NULL OR (length(base_commit_hash) >= 7 AND length(base_commit_hash) <= 40)",
            name="ck_remediation_proposals_commit_len",
        ),
        CheckConstraint(
            "current_version_number >= 0 AND prompt_tokens >= 0 AND completion_tokens >= 0 "
            "AND total_tokens >= 0 AND llm_calls >= 0 AND graph_steps >= 0 AND estimated_cost_usd >= 0",
            name="ck_remediation_proposals_nonnegative_usage",
        ),
        Index(
            "uq_remediation_proposals_active_scope",
            "incident_id",
            "hypothesis_id",
            "base_commit_hash",
            unique=True,
            postgresql_nulls_not_distinct=True,
            postgresql_where=text(
                "status IN ('REQUESTED', 'ELIGIBILITY_CHECK', 'PLANNING', "
                "'GENERATING', 'TEST_GENERATING', 'VALIDATING', 'REVIEW_REQUIRED')"
            ),
            sqlite_where=text(
                "status IN ('REQUESTED', 'ELIGIBILITY_CHECK', 'PLANNING', "
                "'GENERATING', 'TEST_GENERATING', 'VALIDATING', 'REVIEW_REQUIRED')"
            ),
        ),
        Index("ix_remediation_proposals_incident_created", "incident_id", "created_at"),
        Index("ix_remediation_proposals_investigation_created", "investigation_id", "created_at"),
        Index("ix_remediation_proposals_status_created", "status", "created_at"),
        Index("ix_remediation_proposals_requested_by_created", "requested_by", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    hypothesis_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("investigation_hypotheses.id", ondelete="RESTRICT"), nullable=True
    )
    repository_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("repositories.id", ondelete="RESTRICT"), nullable=True
    )
    base_commit_hash: Mapped[str | None] = mapped_column(String(40), nullable=True)
    status: Mapped[ProposalStatus] = mapped_column(
        _enum_type(ProposalStatus, name="remediation_proposal_status"),
        nullable=False,
        default=ProposalStatus.REQUESTED,
        server_default=ProposalStatus.REQUESTED.value,
    )
    eligibility_status: Mapped[EligibilityStatus | None] = mapped_column(
        _enum_type(EligibilityStatus, name="remediation_eligibility_status"),
        nullable=True,
    )
    eligibility_reason: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    security_override_by: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    security_override_reason: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    current_version_number: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    risk_level: Mapped[RemediationRiskLevel | None] = mapped_column(
        _enum_type(RemediationRiskLevel, name="remediation_risk_level"),
        nullable=True,
    )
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
    graph_version: Mapped[str] = mapped_column(
        String(64), nullable=False, default="phase5-graph-v1", server_default="phase5-graph-v1"
    )
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    total_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    llm_calls: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    graph_steps: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    estimated_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class RemediationPlan(Base):
    __tablename__ = "remediation_plans"
    __table_args__ = (
        UniqueConstraint("proposal_id", "version_number", name="uq_remediation_plans_proposal_version"),
        CheckConstraint("version_number >= 1", name="ck_remediation_plans_version_pos"),
        CheckConstraint(
            "length(base_commit_hash) >= 7 AND length(base_commit_hash) <= 40",
            name="ck_remediation_plans_commit_len",
        ),
        CheckConstraint("length(plan_sha256) = 64", name="ck_remediation_plans_sha256_len"),
        _json_size_check("allowed_files", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_remediation_plans_files_bytes"),
        _json_size_check("target_symbols", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_remediation_plans_symbols_bytes"),
        _json_size_check("file_justifications", MAX_REMEDIATION_LARGE_JSON_BYTES, name="ck_remediation_plans_justif_bytes"),
        _json_size_check("out_of_scope", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_remediation_plans_oos_bytes"),
        _json_size_check("side_effects", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_remediation_plans_side_fx_bytes"),
        _json_size_check("security_considerations", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_remediation_plans_sec_bytes"),
        _json_size_check("test_requirements", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_remediation_plans_tests_bytes"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    base_commit_hash: Mapped[str] = mapped_column(String(40), nullable=False)
    summary: Mapped[str] = mapped_column(String(2000), nullable=False)
    allowed_files: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    target_symbols: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    file_justifications: Mapped[dict[str, str]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    out_of_scope: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    expected_behavior: Mapped[str] = mapped_column(String(4000), nullable=False)
    side_effects: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    security_considerations: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    test_requirements: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    plan_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class PatchVersion(Base):
    __tablename__ = "patch_versions"
    __table_args__ = (
        UniqueConstraint("proposal_id", "version_number", name="uq_patch_versions_proposal_version"),
        CheckConstraint("version_number >= 1", name="ck_patch_versions_version_pos"),
        CheckConstraint(
            "length(base_commit_hash) >= 7 AND length(base_commit_hash) <= 40",
            name="ck_patch_versions_commit_len",
        ),
        CheckConstraint(
            "length(diff_sha256) = 64 AND length(version_sha256) = 64",
            name="ck_patch_versions_sha256_len",
        ),
        CheckConstraint(
            "changed_lines_count >= 0 AND patch_bytes >= 0 AND risk_score >= 0 AND risk_score <= 1 "
            "AND prompt_tokens >= 0 AND completion_tokens >= 0 AND total_tokens >= 0 AND estimated_cost_usd >= 0",
            name="ck_patch_versions_nonnegative",
        ),
        _text_size_check("unified_diff", MAX_UNIFIED_DIFF_BYTES, name="ck_patch_versions_diff_bytes"),
        _json_size_check("structured_edits", MAX_REMEDIATION_EDITS_JSON_BYTES, name="ck_patch_versions_edits_bytes"),
        _json_size_check("changed_files", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_patch_versions_files_bytes"),
        _json_size_check("risk_assessment", MAX_REMEDIATION_LARGE_JSON_BYTES, name="ck_patch_versions_risk_bytes"),
        _json_size_check("uncertainties", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_patch_versions_uncert_bytes"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    plan_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("remediation_plans.id", ondelete="RESTRICT"), nullable=True
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    base_commit_hash: Mapped[str] = mapped_column(String(40), nullable=False)
    provider_name: Mapped[str] = mapped_column(String(64), nullable=False)
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    prompt_version: Mapped[str] = mapped_column(String(64), nullable=False)
    structured_edits: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    unified_diff: Mapped[str] = mapped_column(Text, nullable=False)
    diff_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    changed_files: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    changed_lines_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    patch_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    risk_level: Mapped[RemediationRiskLevel] = mapped_column(
        _enum_type(RemediationRiskLevel, name="patch_version_risk_level"),
        nullable=False,
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    risk_assessment: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    uncertainties: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    expected_behavior: Mapped[str] = mapped_column(String(4000), nullable=False)
    validation_passed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    total_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    estimated_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    version_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class PatchArtifact(Base):
    __tablename__ = "patch_artifacts"
    __table_args__ = (
        CheckConstraint(
            "operation IN ('modify', 'add', 'diff', 'manifest')",
            name="ck_patch_artifacts_operation",
        ),
        CheckConstraint("content_bytes >= 0", name="ck_patch_artifacts_bytes_nonneg"),
        CheckConstraint("length(sha256) = 64", name="ck_patch_artifacts_sha256_len"),
        _text_size_check("content", MAX_PATCH_ARTIFACT_BYTES, name="ck_patch_artifacts_content_bytes"),
        Index("ix_patch_artifacts_version_type", "patch_version_id", "artifact_type"),
        Index("ix_patch_artifacts_proposal_created", "proposal_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=False
    )
    artifact_type: Mapped[PatchArtifactType] = mapped_column(
        _enum_type(PatchArtifactType, name="patch_artifact_type"),
        nullable=False,
    )
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    operation: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RegressionTestArtifact(Base):
    __tablename__ = "regression_test_artifacts"
    __table_args__ = (
        UniqueConstraint("patch_version_id", "test_id", name="uq_regression_tests_version_test_id"),
        CheckConstraint("length(sha256) = 64", name="ck_regression_tests_sha256_len"),
        _text_size_check("code", MAX_TEST_CODE_BYTES, name="ck_regression_tests_code_bytes"),
        _json_size_check("fixtures", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_regression_tests_fixtures_bytes"),
        _json_size_check("dependencies", MAX_REMEDIATION_SMALL_JSON_BYTES, name="ck_regression_tests_deps_bytes"),
        _json_size_check("validation_issues", MAX_REMEDIATION_MEDIUM_JSON_BYTES, name="ck_regression_tests_issues_bytes"),
        Index("ix_regression_tests_proposal_version", "proposal_id", "patch_version_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=False
    )
    test_id: Mapped[str] = mapped_column(String(64), nullable=False)
    hypothesis_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("investigation_hypotheses.id", ondelete="RESTRICT"), nullable=True
    )
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    framework: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pytest", server_default="pytest"
    )
    defect_description: Mapped[str] = mapped_column(String(2000), nullable=False)
    expected_result: Mapped[str] = mapped_column(String(2000), nullable=False)
    why_reproduces: Mapped[str] = mapped_column(String(2000), nullable=False)
    code: Mapped[str] = mapped_column(Text, nullable=False)
    fixtures: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    dependencies: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    requires_phase6_verification: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    structural_valid: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    validation_issues: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class PatchValidationResult(Base):
    __tablename__ = "patch_validation_results"
    __table_args__ = (
        UniqueConstraint("patch_version_id", "stage", name="uq_patch_validation_version_stage"),
        CheckConstraint("stage_order >= 1 AND duration_ms >= 0", name="ck_patch_validation_bounds"),
        _json_size_check("findings", MAX_REMEDIATION_LARGE_JSON_BYTES, name="ck_patch_validation_findings_bytes"),
        Index("ix_patch_validation_proposal_version", "proposal_id", "patch_version_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=False
    )
    stage: Mapped[ValidationStage] = mapped_column(
        _enum_type(ValidationStage, name="patch_validation_stage"),
        nullable=False,
    )
    stage_order: Mapped[int] = mapped_column(Integer, nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    blocking: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    summary: Mapped[str] = mapped_column(String(1000), nullable=False)
    findings: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ProposalLifecycleHistory(Base):
    __tablename__ = "proposal_lifecycle_history"
    __table_args__ = (
        CheckConstraint("version_number >= 0", name="ck_proposal_lifecycle_version_nonneg"),
        Index("ix_proposal_lifecycle_proposal_created", "proposal_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=True
    )
    from_status: Mapped[ProposalStatus | None] = mapped_column(
        _enum_type(ProposalStatus, name="proposal_lifecycle_from_status"),
        nullable=True,
    )
    to_status: Mapped[ProposalStatus] = mapped_column(
        _enum_type(ProposalStatus, name="proposal_lifecycle_to_status"),
        nullable=False,
    )
    actor_type: Mapped[LifecycleActorType] = mapped_column(
        _enum_type(LifecycleActorType, name="proposal_lifecycle_actor_type"),
        nullable=False,
    )
    actor_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    trigger: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ProposalReview(Base):
    __tablename__ = "proposal_reviews"
    __table_args__ = (
        Index("ix_proposal_reviews_proposal_created", "proposal_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=True
    )
    reviewer_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    decision: Mapped[ReviewDecision] = mapped_column(
        _enum_type(ReviewDecision, name="proposal_review_decision"),
        nullable=False,
    )
    reason: Mapped[str] = mapped_column(String(2000), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RemediationToolAudit(Base):
    __tablename__ = "remediation_tool_audit"
    __table_args__ = (
        CheckConstraint(
            "step_index >= 0 AND input_bytes >= 0 AND output_bytes >= 0 AND duration_ms >= 0",
            name="ck_remediation_tool_audit_nonnegative",
        ),
        CheckConstraint(
            "length(input_sha256) = 64 AND length(output_sha256) = 64",
            name="ck_remediation_tool_audit_sha256_len",
        ),
        Index("ix_remediation_tool_audit_proposal_step", "proposal_id", "step_index"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=True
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
