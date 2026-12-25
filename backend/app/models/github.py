"""Phase 7 GitHub Integration and Pull Request Publishing persistence models (G2).

Security & schema invariants:
- No column stores tokens, private keys, or webhook secrets.
- No declarative class defines an attribute named ``metadata``.
- All foreign keys use ``ondelete="RESTRICT"``.
- All JSONB columns enforce PostgreSQL ``octet_length(col::text) <= MAX_BYTES`` checks.
- ``github_publications`` enforces:
  * one active publication per ``(github_repository_id, patch_version_id)`` via
    partial unique index ``uq_github_publications_active_repo_version`` with
    ``NULLS NOT DISTINCT``
  * unique ``(github_repository_id, branch_name)``
- ``github_publication_authorizations`` and ``github_audit_events`` are
  append-only in PostgreSQL (UPDATE / DELETE / TRUNCATE rejected by trigger).
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum as SAEnum,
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

MAX_GITHUB_JSON_BYTES = 16_384


class GitHubInstallationStatus(str, Enum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"


class WebhookDeliveryStatus(str, Enum):
    RECEIVED = "RECEIVED"
    PROCESSED = "PROCESSED"
    IGNORED = "IGNORED"
    FAILED = "FAILED"


class PublicationStatus(str, Enum):
    DRAFT = "DRAFT"
    ELIGIBILITY_CHECK = "ELIGIBILITY_CHECK"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    PUBLISHING = "PUBLISHING"
    PUBLISHED = "PUBLISHED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    CONFLICT = "CONFLICT"
    SUPERSEDED = "SUPERSEDED"


ACTIVE_PUBLICATION_STATUSES: tuple[PublicationStatus, ...] = (
    PublicationStatus.DRAFT,
    PublicationStatus.ELIGIBILITY_CHECK,
    PublicationStatus.AWAITING_APPROVAL,
    PublicationStatus.APPROVED,
    PublicationStatus.PUBLISHING,
)


class PublicationEligibilityOutcome(str, Enum):
    ELIGIBLE = "ELIGIBLE"
    INELIGIBLE = "INELIGIBLE"
    REQUIRES_ADDITIONAL_APPROVAL = "REQUIRES_ADDITIONAL_APPROVAL"
    STALE_VALIDATION = "STALE_VALIDATION"
    INTEGRITY_FAILURE = "INTEGRITY_FAILURE"
    REPOSITORY_UNAVAILABLE = "REPOSITORY_UNAVAILABLE"


class AuthorizationDecision(str, Enum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    REVOKED = "REVOKED"


class PullRequestState(str, Enum):
    OPEN = "OPEN"
    DRAFT = "DRAFT"
    CLOSED = "CLOSED"
    MERGED = "MERGED"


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


class GitHubInstallation(Base):
    __tablename__ = "github_installations"
    __table_args__ = (
        UniqueConstraint("github_installation_id", name="uq_github_installations_gh_id"),
        CheckConstraint("github_installation_id > 0", name="ck_github_installations_gh_id_pos"),
        _json_size_check(
            "permissions_snapshot",
            MAX_GITHUB_JSON_BYTES,
            name="ck_github_installations_perms_bytes",
        ),
        Index("ix_github_installations_status_created", "status", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    github_installation_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    account_login: Mapped[str] = mapped_column(String(255), nullable=False)
    account_type: Mapped[str] = mapped_column(String(32), nullable=False, default="Organization", server_default="Organization")
    status: Mapped[GitHubInstallationStatus] = mapped_column(
        _enum_type(GitHubInstallationStatus, name="github_installation_status"),
        nullable=False,
        default=GitHubInstallationStatus.ACTIVE,
        server_default=GitHubInstallationStatus.ACTIVE.value,
    )
    permissions_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    connected_by: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubRepository(Base):
    """Maps an immutable GitHub repository ID to an existing Phase 4-6 local ``repositories`` row."""

    __tablename__ = "github_repositories"
    __table_args__ = (
        UniqueConstraint("github_repo_id", name="uq_github_repositories_gh_repo_id"),
        UniqueConstraint("local_repository_id", name="uq_github_repositories_local_repo_id"),
        CheckConstraint("github_repo_id > 0", name="ck_github_repositories_gh_repo_id_pos"),
        Index("ix_github_repositories_installation_active", "installation_id", "is_active"),
        Index("ix_github_repositories_full_name", "full_name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    installation_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("github_installations.id", ondelete="RESTRICT"), nullable=False
    )
    github_repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    local_repository_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("repositories.id", ondelete="RESTRICT"), nullable=True
    )
    owner: Mapped[str] = mapped_column(String(255), nullable=False)
    repo_name: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(512), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(255), nullable=False, default="main", server_default="main")
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    connected_by: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubWebhookDelivery(Base):
    __tablename__ = "github_webhook_deliveries"
    __table_args__ = (
        UniqueConstraint("delivery_id", name="uq_github_webhook_deliveries_delivery_id"),
        CheckConstraint("length(payload_sha256) = 64", name="ck_github_webhook_deliveries_sha_len"),
        CheckConstraint("payload_bytes >= 0", name="ck_github_webhook_deliveries_bytes_nonneg"),
        Index("ix_github_webhook_deliveries_event_received", "event_name", "received_at"),
        Index("ix_github_webhook_deliveries_status_received", "status", "received_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    delivery_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_name: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str | None] = mapped_column(String(64), nullable=True)
    github_installation_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    github_repo_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[WebhookDeliveryStatus] = mapped_column(
        _enum_type(WebhookDeliveryStatus, name="github_webhook_delivery_status"),
        nullable=False,
        default=WebhookDeliveryStatus.RECEIVED,
        server_default=WebhookDeliveryStatus.RECEIVED.value,
    )
    error_class: Mapped[str | None] = mapped_column(String(255), nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class GitHubPublication(Base):
    """Idempotent publication workflow with step checkpoints and DB uniqueness invariants (D6).

    ``branch_name`` always embeds ``publication_key`` (enforced by
    ``ck_github_publications_branch_has_key``) so retained test rows never collide.
    """

    __tablename__ = "github_publications"
    __table_args__ = (
        UniqueConstraint("publication_key", name="uq_github_publications_key"),
        UniqueConstraint("github_repository_id", "branch_name", name="uq_github_publications_repo_branch"),
        ForeignKeyConstraint(
            ["validation_run_id", "proposal_id", "patch_version_id"],
            ["validation_runs.id", "validation_runs.proposal_id", "validation_runs.patch_version_id"],
            ondelete="RESTRICT",
            name="fk_github_publications_run_proposal_version",
        ),
        CheckConstraint(
            "position(publication_key in branch_name) > 0",
            name="ck_github_publications_branch_has_key",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "length(base_commit_sha) >= 7 AND length(base_commit_sha) <= 40",
            name="ck_github_publications_base_sha_len",
        ),
        CheckConstraint(
            "length(patch_sha256) = 64 AND length(report_sha256) = 64",
            name="ck_github_publications_hashes_len",
        ),
        CheckConstraint(
            "(published_commit_sha IS NULL OR (length(published_commit_sha) >= 7 AND length(published_commit_sha) <= 40)) "
            "AND (published_tree_sha IS NULL OR (length(published_tree_sha) >= 7 AND length(published_tree_sha) <= 40))",
            name="ck_github_publications_pub_shas_len",
        ),
        _json_size_check(
            "eligibility_reasons",
            MAX_GITHUB_JSON_BYTES,
            name="ck_github_publications_elig_reasons_bytes",
        ),
        Index(
            "uq_github_publications_active_repo_version",
            "github_repository_id",
            "patch_version_id",
            unique=True,
            postgresql_nulls_not_distinct=True,
            postgresql_where=text(
                "status IN ('DRAFT', 'ELIGIBILITY_CHECK', 'AWAITING_APPROVAL', 'APPROVED', 'PUBLISHING')"
            ),
            sqlite_where=text(
                "status IN ('DRAFT', 'ELIGIBILITY_CHECK', 'AWAITING_APPROVAL', 'APPROVED', 'PUBLISHING')"
            ),
        ),
        Index("ix_github_publications_status_created", "status", "created_at"),
        Index("ix_github_publications_proposal_created", "proposal_id", "created_at"),
        Index("ix_github_publications_requested_by_created", "requested_by", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    publication_key: Mapped[str] = mapped_column(String(64), nullable=False)
    github_repository_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("github_repositories.id", ondelete="RESTRICT"), nullable=False
    )
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    patch_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=False
    )
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    incident_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    status: Mapped[PublicationStatus] = mapped_column(
        _enum_type(PublicationStatus, name="github_publication_status"),
        nullable=False,
        default=PublicationStatus.DRAFT,
        server_default=PublicationStatus.DRAFT.value,
    )
    eligibility_outcome: Mapped[PublicationEligibilityOutcome | None] = mapped_column(
        _enum_type(PublicationEligibilityOutcome, name="github_publication_eligibility_outcome"),
        nullable=True,
    )
    eligibility_reasons: Mapped[list[str]] = mapped_column(
        JSON_TYPE, nullable=False, default=list, server_default=text("'[]'")
    )
    base_branch: Mapped[str] = mapped_column(String(255), nullable=False)
    base_commit_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    branch_name: Mapped[str] = mapped_column(String(255), nullable=False)
    patch_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    report_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    validation_outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    development_only_isolation: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    branch_created: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    commit_created: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    pr_created: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    published_commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    published_tree_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pr_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    requested_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    is_test: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    error_class: Mapped[str | None] = mapped_column(String(255), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubPublicationAuthorization(Base):
    """Immutable fact-bound human authorization decision (D5).

    Append-only in PostgreSQL (UPDATE/DELETE/TRUNCATE rejected by trigger);
    at most one APPROVED or REJECTED decision may exist per ``publication_id``
    (``uq_github_pub_auth_one_decision``). Revocation appends a ``REVOKED`` row.
    "Currently approved" is defined as an ``APPROVED`` row with no later
    ``REVOKED`` row, evaluated under a row lock (``SELECT ... FOR UPDATE`` on
    the parent ``github_publications`` row) at publish time.
    """

    __tablename__ = "github_publication_authorizations"
    __table_args__ = (
        CheckConstraint("github_repo_id > 0", name="ck_github_pub_auth_gh_repo_id_pos"),
        CheckConstraint(
            "length(base_commit_sha) >= 7 AND length(base_commit_sha) <= 40",
            name="ck_github_pub_auth_base_sha_len",
        ),
        CheckConstraint(
            "length(patch_sha256) = 64 AND length(report_sha256) = 64",
            name="ck_github_pub_auth_hashes_len",
        ),
        Index(
            "uq_github_pub_auth_one_decision",
            "publication_id",
            unique=True,
            postgresql_where=text("decision IN ('APPROVED', 'REJECTED')"),
            sqlite_where=text("decision IN ('APPROVED', 'REJECTED')"),
        ),
        Index("ix_github_pub_auth_pub_created", "publication_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    publication_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("github_publications.id", ondelete="RESTRICT"), nullable=False
    )
    decision: Mapped[AuthorizationDecision] = mapped_column(
        _enum_type(AuthorizationDecision, name="github_authorization_decision"),
        nullable=False,
    )
    github_repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    base_commit_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    patch_version_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("patch_versions.id", ondelete="RESTRICT"), nullable=False
    )
    patch_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    validation_run_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("validation_runs.id", ondelete="RESTRICT"), nullable=False
    )
    report_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    validation_outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    dev_isolation_acknowledged: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    actor_user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    reason: Mapped[str] = mapped_column(String(1000), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class GitHubPullRequest(Base):
    """Read-only observation mirror of a GitHub Pull Request opened by AEGIS (D8)."""

    __tablename__ = "github_pull_requests"
    __table_args__ = (
        UniqueConstraint("publication_id", name="uq_github_pull_requests_publication_id"),
        UniqueConstraint("github_pr_id", name="uq_github_pull_requests_gh_pr_id"),
        UniqueConstraint("github_repository_id", "pr_number", name="uq_github_pull_requests_repo_number"),
        CheckConstraint("github_pr_id > 0 AND pr_number > 0", name="ck_github_pull_requests_ids_pos"),
        CheckConstraint("NOT merged_externally OR state = 'MERGED'", name="ck_github_pull_requests_merged_state"),
        Index("ix_github_pull_requests_state_updated", "state", "updated_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    publication_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("github_publications.id", ondelete="RESTRICT"), nullable=False
    )
    github_repository_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("github_repositories.id", ondelete="RESTRICT"), nullable=False
    )
    github_pr_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    html_url: Mapped[str] = mapped_column(String(512), nullable=False)
    head_branch: Mapped[str] = mapped_column(String(255), nullable=False)
    head_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    base_branch: Mapped[str] = mapped_column(String(255), nullable=False)
    base_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    state: Mapped[PullRequestState] = mapped_column(
        _enum_type(PullRequestState, name="github_pull_request_state"),
        nullable=False,
        default=PullRequestState.DRAFT,
        server_default=PullRequestState.DRAFT.value,
    )
    review_state: Mapped[str] = mapped_column(String(64), nullable=False, default="PENDING", server_default="PENDING")
    checks_state: Mapped[str] = mapped_column(String(64), nullable=False, default="PENDING", server_default="PENDING")
    is_draft: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    merged_externally: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    merged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    github_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubPullRequestReview(Base):
    __tablename__ = "github_pull_request_reviews"
    __table_args__ = (
        UniqueConstraint("github_review_id", name="uq_github_pr_reviews_gh_review_id"),
        CheckConstraint("github_review_id > 0", name="ck_github_pr_reviews_gh_id_pos"),
        Index("ix_github_pr_reviews_pr_submitted", "pull_request_id", "submitted_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pull_request_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("github_pull_requests.id", ondelete="RESTRICT"), nullable=False
    )
    github_review_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    reviewer_login: Mapped[str] = mapped_column(String(255), nullable=False)
    state: Mapped[str] = mapped_column(String(64), nullable=False)
    commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubCheckRun(Base):
    __tablename__ = "github_check_runs"
    __table_args__ = (
        UniqueConstraint("github_check_run_id", name="uq_github_check_runs_gh_check_id"),
        CheckConstraint("github_check_run_id > 0", name="ck_github_check_runs_gh_id_pos"),
        Index("ix_github_check_runs_pr_sha", "pull_request_id", "head_sha"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pull_request_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("github_pull_requests.id", ondelete="RESTRICT"), nullable=False
    )
    github_check_run_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    head_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(64), nullable=False)
    conclusion: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubAuditEvent(Base):
    """Append-only audit trail for every sensitive Phase 7 action (D12)."""

    __tablename__ = "github_audit_events"
    __table_args__ = (
        CheckConstraint("actor_type IN ('USER', 'SYSTEM', 'WEBHOOK')", name="ck_github_audit_actor_type"),
        _json_size_check("details", MAX_GITHUB_JSON_BYTES, name="ck_github_audit_details_bytes"),
        Index("ix_github_audit_events_pub_created", "publication_id", "created_at"),
        Index("ix_github_audit_events_action_created", "action", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    installation_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("github_installations.id", ondelete="RESTRICT"), nullable=True
    )
    github_repository_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("github_repositories.id", ondelete="RESTRICT"), nullable=True
    )
    publication_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("github_publications.id", ondelete="RESTRICT"), nullable=True
    )
    pull_request_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("github_pull_requests.id", ondelete="RESTRICT"), nullable=True
    )
    details: Mapped[dict[str, Any]] = mapped_column(
        JSON_TYPE, nullable=False, default=dict, server_default=text("'{}'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
