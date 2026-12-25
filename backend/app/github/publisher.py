"""Reconciliation-first GitHub Publishing Engine (D3, D4, D5, D6, D9).

Publishes a human-authorized, Phase 6-validated remediation patch strictly via
the GitHub Git Database API (blobs -> tree -> commit -> ref -> PR) with:
- Zero local Git clone or working-tree access
- Zero repository code execution
- Zero force-push, PATCH ref, merge, approve, or branch-protection calls
- Mandatory TOCTOU authorization & eligibility re-verification
- Mandatory reconciliation with GitHub state before every write/retry/resume
- Persisted step checkpoints (commit_created, branch_created, pr_created)
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.github.audit import record_github_audit_event
from app.github.auth import GitHubAuthError
from app.github.authorization import (
    AuthorizationRecord,
    BoundPublicationFacts,
    verify_active_authorization,
)
from app.github.branch_policy import BranchNameError, validate_branch_name
from app.github.client import (
    GitHubClient,
    GitHubPermanentError,
    GitHubTransientError,
)
from app.github.eligibility import (
    EligibilityInput,
    EligibilityPolicy,
    evaluate_publication_eligibility,
)
from app.github.lifecycle import (
    TERMINAL_PUBLICATION_STATUSES,
    validate_publication_transition,
)
from app.github.pr_body import PrBodyInput, build_pr_body
from app.models.detection import Incident
from app.models.github import (
    ACTIVE_PUBLICATION_STATUSES,
    GitHubInstallation,
    GitHubInstallationStatus,
    GitHubPublication,
    GitHubPublicationAuthorization,
    GitHubPullRequest,
    GitHubRepository,
    PublicationEligibilityOutcome,
    PublicationStatus,
    PullRequestState,
)
from app.models.investigation import Investigation, InvestigationHypothesis
from app.models.remediation import (
    PatchArtifact,
    PatchArtifactType,
    PatchVersion,
    RemediationPlan,
    RemediationProposal,
)
from app.models.user import User
from app.models.validation import ValidationOutcome, ValidationReport, ValidationRun
from app.remediation.diff_engine import (
    DiffParseError,
    parse_unified_diff,
    reapply_parsed_diff,
)
from app.sandbox.handoff_phase7 import build_phase7_signed_handoff

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]
CheckpointHook = Callable[[str], None]


@dataclass(frozen=True)
class PublishResult:
    publication_id: int
    final_status: PublicationStatus
    pr_number: int | None = None
    pr_url: str | None = None
    published_commit_sha: str | None = None
    reason_codes: tuple[str, ...] = ()
    skipped_already_terminal: bool = False


def _transition(pub: GitHubPublication, to_status: PublicationStatus) -> None:
    if pub.status == to_status:
        return
    validate_publication_transition(pub.status, to_status)
    pub.status = to_status


def _fail_terminal(
    db: Session,
    pub: GitHubPublication,
    *,
    to_status: PublicationStatus,
    action: str,
    reason_codes: tuple[str, ...],
    error_class: str,
    error_message: str,
    installation_id: int | None = None,
) -> PublishResult:
    if pub.status == PublicationStatus.APPROVED and to_status in (
        PublicationStatus.BLOCKED,
        PublicationStatus.FAILED,
        PublicationStatus.CONFLICT,
    ):
        _transition(pub, PublicationStatus.PUBLISHING)
    _transition(pub, to_status)
    pub.error_class = error_class[:255]
    pub.error_message = error_message[:1000]
    record_github_audit_event(
        db,
        correlation_id=pub.publication_key,
        actor_type="SYSTEM",
        action=action,
        outcome=to_status.value,
        installation_id=installation_id,
        github_repository_id=pub.github_repository_id,
        publication_id=pub.id,
        details={"reason_codes": list(reason_codes), "error_class": error_class},
    )
    db.commit()
    return PublishResult(
        publication_id=pub.id,
        final_status=to_status,
        pr_number=pub.pr_number,
        pr_url=pub.pr_url,
        published_commit_sha=pub.published_commit_sha,
        reason_codes=reason_codes,
    )


def _load_auth_records(
    db: Session,
    publication_id: int,
    *,
    development_only_isolation: bool,
) -> list[AuthorizationRecord]:
    rows = list(
        db.scalars(
            select(GitHubPublicationAuthorization)
            .where(GitHubPublicationAuthorization.publication_id == publication_id)
            .order_by(GitHubPublicationAuthorization.created_at.asc(), GitHubPublicationAuthorization.id.asc())
        )
    )
    user_roles: dict[int, str] = {}
    out: list[AuthorizationRecord] = []
    for row in rows:
        role = user_roles.get(row.actor_user_id)
        if role is None:
            u = db.get(User, row.actor_user_id)
            role = u.role if u is not None else "analyst"
            user_roles[row.actor_user_id] = role
        out.append(
            AuthorizationRecord(
                decision=row.decision,
                bound_facts=BoundPublicationFacts(
                    github_repo_id=row.github_repo_id,
                    base_commit_sha=row.base_commit_sha,
                    patch_version_id=row.patch_version_id,
                    patch_sha256=row.patch_sha256,
                    validation_run_id=row.validation_run_id,
                    report_sha256=row.report_sha256,
                    validation_outcome=row.validation_outcome,
                    development_only_isolation=development_only_isolation,
                ),
                dev_isolation_acknowledged=row.dev_isolation_acknowledged,
                actor_user_id=row.actor_user_id,
                actor_role=role,
                expires_at=row.expires_at,
                created_at=row.created_at,
            )
        )
    return out


def _is_binary_bytes(raw: bytes) -> bool:
    if b"\x00" in raw:
        return True
    try:
        raw.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def _build_phase6_handoff_for_recheck(
    run: ValidationRun,
    rep: ValidationReport,
    ver: PatchVersion,
    *,
    signing_key: str,
    now: datetime,
) -> dict[str, Any] | None:
    if run.outcome not in (ValidationOutcome.VERIFIED, ValidationOutcome.VERIFIED_WITH_WARNINGS):
        return None
    payload = dict(rep.report_payload or {})
    return build_phase7_signed_handoff(
        validation_run_id=run.id,
        proposal_id=run.proposal_id,
        patch_version_id=run.patch_version_id,
        incident_id=run.incident_id,
        investigation_id=run.investigation_id,
        repository_id=run.repository_id,
        base_commit_hash=run.base_commit_hash or ver.base_commit_hash,
        outcome=run.outcome,
        isolation_mode=run.isolation_mode,
        development_only_isolation=run.development_only_isolation,
        validated_patch_sha256=run.patched_diff_sha256 or ver.diff_sha256,
        checkout_manifest_sha256=run.checkout_manifest_sha256,
        report_sha256=rep.report_sha256,
        findings_summary=dict(payload.get("security_findings_summary") or {}),
        warnings=list(run.warnings or []),
        executed_scanners=list(payload.get("executed_scanners") or []),
        skipped_scanners=dict(payload.get("skipped_scanners") or {}),
        signing_key=signing_key,
        generated_at=now,
    )


def _check_still_authorized_fresh(
    session_factory: sessionmaker[Session],
    *,
    publication_id: int,
    current_facts: BoundPublicationFacts,
    clock: Clock,
) -> tuple[bool, tuple[str, ...]]:
    """Fresh DB read to detect mid-publish revocation or expiry before any GitHub write."""
    with session_factory() as fresh_db:
        records = _load_auth_records(
            fresh_db,
            publication_id,
            development_only_isolation=current_facts.development_only_isolation,
        )
        res = verify_active_authorization(records, current_facts=current_facts, clock=clock)
        return res.valid, res.reason_codes


def publish_github_publication(
    *,
    publication_id: int,
    session_factory: sessionmaker[Session],
    github_client: GitHubClient,
    cfg: Settings | None = None,
    clock: Clock | None = None,
    on_checkpoint: CheckpointHook | None = None,
) -> PublishResult:
    """Execute or resume a GitHub publication with reconciliation-first idempotency."""
    resolved_cfg = cfg or get_settings()
    clk: Clock = clock or (lambda: datetime.now(timezone.utc))
    now = clk()

    with session_factory() as db:
        # Row-lock on PostgreSQL (SELECT ... FOR UPDATE) for TOCTOU safety
        stmt = select(GitHubPublication).where(GitHubPublication.id == publication_id)
        bind = db.get_bind()
        if bind is not None and not str(getattr(bind, "url", "")).startswith("sqlite"):
            stmt = stmt.with_for_update()
        pub = db.scalar(stmt)
        if pub is None:
            raise ValueError(f"GitHubPublication {publication_id} not found")

        if pub.status in TERMINAL_PUBLICATION_STATUSES:
            return PublishResult(
                publication_id=pub.id,
                final_status=pub.status,
                pr_number=pub.pr_number,
                pr_url=pub.pr_url,
                published_commit_sha=pub.published_commit_sha,
                skipped_already_terminal=True,
            )

        gh_repo = db.get(GitHubRepository, pub.github_repository_id)
        inst = db.get(GitHubInstallation, gh_repo.installation_id) if gh_repo else None
        prop = db.get(RemediationProposal, pub.proposal_id)
        ver = db.get(PatchVersion, pub.patch_version_id)
        plan = db.get(RemediationPlan, ver.plan_id) if ver else None
        run = db.get(ValidationRun, pub.validation_run_id)
        rep = db.scalar(select(ValidationReport).where(ValidationReport.validation_run_id == pub.validation_run_id))
        inc = db.get(Incident, pub.incident_id)
        inv = db.get(Investigation, pub.investigation_id)
        hyp = db.scalar(
            select(InvestigationHypothesis)
            .where(InvestigationHypothesis.investigation_id == pub.investigation_id)
            .order_by(InvestigationHypothesis.rank.asc())
            .limit(1)
        )

        if not all((gh_repo, inst, prop, ver, plan, run, rep, inc, inv)):
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_missing_records",
                reason_codes=("MISSING_REQUIRED_RECORDS",),
                error_class="IntegrityError",
                error_message="One or more required Phase 4-7 records are missing.",
                installation_id=inst.id if inst else None,
            )
        assert gh_repo and inst and prop and ver and plan and run and rep and inc and inv

        # 1. Validate branch name (must include publication_key and safe chars)
        try:
            validate_branch_name(pub.branch_name, publication_key=pub.publication_key)
        except BranchNameError as exc:
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_invalid_branch",
                reason_codes=("INVALID_BRANCH_NAME",),
                error_class="BranchNameError",
                error_message=str(exc),
                installation_id=inst.id,
            )

        # 2. TOCTOU authorization verification against current DB facts
        current_facts = BoundPublicationFacts(
            github_repo_id=gh_repo.github_repo_id,
            base_commit_sha=ver.base_commit_hash,
            patch_version_id=ver.id,
            patch_sha256=ver.diff_sha256,
            validation_run_id=run.id,
            report_sha256=rep.report_sha256,
            validation_outcome=run.outcome.value if run.outcome else "",
            development_only_isolation=bool(run.development_only_isolation),
        )
        auth_records = _load_auth_records(
            db,
            pub.id,
            development_only_isolation=bool(run.development_only_isolation),
        )
        auth_check = verify_active_authorization(auth_records, current_facts=current_facts, clock=clk)
        if not auth_check.valid:
            if "AUTHORIZATION_REVOKED" in auth_check.reason_codes:
                target_st = PublicationStatus.REVOKED
            elif "AUTHORIZATION_EXPIRED" in auth_check.reason_codes:
                target_st = PublicationStatus.EXPIRED
            elif "AUTHORIZATION_REJECTED" in auth_check.reason_codes:
                target_st = PublicationStatus.REJECTED
            else:
                target_st = PublicationStatus.BLOCKED
            return _fail_terminal(
                db,
                pub,
                to_status=target_st,
                action="publish_authorization_invalid",
                reason_codes=auth_check.reason_codes,
                error_class="AuthorizationError",
                error_message=f"Authorization check failed: {', '.join(auth_check.reason_codes)}",
                installation_id=inst.id,
            )

        # 3. Check live GitHub installation & repository availability + remote base branch SHA
        gh_inst_id = inst.github_installation_id
        owner, repo_name = gh_repo.owner, gh_repo.repo_name
        try:
            remote_repo = github_client.get_repository(gh_inst_id, owner, repo_name)
            remote_base_ref = github_client.get_ref(gh_inst_id, owner, repo_name, f"heads/{pub.base_branch}")
        except (GitHubAuthError, GitHubPermanentError) as exc:
            status_code = getattr(exc, "status_code", None)
            if status_code in (401, 403, 404):
                return _fail_terminal(
                    db,
                    pub,
                    to_status=PublicationStatus.BLOCKED,
                    action="publish_repo_unavailable",
                    reason_codes=("REPOSITORY_UNAVAILABLE",),
                    error_class=type(exc).__name__,
                    error_message=str(exc),
                    installation_id=inst.id,
                )
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.FAILED,
                action="publish_github_permanent_error",
                reason_codes=("GITHUB_PERMANENT_ERROR",),
                error_class=type(exc).__name__,
                error_message=str(exc),
                installation_id=inst.id,
            )
        except GitHubTransientError:
            raise

        remote_base_sha = (
            str((remote_base_ref.get("object") or {}).get("sha") or "")
            if isinstance(remote_base_ref, dict)
            else None
        )
        if remote_repo.github_repo_id != gh_repo.github_repo_id:
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_repo_id_mismatch",
                reason_codes=("GITHUB_REPO_ID_MISMATCH",),
                error_class="IntegrityError",
                error_message="Remote GitHub repository ID does not match registered immutable ID.",
                installation_id=inst.id,
            )

        # 4. Re-derive D4 eligibility (including Phase 6 signed handoff, hashes, freshness, base drift)
        other_active = (
            db.scalar(
                select(GitHubPublication.id).where(
                    GitHubPublication.github_repository_id == pub.github_repository_id,
                    GitHubPublication.patch_version_id == pub.patch_version_id,
                    GitHubPublication.status.in_(ACTIVE_PUBLICATION_STATUSES),
                    GitHubPublication.id != pub.id,
                )
            )
            is not None
        )
        signing_key = resolved_cfg.remediation_handoff_signing_key or ""
        handoff_manifest = _build_phase6_handoff_for_recheck(
            run, rep, ver, signing_key=signing_key, now=now
        )
        elig = evaluate_publication_eligibility(
            EligibilityInput(
                installation_status=inst.status,
                repository_active=gh_repo.is_active,
                repository_archived=remote_repo.archived,
                has_other_active_publication=other_active,
                validation_status=run.status,
                validation_outcome=run.outcome,
                validation_finished_at=run.finished_at,
                development_only_isolation=bool(run.development_only_isolation),
                isolation_mode=run.isolation_mode,
                report_payload=rep.report_payload,
                report_sha256=rep.report_sha256,
                phase6_handoff_manifest=handoff_manifest,
                handoff_signing_key=signing_key,
                proposal_base_commit_sha=prop.base_commit_hash or "",
                patch_version_base_commit_sha=ver.base_commit_hash,
                validation_base_commit_sha=run.base_commit_hash or "",
                patch_version_diff_sha256=ver.diff_sha256,
                validation_patched_diff_sha256=run.patched_diff_sha256 or "",
                changed_files=list(ver.changed_files or []),
                plan_allowed_files=list(plan.allowed_files or []),
                remote_base_commit_sha=remote_base_sha,
            ),
            policy=EligibilityPolicy(
                allow_warnings=resolved_cfg.publish_allow_warnings,
                max_validation_age_hours=resolved_cfg.publish_max_validation_age_hours,
            ),
            clock=clk,
        )
        pub.eligibility_outcome = elig.outcome
        pub.eligibility_reasons = list(elig.reason_codes)

        if elig.outcome not in (
            PublicationEligibilityOutcome.ELIGIBLE,
            PublicationEligibilityOutcome.REQUIRES_ADDITIONAL_APPROVAL,
        ):
            if "BASE_BRANCH_MOVED" in elig.reason_codes:
                # Must be PUBLISHING to transition to CONFLICT, or move via APPROVED -> PUBLISHING -> CONFLICT
                if pub.status == PublicationStatus.APPROVED:
                    _transition(pub, PublicationStatus.PUBLISHING)
                return _fail_terminal(
                    db,
                    pub,
                    to_status=PublicationStatus.CONFLICT,
                    action="publish_base_moved",
                    reason_codes=elig.reason_codes,
                    error_class="BaseBranchMovedError",
                    error_message="Base branch moved since validation; refusing rebase or regeneration.",
                    installation_id=inst.id,
                )
            if pub.status == PublicationStatus.APPROVED:
                _transition(pub, PublicationStatus.PUBLISHING)
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_ineligible",
                reason_codes=elig.reason_codes,
                error_class="EligibilityError",
                error_message=f"Publication ineligible: {elig.outcome.value} ({', '.join(elig.reason_codes)})",
                installation_id=inst.id,
            )

        # 5. Transition to PUBLISHING and commit checkpoint
        if pub.status == PublicationStatus.APPROVED:
            _transition(pub, PublicationStatus.PUBLISHING)
            db.commit()

        # 6-8. Execute GitHub Git Database API reads, reconciliation, and writes.
        # Permanent 401/403/404/422 errors transition cleanly to BLOCKED/FAILED
        # (never blindly retried); transient errors propagate for worker retry + reconcile.
        try:
            return _execute_reconciled_publish_steps(
                db=db,
                session_factory=session_factory,
                github_client=github_client,
                pub=pub,
                gh_repo=gh_repo,
                inst=inst,
                prop=prop,
                ver=ver,
                plan=plan,
                run=run,
                rep=rep,
                inc=inc,
                inv=inv,
                hyp=hyp,
                current_facts=current_facts,
                clk=clk,
                on_checkpoint=on_checkpoint,
            )
        except (GitHubAuthError, GitHubPermanentError) as exc:
            status_code = getattr(exc, "status_code", None)
            if status_code in (401, 403, 404):
                return _fail_terminal(
                    db,
                    pub,
                    to_status=PublicationStatus.BLOCKED,
                    action="publish_github_auth_or_perm_error",
                    reason_codes=("GITHUB_AUTH_OR_PERMISSION_ERROR",),
                    error_class=type(exc).__name__,
                    error_message=str(exc),
                    installation_id=inst.id,
                )
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.FAILED,
                action="publish_github_permanent_error",
                reason_codes=("GITHUB_PERMANENT_ERROR",),
                error_class=type(exc).__name__,
                error_message=str(exc),
                installation_id=inst.id,
            )


def _execute_reconciled_publish_steps(
    *,
    db: Session,
    session_factory: sessionmaker[Session],
    github_client: GitHubClient,
    pub: GitHubPublication,
    gh_repo: GitHubRepository,
    inst: GitHubInstallation,
    prop: RemediationProposal,
    ver: PatchVersion,
    plan: RemediationPlan,
    run: ValidationRun,
    rep: ValidationReport,
    inc: Incident,
    inv: Investigation,
    hyp: InvestigationHypothesis | None,
    current_facts: BoundPublicationFacts,
    clk: Clock,
    on_checkpoint: CheckpointHook | None,
) -> PublishResult:
    gh_inst_id = inst.github_installation_id
    owner, repo_name = gh_repo.owner, gh_repo.repo_name
    # 6. Parse unified diff, verify scope, fetch base commit & files, reject symlinks/binaries, verify hashes
    try:
        parsed_diffs = parse_unified_diff(ver.unified_diff)
    except DiffParseError as exc:
        return _fail_terminal(
            db,
            pub,
            to_status=PublicationStatus.BLOCKED,
            action="publish_diff_parse_failed",
            reason_codes=("DIFF_PARSE_ERROR",),
            error_class="DiffParseError",
            error_message=str(exc),
            installation_id=inst.id,
        )

    allowed_files = {p.strip() for p in (plan.allowed_files or []) if p and p.strip()}
    expected_artifacts: dict[str, PatchArtifact] = {
        a.file_path: a
        for a in db.scalars(
            select(PatchArtifact).where(
                PatchArtifact.patch_version_id == ver.id,
                PatchArtifact.artifact_type == PatchArtifactType.PATCHED_FILE,
            )
        )
    }

    for fdiff in parsed_diffs:
        target_path = fdiff.new_path
        if target_path not in allowed_files:
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_out_of_scope",
                reason_codes=("OUT_OF_SCOPE_FILE",),
                error_class="ScopeViolationError",
                error_message=f"Patch modifies file outside authorized plan scope: {target_path}",
                installation_id=inst.id,
            )

    base_commit_obj = github_client.get_commit(gh_inst_id, owner, repo_name, pub.base_commit_sha)
    base_tree_sha = str((base_commit_obj.get("tree") or {}).get("sha") or "")
    if not base_tree_sha:
        return _fail_terminal(
            db,
            pub,
            to_status=PublicationStatus.FAILED,
            action="publish_missing_base_tree",
            reason_codes=("MISSING_BASE_TREE",),
            error_class="GitHubDataError",
            error_message="Base commit object missing tree SHA.",
            installation_id=inst.id,
        )

    base_files: dict[str, str] = {}
    for fdiff in parsed_diffs:
        if fdiff.old_path == "/dev/null":
            continue
        entry = github_client.get_file_entry(
            gh_inst_id, owner, repo_name, fdiff.old_path, ref=pub.base_commit_sha
        )
        if entry is None:
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_missing_base_file",
                reason_codes=("BASE_FILE_NOT_FOUND",),
                error_class="IntegrityError",
                error_message=f"Base file missing at commit {pub.base_commit_sha}: {fdiff.old_path}",
                installation_id=inst.id,
            )
        if entry.entry_type == "symlink":
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_symlink_rejected",
                reason_codes=("SYMLINK_REJECTED",),
                error_class="SecurityPolicyError",
                error_message=f"Refusing to modify symlink target: {fdiff.old_path}",
                installation_id=inst.id,
            )
        if entry.entry_type != "file" or entry.content is None or _is_binary_bytes(entry.content):
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_binary_rejected",
                reason_codes=("BINARY_FILE_REJECTED",),
                error_class="SecurityPolicyError",
                error_message=f"Refusing to modify non-text/binary file: {fdiff.old_path}",
                installation_id=inst.id,
            )
        base_files[fdiff.old_path] = entry.content.decode("utf-8")

    try:
        patched_files = reapply_parsed_diff(base_files, parsed_diffs)
    except DiffParseError as exc:
        return _fail_terminal(
            db,
            pub,
            to_status=PublicationStatus.BLOCKED,
            action="publish_diff_apply_failed",
            reason_codes=("DIFF_APPLY_FAILED",),
            error_class="DiffParseError",
            error_message=str(exc),
            installation_id=inst.id,
        )

    # Verify every resulting file SHA-256 matches Phase 5/6 validated patched-file hashes
    patched_bytes_map: dict[str, bytes] = {}
    patched_sha_map: dict[str, str] = {}
    for path, text_content in sorted(patched_files.items()):
        raw_bytes = text_content.encode("utf-8")
        if _is_binary_bytes(raw_bytes):
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_binary_output_rejected",
                reason_codes=("BINARY_FILE_REJECTED",),
                error_class="SecurityPolicyError",
                error_message=f"Patched file contains binary content: {path}",
                installation_id=inst.id,
            )
        computed_sha = hashlib.sha256(raw_bytes).hexdigest()
        artifact = expected_artifacts.get(path)
        if artifact is None or artifact.sha256 != computed_sha:
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.BLOCKED,
                action="publish_hash_mismatch",
                reason_codes=("PATCHED_FILE_HASH_MISMATCH",),
                error_class="IntegrityError",
                error_message=f"Reconstructed file SHA-256 mismatch for {path}",
                installation_id=inst.id,
            )
        patched_bytes_map[path] = raw_bytes
        patched_sha_map[path] = computed_sha

    # 7. MANDATORY RECONCILIATION-FIRST CHECK ON GITHUB STATE
    existing_ref = github_client.get_ref(gh_inst_id, owner, repo_name, f"heads/{pub.branch_name}")
    if existing_ref is not None:
        existing_sha = str((existing_ref.get("object") or {}).get("sha") or "")
        existing_commit = github_client.get_commit(gh_inst_id, owner, repo_name, existing_sha)
        parents = [str(p.get("sha") or "") for p in (existing_commit.get("parents") or [])]
        existing_tree_sha = str((existing_commit.get("tree") or {}).get("sha") or "")

        # Verify existing branch commit matches our exact expected parent & patched file contents
        matches_expected = False
        if parents == [pub.base_commit_sha]:
            if pub.published_commit_sha and pub.published_commit_sha == existing_sha:
                matches_expected = True
            else:
                # Reconcile after timeout: verify every patched file at existing_sha has exact validated SHA-256
                all_files_match = True
                for path, expected_sha in patched_sha_map.items():
                    fe = github_client.get_file_entry(gh_inst_id, owner, repo_name, path, ref=existing_sha)
                    if fe is None or fe.content is None:
                        all_files_match = False
                        break
                    if hashlib.sha256(fe.content).hexdigest() != expected_sha:
                        all_files_match = False
                        break
                matches_expected = all_files_match

        if not matches_expected:
            return _fail_terminal(
                db,
                pub,
                to_status=PublicationStatus.CONFLICT,
                action="publish_branch_conflict",
                reason_codes=("BRANCH_EXISTS_DIFFERENT_COMMIT",),
                error_class="BranchConflictError",
                error_message=f"Branch {pub.branch_name} already exists with a different commit ({existing_sha[:12]}).",
                installation_id=inst.id,
            )

        # Reconciled! Expected branch & commit already exist -> persist checkpoints & resume at PR step
        pub.commit_created = True
        pub.branch_created = True
        pub.published_commit_sha = existing_sha
        pub.published_tree_sha = existing_tree_sha
        db.commit()
    else:
        # Branch does not exist yet -> check mid-publish revocation before any Git write
        if on_checkpoint is not None:
            on_checkpoint("before_git_writes")
        still_ok, rev_reasons = _check_still_authorized_fresh(
            session_factory, publication_id=pub.id, current_facts=current_facts, clock=clk
        )
        if not still_ok:
            st = PublicationStatus.REVOKED if "AUTHORIZATION_REVOKED" in rev_reasons else PublicationStatus.BLOCKED
            return _fail_terminal(
                db,
                pub,
                to_status=st,
                action="publish_revoked_mid_flight",
                reason_codes=rev_reasons,
                error_class="AuthorizationRevokedError",
                error_message="Authorization revoked or invalidated before Git writes.",
                installation_id=inst.id,
            )

        if not pub.commit_created or not pub.published_commit_sha:
            # Create blobs -> tree -> single commit (sole parent = base_commit_sha, bot author)
            tree_entries: list[dict[str, str]] = []
            for path, raw_bytes in sorted(patched_bytes_map.items()):
                blob_sha = github_client.create_blob(gh_inst_id, owner, repo_name, raw_bytes)
                tree_entries.append(
                    {"path": path, "mode": "100644", "type": "blob", "sha": blob_sha}
                )
            tree_sha = github_client.create_tree(
                gh_inst_id,
                owner,
                repo_name,
                base_tree_sha=base_tree_sha,
                tree_entries=tree_entries,
            )
            commit_msg = (
                f"fix({inc.primary_service}): AEGIS remediation for incident #{inc.id}\n\n"
                f"Publication: {pub.publication_key}\n"
                f"Proposal: {prop.id} (patch version {ver.version_number})\n"
                f"Validation Run: {run.id} ({run.outcome.value if run.outcome else 'UNKNOWN'})\n"
                f"Patch SHA-256: {ver.diff_sha256}\n"
                f"Report SHA-256: {rep.report_sha256}\n"
            )
            commit_sha = github_client.create_commit(
                gh_inst_id,
                owner,
                repo_name,
                message=commit_msg,
                tree_sha=tree_sha,
                parent_sha=pub.base_commit_sha,
            )
            # Verify created commit & tree
            verified_commit = github_client.get_commit(gh_inst_id, owner, repo_name, commit_sha)
            v_parents = [str(p.get("sha") or "") for p in (verified_commit.get("parents") or [])]
            v_tree = str((verified_commit.get("tree") or {}).get("sha") or "")
            if v_parents != [pub.base_commit_sha] or v_tree != tree_sha:
                return _fail_terminal(
                    db,
                    pub,
                    to_status=PublicationStatus.FAILED,
                    action="publish_commit_verification_failed",
                    reason_codes=("COMMIT_VERIFICATION_FAILED",),
                    error_class="IntegrityError",
                    error_message="Created GitHub commit failed parent/tree verification.",
                    installation_id=inst.id,
                )
            pub.commit_created = True
            pub.published_commit_sha = commit_sha
            pub.published_tree_sha = tree_sha
            db.commit()

        # Check mid-publish revocation before creating branch ref
        if on_checkpoint is not None:
            on_checkpoint("after_commit_create")
        still_ok, rev_reasons = _check_still_authorized_fresh(
            session_factory, publication_id=pub.id, current_facts=current_facts, clock=clk
        )
        if not still_ok:
            st = PublicationStatus.REVOKED if "AUTHORIZATION_REVOKED" in rev_reasons else PublicationStatus.BLOCKED
            return _fail_terminal(
                db,
                pub,
                to_status=st,
                action="publish_revoked_before_ref",
                reason_codes=rev_reasons,
                error_class="AuthorizationRevokedError",
                error_message="Authorization revoked before branch creation.",
                installation_id=inst.id,
            )

        assert pub.published_commit_sha is not None
        github_client.create_ref(
            gh_inst_id,
            owner,
            repo_name,
            branch_name=pub.branch_name,
            sha=pub.published_commit_sha,
        )
        pub.branch_created = True
        db.commit()

    # 8. PR Reconciliation & Creation (never create duplicate PR)
    if on_checkpoint is not None:
        on_checkpoint("before_pr_create")
    still_ok, rev_reasons = _check_still_authorized_fresh(
        session_factory, publication_id=pub.id, current_facts=current_facts, clock=clk
    )
    if not still_ok:
        st = PublicationStatus.REVOKED if "AUTHORIZATION_REVOKED" in rev_reasons else PublicationStatus.BLOCKED
        return _fail_terminal(
            db,
            pub,
            to_status=st,
            action="publish_revoked_before_pr",
            reason_codes=rev_reasons,
            error_class="AuthorizationRevokedError",
            error_message="Authorization revoked before PR creation.",
            installation_id=inst.id,
        )

    existing_prs = github_client.list_pull_requests(
        gh_inst_id,
        owner,
        repo_name,
        head=f"{owner}:{pub.branch_name}",
        state="all",
    )
    if existing_prs:
        pr_data = existing_prs[0]
    else:
        assert pub.published_commit_sha is not None
        pr_title = f"[AEGIS] Guarded remediation for incident #{inc.id} ({pub.publication_key})"[:250]
        pr_body = build_pr_body(
            PrBodyInput(
                publication_key=pub.publication_key,
                incident_id=inc.id,
                incident_title=inc.title,
                primary_service=inc.primary_service,
                investigation_id=inv.id,
                root_cause_summary=hyp.summary if hyp else (inv.summary or "See investigation report."),
                proposal_id=prop.id,
                patch_version_id=ver.id,
                patch_version_number=ver.version_number,
                remediation_summary=plan.summary,
                risk_level=ver.risk_level.value,
                changed_files=list(ver.changed_files or []),
                validation_run_id=run.id,
                validation_outcome=run.outcome.value if run.outcome else "UNKNOWN",
                isolation_mode=run.isolation_mode,
                development_only_isolation=bool(run.development_only_isolation),
                validation_warnings=list(run.warnings or []),
                base_branch=pub.base_branch,
                base_commit_sha=pub.base_commit_sha,
                published_commit_sha=pub.published_commit_sha,
                patch_sha256=ver.diff_sha256,
                report_sha256=rep.report_sha256,
            )
        )
        pr_data = github_client.create_pull_request(
            gh_inst_id,
            owner,
            repo_name,
            title=pr_title,
            head=pub.branch_name,
            base=pub.base_branch,
            body=pr_body,
            draft=True,
        )

    pr_number = int(pr_data["number"])
    pr_url = str(pr_data.get("html_url") or "")
    gh_pr_id = int(pr_data["id"])
    is_draft = bool(pr_data.get("draft", True))
    pr_state = PullRequestState.DRAFT if is_draft else PullRequestState.OPEN

    existing_pr_row = db.scalar(
        select(GitHubPullRequest).where(GitHubPullRequest.publication_id == pub.id)
    )
    if existing_pr_row is None:
        pr_row = GitHubPullRequest(
            publication_id=pub.id,
            github_repository_id=pub.github_repository_id,
            github_pr_id=gh_pr_id,
            pr_number=pr_number,
            title=str(pr_data.get("title") or "")[:512],
            html_url=pr_url[:512],
            head_branch=pub.branch_name,
            head_sha=pub.published_commit_sha or "",
            base_branch=pub.base_branch,
            base_sha=pub.base_commit_sha,
            state=pr_state,
            is_draft=is_draft,
        )
        db.add(pr_row)
        db.flush()
        pr_row_id = pr_row.id
    else:
        pr_row_id = existing_pr_row.id

    pub.pr_created = True
    pub.pr_number = pr_number
    pub.pr_url = pr_url[:512]
    pub.published_at = clk()
    _transition(pub, PublicationStatus.PUBLISHED)
    record_github_audit_event(
        db,
        correlation_id=pub.publication_key,
        actor_type="SYSTEM",
        action="publish_completed",
        outcome=PublicationStatus.PUBLISHED.value,
        installation_id=inst.id,
        github_repository_id=pub.github_repository_id,
        publication_id=pub.id,
        pull_request_id=pr_row_id,
        details={
            "branch_name": pub.branch_name,
            "commit_sha": pub.published_commit_sha,
            "pr_number": pr_number,
            "reused_existing_pr": bool(existing_prs),
        },
    )
    db.commit()
    return PublishResult(
        publication_id=pub.id,
        final_status=PublicationStatus.PUBLISHED,
        pr_number=pr_number,
        pr_url=pr_url,
        published_commit_sha=pub.published_commit_sha,
        reason_codes=("PUBLISHED",),
    )
