"""Pure deterministic remediation eligibility policy (D3) with fail-closed base-commit derivation.

No LLM is ever involved in eligibility. The LLM's own ``model_self_certainty``
is never an input to this module.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.detection.clock import Clock
from app.investigation.git_runner import GitSecurityError, validate_commit_hash
from app.models.investigation import (
    InvestigationConfidence,
    InvestigationStatus,
    RepositoryIndexStatus,
)
from app.models.remediation import EligibilityStatus
from app.remediation.sensitive_policy import (
    PolicyConfig,
    SensitiveAreaEvaluation,
    evaluate_sensitive_areas,
)
from app.remediation.source_reader import VersionVerificationResult


@dataclass(frozen=True)
class BaseCommitDerivation:
    """Fail-closed result of deriving a single base commit from investigation citations."""

    commit_hash: str | None
    distinct_commits: tuple[str, ...]
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.commit_hash is not None and self.error is None


def derive_base_commit(
    *,
    hypothesis_code_references: Sequence[dict[str, Any]],
    source_code_evidence_commits: Sequence[str | None] = (),
) -> BaseCommitDerivation:
    """Derive base_commit_hash fail-closed from hypothesis code refs and SOURCE_CODE evidence.

    Fail-closed rules:
    - Collects every non-empty commit_hash from ``hypothesis_code_references`` and
      ``source_code_evidence_commits``.
    - Invalid commit hash format fails closed.
    - If zero commits are cited, fails closed.
    - If multiple distinct commits are cited (disagreement), fails closed so
      eligibility becomes ``REPOSITORY_VERSION_MISMATCH``.
    """
    raw_commits: list[str] = []
    for ref in hypothesis_code_references:
        if isinstance(ref, dict):
            c = ref.get("commit_hash")
            if isinstance(c, str) and c.strip():
                raw_commits.append(c.strip())
    for c in source_code_evidence_commits:
        if isinstance(c, str) and c.strip():
            raw_commits.append(c.strip())

    if not raw_commits:
        return BaseCommitDerivation(
            commit_hash=None,
            distinct_commits=(),
            error="No commit hash cited in hypothesis code references or SOURCE_CODE evidence.",
        )

    validated: set[str] = set()
    for raw in raw_commits:
        try:
            validated.add(validate_commit_hash(raw))
        except GitSecurityError:
            return BaseCommitDerivation(
                commit_hash=None,
                distinct_commits=tuple(sorted(set(raw_commits))),
                error=f"Invalid commit hash format cited: '{raw[:40]}'",
            )

    sorted_commits = tuple(sorted(validated))
    if len(sorted_commits) > 1:
        return BaseCommitDerivation(
            commit_hash=None,
            distinct_commits=sorted_commits,
            error=(
                "Cited commit hashes disagree across hypothesis code references and evidence: "
                + ", ".join(c[:12] for c in sorted_commits)
            ),
        )

    return BaseCommitDerivation(commit_hash=sorted_commits[0], distinct_commits=sorted_commits)


@dataclass(frozen=True)
class EligibilityInput:
    """Pure, self-contained input snapshot for deterministic D3 eligibility evaluation."""

    incident_id: int
    investigation_id: int
    investigation_incident_id: int
    investigation_status: InvestigationStatus
    hypothesis_id: int | None
    hypothesis_confidence: InvestigationConfidence | None
    has_confirm_root_cause_feedback: bool
    repository_id: int | None
    repository_index_status: RepositoryIndexStatus | None
    repository_indexed_commit: str | None
    cited_files: tuple[str, ...]
    cited_symbols: tuple[str, ...]
    base_commit_derivation: BaseCommitDerivation
    version_verification: VersionVerificationResult | None = None
    has_admin_security_override: bool = False
    policy: PolicyConfig | None = None


@dataclass(frozen=True)
class EligibilityDecision:
    """Deterministic eligibility decision with structured audit metadata."""

    status: EligibilityStatus
    eligible: bool
    reason: str
    evaluated_at: datetime
    base_commit_hash: str | None
    sensitive_evaluation: SensitiveAreaEvaluation | None = None
    missing_requirements: tuple[str, ...] = field(default_factory=tuple)


def evaluate_eligibility(inp: EligibilityInput, *, clock: Clock) -> EligibilityDecision:
    """Pure D3 eligibility policy evaluation (uses injected Clock, zero LLM input).

    Decision order:
    1. Investigation must belong to the requested incident -> else REJECTED.
    2. Investigation must be COMPLETED -> else INVESTIGATION_INCOMPLETE.
    3. Must have a selected validated hypothesis -> else NEEDS_MORE_EVIDENCE.
    4. Confidence must be HIGH, or MEDIUM with human CONFIRM_ROOT_CAUSE -> else INSUFFICIENT_CONFIDENCE.
    5. Must have cited files and a registered READY repository with indexed_commit -> else
       NEEDS_MORE_EVIDENCE / REPOSITORY_VERSION_MISMATCH.
    6. Fail-closed base-commit derivation must yield one commit -> else REPOSITORY_VERSION_MISMATCH.
    7. Version verification (exact match or verified ancestor with byte-identical cited files,
       and cited files/symbols exist at base_commit) must pass -> else REPOSITORY_VERSION_MISMATCH.
    8. Sensitive-area policy check: forbidden paths are always REJECTED; sensitive areas are
       SECURITY_RESTRICTED unless an admin security override is recorded.
    9. Otherwise -> ELIGIBLE.
    """
    now = clock.now()

    if inp.investigation_incident_id != inp.incident_id:
        return EligibilityDecision(
            status=EligibilityStatus.REJECTED,
            eligible=False,
            reason=(
                f"Investigation {inp.investigation_id} belongs to incident "
                f"{inp.investigation_incident_id}, not incident {inp.incident_id}."
            ),
            evaluated_at=now,
            base_commit_hash=None,
            missing_requirements=("investigation_incident_match",),
        )

    if inp.investigation_status != InvestigationStatus.COMPLETED:
        return EligibilityDecision(
            status=EligibilityStatus.INVESTIGATION_INCOMPLETE,
            eligible=False,
            reason=(
                f"Investigation {inp.investigation_id} is in status "
                f"'{inp.investigation_status.value}'; only COMPLETED investigations are eligible."
            ),
            evaluated_at=now,
            base_commit_hash=None,
            missing_requirements=("investigation_completed",),
        )

    if inp.hypothesis_id is None or inp.hypothesis_confidence is None:
        return EligibilityDecision(
            status=EligibilityStatus.NEEDS_MORE_EVIDENCE,
            eligible=False,
            reason="Investigation has no validated hypothesis to base a remediation proposal on.",
            evaluated_at=now,
            base_commit_hash=None,
            missing_requirements=("validated_hypothesis",),
        )

    if inp.hypothesis_confidence == InvestigationConfidence.HIGH:
        pass
    elif inp.hypothesis_confidence == InvestigationConfidence.MEDIUM:
        if not inp.has_confirm_root_cause_feedback:
            return EligibilityDecision(
                status=EligibilityStatus.INSUFFICIENT_CONFIDENCE,
                eligible=False,
                reason=(
                    "Hypothesis has deterministic confidence MEDIUM and lacks a human "
                    "CONFIRM_ROOT_CAUSE feedback record."
                ),
                evaluated_at=now,
                base_commit_hash=inp.base_commit_derivation.commit_hash,
                missing_requirements=("human_confirm_root_cause_feedback",),
            )
    else:
        return EligibilityDecision(
            status=EligibilityStatus.INSUFFICIENT_CONFIDENCE,
            eligible=False,
            reason=(
                f"Hypothesis deterministic confidence is '{inp.hypothesis_confidence.value}'; "
                "remediation requires HIGH, or MEDIUM with human CONFIRM_ROOT_CAUSE."
            ),
            evaluated_at=now,
            base_commit_hash=inp.base_commit_derivation.commit_hash,
            missing_requirements=("high_or_confirmed_medium_confidence",),
        )

    if not inp.cited_files:
        return EligibilityDecision(
            status=EligibilityStatus.NEEDS_MORE_EVIDENCE,
            eligible=False,
            reason="Selected hypothesis cites no repository source files.",
            evaluated_at=now,
            base_commit_hash=inp.base_commit_derivation.commit_hash,
            missing_requirements=("cited_source_files",),
        )

    if inp.repository_id is None:
        return EligibilityDecision(
            status=EligibilityStatus.NEEDS_MORE_EVIDENCE,
            eligible=False,
            reason="Investigation is not associated with a registered repository.",
            evaluated_at=now,
            base_commit_hash=inp.base_commit_derivation.commit_hash,
            missing_requirements=("registered_repository",),
        )

    if inp.repository_index_status != RepositoryIndexStatus.READY or not inp.repository_indexed_commit:
        status_str = inp.repository_index_status.value if inp.repository_index_status else "UNKNOWN"
        return EligibilityDecision(
            status=EligibilityStatus.REPOSITORY_VERSION_MISMATCH,
            eligible=False,
            reason=(
                f"Repository {inp.repository_id} is not READY with an indexed commit "
                f"(status={status_str})."
            ),
            evaluated_at=now,
            base_commit_hash=inp.base_commit_derivation.commit_hash,
            missing_requirements=("repository_ready_with_indexed_commit",),
        )

    if not inp.base_commit_derivation.ok:
        return EligibilityDecision(
            status=EligibilityStatus.REPOSITORY_VERSION_MISMATCH,
            eligible=False,
            reason=inp.base_commit_derivation.error or "Unable to derive a single base commit.",
            evaluated_at=now,
            base_commit_hash=None,
            missing_requirements=("unambiguous_base_commit",),
        )

    base_commit = inp.base_commit_derivation.commit_hash
    if inp.version_verification is None or not inp.version_verification.verified:
        reason = (
            inp.version_verification.reason
            if inp.version_verification is not None
            else "Repository version verification was not completed."
        )
        return EligibilityDecision(
            status=EligibilityStatus.REPOSITORY_VERSION_MISMATCH,
            eligible=False,
            reason=reason,
            evaluated_at=now,
            base_commit_hash=base_commit,
            missing_requirements=("verified_repository_version_and_symbols",),
        )

    sensitive_eval = evaluate_sensitive_areas(
        paths=inp.cited_files,
        symbols=inp.cited_symbols,
        policy=inp.policy,
    )
    if sensitive_eval.has_forbidden_paths:
        return EligibilityDecision(
            status=EligibilityStatus.REJECTED,
            eligible=False,
            reason=(
                "Cited files include forbidden paths that cannot be modified by Phase 5: "
                + ", ".join(sensitive_eval.matched_forbidden_paths)
            ),
            evaluated_at=now,
            base_commit_hash=base_commit,
            sensitive_evaluation=sensitive_eval,
            missing_requirements=("non_forbidden_target_paths",),
        )

    if sensitive_eval.is_restricted and not inp.has_admin_security_override:
        return EligibilityDecision(
            status=EligibilityStatus.SECURITY_RESTRICTED,
            eligible=False,
            reason=(
                f"{sensitive_eval.summary_reason}. "
                "An admin security override recorded in the audit trail is required."
            ),
            evaluated_at=now,
            base_commit_hash=base_commit,
            sensitive_evaluation=sensitive_eval,
            missing_requirements=("admin_security_override",),
        )

    return EligibilityDecision(
        status=EligibilityStatus.ELIGIBLE,
        eligible=True,
        reason="Investigation, confidence, repository version, and security policy checks passed.",
        evaluated_at=now,
        base_commit_hash=base_commit,
        sensitive_evaluation=sensitive_eval,
    )
