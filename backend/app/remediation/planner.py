"""Deterministic Phase 5 remediation plan builder (persisted before generation)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import json
from typing import Any

from app.core.config import get_settings
from app.remediation.sensitive_policy import PolicyConfig, evaluate_sensitive_areas
from app.remediation.source_reader import SourceReadSecurityError, validate_safe_repo_path

_DEFAULT_OUT_OF_SCOPE: tuple[str, ...] = (
    "Any repository file not listed in allowed_files",
    "CI/CD workflows (.github/, .gitlab-ci.yml, .circleci/, Jenkinsfile)",
    "Dependency manifests and lockfiles (requirements.txt, pyproject.toml, package.json, lockfiles)",
    "Database migrations (alembic/versions/, migrations/)",
    "Deployment and infrastructure configs (Dockerfile, docker-compose, k8s/, terraform/)",
    "Secrets, environment files, and key/certificate files (.env, .pem, .key, secrets/)",
    "File deletions, repository mutations, and code execution",
)


@dataclass(frozen=True)
class RemediationPlanDraft:
    """Immutable remediation plan derived deterministically from a Phase 4 investigation."""

    base_commit_hash: str
    summary: str
    allowed_files: tuple[str, ...]
    target_symbols: tuple[str, ...]
    file_justifications: dict[str, str]
    out_of_scope: tuple[str, ...]
    expected_behavior: str
    side_effects: tuple[str, ...]
    security_considerations: tuple[str, ...]
    test_requirements: tuple[str, ...]
    plan_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_commit_hash": self.base_commit_hash,
            "summary": self.summary,
            "allowed_files": list(self.allowed_files),
            "target_symbols": list(self.target_symbols),
            "file_justifications": dict(self.file_justifications),
            "out_of_scope": list(self.out_of_scope),
            "expected_behavior": self.expected_behavior,
            "side_effects": list(self.side_effects),
            "security_considerations": list(self.security_considerations),
            "test_requirements": list(self.test_requirements),
            "plan_sha256": self.plan_sha256,
        }


def _compute_plan_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_remediation_plan(
    *,
    base_commit_hash: str,
    hypothesis_title: str,
    hypothesis_summary: str,
    code_references: Sequence[dict[str, Any]],
    recommended_actions: Sequence[str] = (),
    recommended_tests: Sequence[str] = (),
    max_files: int | None = None,
    policy: PolicyConfig | None = None,
) -> RemediationPlanDraft:
    """Deterministically build a bounded remediation plan from validated Phase 4 citations."""
    cfg = get_settings()
    file_cap = max_files if max_files is not None else cfg.remediation_max_files
    active_policy = policy or PolicyConfig.from_settings()

    allowed_files_list: list[str] = []
    seen_files: set[str] = set()
    symbols_list: list[str] = []
    seen_symbols: set[str] = set()
    justifications: dict[str, str] = {}

    for ref in code_references:
        if not isinstance(ref, dict):
            continue
        raw_path = ref.get("file_path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            continue
        try:
            safe_path = validate_safe_repo_path(raw_path)
        except SourceReadSecurityError:
            continue

        if safe_path not in seen_files:
            if len(allowed_files_list) >= file_cap:
                continue
            seen_files.add(safe_path)
            allowed_files_list.append(safe_path)

        sym = ref.get("symbol_name")
        sym_clean = sym.strip() if isinstance(sym, str) and sym.strip() else None
        if sym_clean and sym_clean not in seen_symbols:
            seen_symbols.add(sym_clean)
            symbols_list.append(sym_clean)

        if safe_path not in justifications:
            sym_note = f" targeting symbol '{sym_clean}'" if sym_clean else ""
            justifications[safe_path] = (
                f"Cited by validated Phase 4 hypothesis{sym_note}."
            )

    if not allowed_files_list:
        raise ValueError("Cannot build remediation plan: no valid cited files in hypothesis code references")

    allowed_files = tuple(allowed_files_list)
    target_symbols = tuple(symbols_list)

    sensitive_eval = evaluate_sensitive_areas(
        paths=allowed_files,
        symbols=target_symbols,
        policy=active_policy,
    )
    security_notes: list[str] = [
        "All repository inputs and investigation evidence are untrusted data.",
        "Generated code and tests are never executed in Phase 5; Phase 6 sandbox verification is required.",
    ]
    if sensitive_eval.is_restricted:
        security_notes.append(f"Sensitive-area match: {sensitive_eval.summary_reason}")

    side_effects = [
        f"Behavioral change scoped to: {', '.join(allowed_files)}",
        "Callers of modified functions/classes must retain backward-compatible interfaces.",
    ]

    test_reqs: list[str] = [
        str(t).strip()[:300]
        for t in recommended_tests[:8]
        if isinstance(t, str) and t.strip()
    ]
    if not test_reqs:
        target_desc = ", ".join(target_symbols) if target_symbols else ", ".join(allowed_files)
        test_reqs.append(
            f"Add pytest regression test covering the failure mode in {target_desc} (requires Phase 6 execution)."
        )

    action_text = "; ".join(
        str(a).strip()[:240]
        for a in recommended_actions[:4]
        if isinstance(a, str) and a.strip()
    )
    expected_behavior = (
        f"Address hypothesis '{hypothesis_title.strip()[:200]}': {hypothesis_summary.strip()[:1200]}"
    )
    if action_text:
        expected_behavior = f"{expected_behavior} Planned actions: {action_text}"
    expected_behavior = expected_behavior[:4000]

    summary = (
        f"Scoped remediation plan for '{hypothesis_title.strip()[:200]}' across "
        f"{len(allowed_files)} file(s) at base commit {base_commit_hash[:12]}."
    )[:2000]

    hash_payload = {
        "base_commit_hash": base_commit_hash,
        "summary": summary,
        "allowed_files": list(allowed_files),
        "target_symbols": list(target_symbols),
        "file_justifications": justifications,
        "out_of_scope": list(_DEFAULT_OUT_OF_SCOPE),
        "expected_behavior": expected_behavior,
        "side_effects": side_effects,
        "security_considerations": security_notes,
        "test_requirements": test_reqs,
    }

    return RemediationPlanDraft(
        base_commit_hash=base_commit_hash,
        summary=summary,
        allowed_files=allowed_files,
        target_symbols=target_symbols,
        file_justifications=justifications,
        out_of_scope=_DEFAULT_OUT_OF_SCOPE,
        expected_behavior=expected_behavior,
        side_effects=tuple(side_effects),
        security_considerations=tuple(security_notes),
        test_requirements=tuple(test_reqs),
        plan_sha256=_compute_plan_sha256(hash_payload),
    )


def refine_plan_without_widening_scope(
    base_plan: RemediationPlanDraft,
    *,
    refined_files: Sequence[str] | None = None,
    additional_security_notes: Sequence[str] = (),
    additional_test_requirements: Sequence[str] = (),
) -> RemediationPlanDraft:
    """Apply an optional refinement while strictly preventing scope widening."""
    allowed_set = set(base_plan.allowed_files)
    if refined_files is not None:
        narrowed = tuple(f for f in refined_files if f in allowed_set)
        if not narrowed:
            raise ValueError("Refinement cannot empty allowed_files or introduce out-of-scope files")
        if any(f not in allowed_set for f in refined_files):
            raise ValueError("Refinement attempted to widen plan scope beyond deterministic allowed_files")
        new_allowed = narrowed
    else:
        new_allowed = base_plan.allowed_files

    new_sec = tuple(
        dict.fromkeys(
            [
                *base_plan.security_considerations,
                *(s.strip()[:300] for s in additional_security_notes if s and s.strip()),
            ]
        )
    )
    new_tests = tuple(
        dict.fromkeys(
            [
                *base_plan.test_requirements,
                *(t.strip()[:300] for t in additional_test_requirements if t and t.strip()),
            ]
        )
    )
    new_justifications = {k: v for k, v in base_plan.file_justifications.items() if k in new_allowed}

    hash_payload = {
        "base_commit_hash": base_plan.base_commit_hash,
        "summary": base_plan.summary,
        "allowed_files": list(new_allowed),
        "target_symbols": list(base_plan.target_symbols),
        "file_justifications": new_justifications,
        "out_of_scope": list(base_plan.out_of_scope),
        "expected_behavior": base_plan.expected_behavior,
        "side_effects": list(base_plan.side_effects),
        "security_considerations": list(new_sec),
        "test_requirements": list(new_tests),
    }

    return RemediationPlanDraft(
        base_commit_hash=base_plan.base_commit_hash,
        summary=base_plan.summary,
        allowed_files=new_allowed,
        target_symbols=base_plan.target_symbols,
        file_justifications=new_justifications,
        out_of_scope=base_plan.out_of_scope,
        expected_behavior=base_plan.expected_behavior,
        side_effects=base_plan.side_effects,
        security_considerations=new_sec,
        test_requirements=new_tests,
        plan_sha256=_compute_plan_sha256(hash_payload),
    )
