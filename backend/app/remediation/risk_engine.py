"""D7 deterministic remediation risk engine.

Computes LOW / MEDIUM / HIGH / CRITICAL risk from a documented scoring table
independent of the LLM's own risk commentary. CRITICAL proposals can NEVER
auto-advance to VALIDATED_FOR_SANDBOX and require an admin override + 2 reviewers.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.detection.clock import Clock
from app.models.remediation import RemediationRiskLevel
from app.remediation.sensitive_policy import PolicyConfig, evaluate_sensitive_areas


@dataclass(frozen=True)
class RiskAssessmentInput:
    """Pure deterministic input for D7 risk scoring (never accepts LLM risk claims)."""

    changed_files: tuple[str, ...]
    changed_lines_count: int
    base_files: Mapping[str, str] = field(default_factory=dict)
    patched_files: Mapping[str, str] = field(default_factory=dict)
    target_symbols: tuple[str, ...] = ()
    security_findings: tuple[dict[str, Any], ...] = ()
    dependency_changed: bool = False
    schema_impact: bool = False
    policy: PolicyConfig | None = None


@dataclass(frozen=True)
class RiskFactor:
    code: str
    weight: float
    description: str


@dataclass(frozen=True)
class RiskAssessmentResult:
    """Deterministic D7 risk assessment output."""

    risk_level: RemediationRiskLevel
    risk_score: float
    auto_advance_blocked: bool
    required_reviewers: int
    contributing_factors: tuple[RiskFactor, ...]
    affected_components: tuple[str, ...]
    extra_verification_requirements: tuple[str, ...]
    evaluated_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_level": self.risk_level.value,
            "risk_score": self.risk_score,
            "auto_advance_blocked": self.auto_advance_blocked,
            "required_reviewers": self.required_reviewers,
            "contributing_factors": [
                {"code": f.code, "weight": f.weight, "description": f.description}
                for f in self.contributing_factors
            ],
            "affected_components": list(self.affected_components),
            "extra_verification_requirements": list(self.extra_verification_requirements),
            "evaluated_at": self.evaluated_at.isoformat(),
        }


def _extract_public_signatures(source: str) -> dict[str, tuple[str, ...]]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    sigs: dict[str, tuple[str, ...]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            args = tuple(a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
            sigs[node.name] = args
    return sigs


def _has_concurrency_or_exception_change(base_src: str, patched_src: str) -> bool:
    def _counts(src: str) -> tuple[int, int]:
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return (0, 0)
        exc_nodes = sum(1 for n in ast.walk(tree) if isinstance(n, (ast.Try, ast.ExceptHandler, ast.Raise)))
        conc_nodes = sum(
            1 for n in ast.walk(tree) if isinstance(n, (ast.AsyncFunctionDef, ast.Await, ast.AsyncWith))
        )
        return (exc_nodes, conc_nodes)

    return _counts(base_src) != _counts(patched_src)


def assess_remediation_risk(
    inp: RiskAssessmentInput,
    *,
    clock: Clock,
) -> RiskAssessmentResult:
    """Pure D7 risk scoring engine using injected Clock.

    Scoring table (additive, clamped to [0.0, 1.0]):
    - Changed files: 1 -> +0.05; 2-3 -> +0.12; >= 4 -> +0.22
    - Changed lines: <= 20 -> +0.05; 21-80 -> +0.12; 81-150 -> +0.20; > 150 -> +0.30
    - Sensitive path/symbol match: +0.30 (floor HIGH)
    - Forbidden path / dependency / schema change: +0.45 (forces CRITICAL)
    - Public function signature change (AST-detected): +0.20
    - Concurrency or exception-handling change (AST-detected): +0.10
    - Security scan findings: blocking/HIGH -> +0.45 (forces CRITICAL); other -> +0.15

    Category thresholds:
    - < 0.25 -> LOW (1 reviewer)
    - 0.25..0.49 -> MEDIUM (1 reviewer)
    - 0.50..0.74 -> HIGH (1 admin reviewer + extra verification)
    - >= 0.75 or CRITICAL trigger -> CRITICAL (auto_advance_blocked=True, 2 reviewers + admin override)
    """
    now = clock.now()
    factors: list[RiskFactor] = []
    extra_reqs: list[str] = ["Phase 6 sandbox execution required (no code executed in Phase 5)."]
    force_critical = False
    floor_high = False

    # 1. Changed file count
    n_files = len(inp.changed_files)
    if n_files >= 4:
        factors.append(RiskFactor("changed_files_many", 0.22, f"{n_files} files modified (>= 4)"))
    elif n_files >= 2:
        factors.append(RiskFactor("changed_files_multi", 0.12, f"{n_files} files modified (2-3)"))
    elif n_files == 1:
        factors.append(RiskFactor("changed_files_single", 0.05, "1 file modified"))

    # 2. Changed line count
    n_lines = max(0, inp.changed_lines_count)
    if n_lines > 150:
        factors.append(RiskFactor("changed_lines_very_large", 0.30, f"{n_lines} lines changed (> 150)"))
    elif n_lines > 80:
        factors.append(RiskFactor("changed_lines_large", 0.20, f"{n_lines} lines changed (81-150)"))
    elif n_lines > 20:
        factors.append(RiskFactor("changed_lines_moderate", 0.12, f"{n_lines} lines changed (21-80)"))
    elif n_lines > 0:
        factors.append(RiskFactor("changed_lines_small", 0.05, f"{n_lines} lines changed (<= 20)"))

    # 3. Sensitive-area & forbidden-path policy
    sec_eval = evaluate_sensitive_areas(
        paths=inp.changed_files,
        symbols=inp.target_symbols,
        policy=inp.policy,
    )
    if sec_eval.has_forbidden_paths:
        factors.append(
            RiskFactor(
                "forbidden_path_touched",
                0.45,
                f"Forbidden path(s) touched: {', '.join(sec_eval.matched_forbidden_paths)}",
            )
        )
        force_critical = True
        extra_reqs.append("Security review required: forbidden infrastructure/manifest/secret path.")
    elif sec_eval.is_restricted:
        factors.append(
            RiskFactor("sensitive_area_touched", 0.30, sec_eval.summary_reason)
        )
        floor_high = True
        extra_reqs.append("Admin security review required for security-sensitive path/symbol.")

    # 4. Dependency or schema impact
    if inp.dependency_changed:
        factors.append(RiskFactor("dependency_change", 0.45, "Dependency manifest or external import changed"))
        force_critical = True
        extra_reqs.append("Supply-chain and lockfile audit required before sandbox.")
    if inp.schema_impact:
        factors.append(RiskFactor("schema_impact", 0.45, "Database schema or migration impact detected"))
        force_critical = True
        extra_reqs.append("DBA/migration compatibility review required.")

    # 5. Public API / signature change + concurrency/exception-handling change (AST-detected)
    sig_changed_files: list[str] = []
    exc_conc_files: list[str] = []
    for path in inp.changed_files:
        if not path.endswith(".py"):
            continue
        base_src = inp.base_files.get(path)
        patched_src = inp.patched_files.get(path)
        if base_src is None or patched_src is None:
            continue
        if _extract_public_signatures(base_src) != _extract_public_signatures(patched_src):
            sig_changed_files.append(path)
        if _has_concurrency_or_exception_change(base_src, patched_src):
            exc_conc_files.append(path)

    if sig_changed_files:
        factors.append(
            RiskFactor(
                "public_api_signature_change",
                0.20,
                f"Public function signature changed in: {', '.join(sig_changed_files)}",
            )
        )
        extra_reqs.append("Verify backward compatibility across all callers of modified public APIs.")
    if exc_conc_files:
        factors.append(
            RiskFactor(
                "exception_or_concurrency_change",
                0.10,
                f"Exception-handling or async/concurrency structure modified in: {', '.join(exc_conc_files)}",
            )
        )
        extra_reqs.append("Run failure-injection and resource-cleanup tests in Phase 6 sandbox.")

    # 6. Security scan findings
    if inp.security_findings:
        has_high = any(str(f.get("severity", "HIGH")).upper() in ("HIGH", "CRITICAL") for f in inp.security_findings)
        if has_high:
            factors.append(
                RiskFactor(
                    "security_scan_blocking",
                    0.45,
                    f"{len(inp.security_findings)} blocking security scan finding(s)",
                )
            )
            force_critical = True
            extra_reqs.append("All blocking security scan findings must be resolved before sandbox.")
        else:
            factors.append(
                RiskFactor(
                    "security_scan_warning",
                    0.15,
                    f"{len(inp.security_findings)} non-high security scan finding(s)",
                )
            )

    raw_score = round(min(1.0, sum(f.weight for f in factors)), 4)

    if force_critical or raw_score >= 0.75:
        level = RemediationRiskLevel.CRITICAL
    elif floor_high or raw_score >= 0.50:
        level = RemediationRiskLevel.HIGH
    elif raw_score >= 0.25:
        level = RemediationRiskLevel.MEDIUM
    else:
        level = RemediationRiskLevel.LOW

    auto_advance_blocked = level == RemediationRiskLevel.CRITICAL
    required_reviewers = 2 if level == RemediationRiskLevel.CRITICAL else 1
    if level == RemediationRiskLevel.CRITICAL:
        extra_reqs.append(
            "CRITICAL risk: automatic advance to VALIDATED_FOR_SANDBOX is blocked; "
            "requires recorded admin override and a second independent reviewer."
        )

    components = tuple(sorted({p.split("/", 1)[0] for p in inp.changed_files if p}))

    return RiskAssessmentResult(
        risk_level=level,
        risk_score=raw_score,
        auto_advance_blocked=auto_advance_blocked,
        required_reviewers=required_reviewers,
        contributing_factors=tuple(factors),
        affected_components=components,
        extra_verification_requirements=tuple(dict.fromkeys(extra_reqs)),
        evaluated_at=now,
    )
