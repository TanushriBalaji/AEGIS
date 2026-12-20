"""D5 8-stage deterministic patch validation pipeline + D6 regression test stage.

Every stage is pure, separately testable, never silently skipped, and emits an
immutable ``StageValidationResult`` persisted as ``PatchValidationResult``.
No generated code or test is EVER imported or executed. Bandit runs strictly as
AST-level static analysis over temporary files.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any

from bandit.core import config as bandit_config
from bandit.core import manager as bandit_manager
import tree_sitter_python as tspython
from tree_sitter import Language, Parser

from app.core.config import get_settings
from app.detection.clock import Clock
from app.models.remediation import ValidationStage
from app.processing.redaction import RegexRedactor
from app.remediation.diff_engine import (
    AppliedPatch,
    DiffParseError,
    PatchApplyError,
    apply_structured_edits,
    parse_unified_diff,
    reapply_parsed_diff,
)
from app.remediation.planner import RemediationPlanDraft
from app.remediation.schemas import FileEditDraft, RegressionTestDraft
from app.remediation.sensitive_policy import PolicyConfig, evaluate_sensitive_areas
from app.remediation.source_reader import (
    SourceReadSecurityError,
    extract_python_symbols,
    validate_safe_repo_path,
)
from app.remediation.regression_test_checker import (
    RegressionTestValidationOutcome,
    validate_regression_tests,
)

_PY_LANGUAGE = Language(tspython.language())

_DANGEROUS_CALL_NAMES: frozenset[str] = frozenset({"eval", "exec", "compile", "__import__"})
_DANGEROUS_IMPORT_ROOTS: frozenset[str] = frozenset(
    {"subprocess", "pickle", "cPickle", "marshal", "shelve", "requests", "httpx", "httpx2", "aiohttp", "socket"}
)
_DANGEROUS_LINE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell_true", re.compile(r"\bshell\s*=\s*True\b")),
    ("tls_verify_disabled", re.compile(r"\bverify\s*=\s*False\b")),
    ("os_system", re.compile(r"\bos\.(?:system|popen)\s*\(")),
    ("subprocess_call", re.compile(r"\bsubprocess\.")),
    ("pickle_loads", re.compile(r"\bpickle\.(?:loads|load)\s*\(")),
    ("world_writable_chmod", re.compile(r"\bchmod\s*\([^)]*0o?777\b")),
    ("hardcoded_password", re.compile(r"(?i)\b(?:password|passwd|secret_key|api_key)\s*=\s*['\"][^'\"]{6,}['\"]")),
)
_INCOMPLETE_FIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("todo_marker", re.compile(r"#\s*(?:TODO|FIXME|XXX|HACK)\b", re.IGNORECASE)),
    ("not_implemented", re.compile(r"\braise\s+NotImplementedError\b")),
)


@dataclass(frozen=True)
class StageValidationResult:
    """Immutable per-stage validation result matching ``PatchValidationResult``."""

    stage: ValidationStage
    stage_order: int
    passed: bool
    blocking: bool
    summary: str
    findings: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    duration_ms: float = 0.0


@dataclass(frozen=True)
class ValidationPipelineResult:
    """Complete outcome of all 9 deterministic validation stages (D5 A-H + D6)."""

    all_passed: bool
    stages: tuple[StageValidationResult, ...]
    applied_patch: AppliedPatch | None
    test_outcomes: tuple[RegressionTestValidationOutcome, ...]
    security_findings: tuple[dict[str, Any], ...]

    @property
    def failed_stages(self) -> tuple[ValidationStage, ...]:
        return tuple(s.stage for s in self.stages if s.blocking and not s.passed)


def _added_lines_from_diff(unified_diff: str) -> list[tuple[str, str]]:
    """Return list of (file_path, added_line_text) from a unified diff."""
    results: list[tuple[str, str]] = []
    current_file = "<unknown>"
    for line in unified_diff.splitlines():
        if line.startswith("+++ "):
            raw = line[4:].strip()
            current_file = raw[2:] if raw.startswith("b/") else raw
        elif line.startswith("+") and not line.startswith("+++"):
            results.append((current_file, line[1:]))
    return results


def _stage_a_diff_construction(
    base_files: Mapping[str, str],
    edits: Sequence[FileEditDraft],
) -> tuple[StageValidationResult, AppliedPatch | None]:
    t0 = time.perf_counter()
    try:
        applied = apply_structured_edits(base_files, edits)
        if not applied.unified_diff.strip():
            return (
                StageValidationResult(
                    stage=ValidationStage.DIFF_CONSTRUCTION,
                    stage_order=1,
                    passed=False,
                    blocking=True,
                    summary="Structured edits produced an empty unified diff.",
                    findings=({"code": "empty_diff", "message": "No effective diff lines produced"},),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                ),
                applied,
            )
        parsed = parse_unified_diff(applied.unified_diff)
        reapplied = reapply_parsed_diff(base_files, parsed)
        if reapplied != applied.patched_files:
            return (
                StageValidationResult(
                    stage=ValidationStage.DIFF_CONSTRUCTION,
                    stage_order=1,
                    passed=False,
                    blocking=True,
                    summary="Unified diff round-trip verification failed.",
                    findings=({"code": "round_trip_mismatch", "message": "Re-applied diff did not match patched files"},),
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                ),
                applied,
            )
        return (
            StageValidationResult(
                stage=ValidationStage.DIFF_CONSTRUCTION,
                stage_order=1,
                passed=True,
                blocking=True,
                summary=f"Constructed and round-trip verified unified diff across {len(applied.changed_files)} file(s).",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            ),
            applied,
        )
    except (PatchApplyError, DiffParseError) as exc:
        return (
            StageValidationResult(
                stage=ValidationStage.DIFF_CONSTRUCTION,
                stage_order=1,
                passed=False,
                blocking=True,
                summary=f"Diff construction failed: {exc}",
                findings=({"code": type(exc).__name__, "message": str(exc)},),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            ),
            None,
        )


def _stage_b_path_validation(
    edits: Sequence[FileEditDraft],
    *,
    policy: PolicyConfig,
    symlink_paths: frozenset[str] = frozenset(),
    has_admin_security_override: bool = False,
) -> StageValidationResult:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    safe_paths: list[str] = []

    for edit in edits:
        raw_path = edit.path
        try:
            safe_path = validate_safe_repo_path(raw_path)
        except SourceReadSecurityError as exc:
            findings.append({"code": "unsafe_path", "path": raw_path[:200], "message": str(exc)})
            continue

        if safe_path in symlink_paths:
            findings.append({"code": "symlink_target", "path": safe_path, "message": "Symlink targets are forbidden"})
            continue

        ext = Path(safe_path).suffix.lower()
        if ext not in policy.allowed_extensions:
            findings.append(
                {
                    "code": "disallowed_extension",
                    "path": safe_path,
                    "message": f"Extension '{ext or '<none>'}' not in allowed_extensions",
                }
            )
        safe_paths.append(safe_path)

    sec_eval = evaluate_sensitive_areas(paths=safe_paths, policy=policy)
    for fpath in sec_eval.matched_forbidden_paths:
        findings.append(
            {"code": "forbidden_path", "path": fpath, "message": f"Path '{fpath}' is forbidden"}
        )
    if sec_eval.matched_sensitive_paths and not has_admin_security_override:
        for spath in sec_eval.matched_sensitive_paths:
            findings.append(
                {
                    "code": "sensitive_path_restricted",
                    "path": spath,
                    "message": f"Path '{spath}' is security-sensitive and requires admin override",
                }
            )

    passed = len(findings) == 0
    return StageValidationResult(
        stage=ValidationStage.PATH_VALIDATION,
        stage_order=2,
        passed=passed,
        blocking=True,
        summary="All edit paths passed safety, extension, and policy checks." if passed else f"{len(findings)} path violation(s) detected.",
        findings=tuple(findings),
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _stage_c_base_verification(
    *,
    base_commit_hash: str,
    expected_base_commit: str,
    base_files: Mapping[str, str],
    edits: Sequence[FileEditDraft],
) -> StageValidationResult:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []

    if base_commit_hash.strip().lower() != expected_base_commit.strip().lower():
        findings.append(
            {
                "code": "base_commit_mismatch",
                "message": f"Base commit '{base_commit_hash[:12]}' != expected '{expected_base_commit[:12]}'",
            }
        )

    for edit in edits:
        norm_path = edit.path.replace("\\", "/")
        if edit.operation == "modify":
            if norm_path not in base_files:
                findings.append({"code": "base_file_missing", "path": norm_path, "message": "Base file missing"})
            else:
                base_norm = base_files[norm_path].replace("\r\n", "\n")
                snip_norm = (edit.old_snippet or "").replace("\r\n", "\n")
                if snip_norm not in base_norm:
                    findings.append(
                        {
                            "code": "base_snippet_mismatch",
                            "path": norm_path,
                            "message": "old_snippet does not match base commit content",
                        }
                    )

    passed = len(findings) == 0
    return StageValidationResult(
        stage=ValidationStage.BASE_VERIFICATION,
        stage_order=3,
        passed=passed,
        blocking=True,
        summary="Base commit and base file contents verified." if passed else f"{len(findings)} base verification issue(s).",
        findings=tuple(findings),
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _stage_d_in_memory_apply(
    base_files: Mapping[str, str],
    edits: Sequence[FileEditDraft],
    applied: AppliedPatch | None,
) -> StageValidationResult:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    if applied is None:
        findings.append({"code": "no_applied_patch", "message": "In-memory application did not produce a patch"})
    else:
        edit_paths = {e.path.replace("\\", "/") for e in edits}
        for path, content in applied.patched_files.items():
            if path not in edit_paths:
                findings.append({"code": "unplanned_mutation", "path": path, "message": "Patched file not in edits"})
            if "\x00" in content:
                findings.append({"code": "binary_output", "path": path, "message": "Patched file contains NUL bytes"})

    passed = len(findings) == 0
    return StageValidationResult(
        stage=ValidationStage.IN_MEMORY_APPLY,
        stage_order=4,
        passed=passed,
        blocking=True,
        summary="In-memory patch application verified without working-tree access." if passed else f"{len(findings)} in-memory apply failure(s).",
        findings=tuple(findings),
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _stage_e_scope_validation(
    plan: RemediationPlanDraft,
    edits: Sequence[FileEditDraft],
    applied: AppliedPatch | None,
    *,
    max_files: int,
    max_changed_lines: int,
    max_patch_bytes: int,
) -> StageValidationResult:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    allowed_set = set(plan.allowed_files)

    touched_paths = sorted({e.path.replace("\\", "/") for e in edits})
    for path in touched_paths:
        if path not in allowed_set:
            findings.append(
                {
                    "code": "scope_creep",
                    "path": path,
                    "message": f"File '{path}' is outside remediation plan allowed_files",
                }
            )

    if len(touched_paths) > max_files:
        findings.append(
            {
                "code": "max_files_exceeded",
                "message": f"Changed files ({len(touched_paths)}) exceed limit ({max_files})",
            }
        )

    if applied is not None:
        if applied.changed_lines_count > max_changed_lines:
            findings.append(
                {
                    "code": "max_lines_exceeded",
                    "message": f"Changed lines ({applied.changed_lines_count}) exceed limit ({max_changed_lines})",
                }
            )
        if applied.patch_bytes > max_patch_bytes:
            findings.append(
                {
                    "code": "max_patch_bytes_exceeded",
                    "message": f"Patch size ({applied.patch_bytes} bytes) exceeds limit ({max_patch_bytes} bytes)",
                }
            )

    passed = len(findings) == 0
    return StageValidationResult(
        stage=ValidationStage.SCOPE_VALIDATION,
        stage_order=5,
        passed=passed,
        blocking=True,
        summary="Patch stays strictly within plan allowlist and size budgets." if passed else f"{len(findings)} scope violation(s).",
        findings=tuple(findings),
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _stage_f_syntax_validation(
    plan: RemediationPlanDraft,
    applied: AppliedPatch | None,
) -> StageValidationResult:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    if applied is None:
        findings.append({"code": "no_patch", "message": "Cannot validate syntax without an applied patch"})
    else:
        ts_parser = Parser(_PY_LANGUAGE)
        all_present_symbols: set[str] = set()
        py_files_checked = 0
        for path, content in applied.patched_files.items():
            if not path.endswith(".py"):
                continue
            py_files_checked += 1
            # 1. Tree-sitter parse (no execution)
            tree = ts_parser.parse(content.encode("utf-8"))
            if tree.root_node.has_error:
                findings.append(
                    {"code": "tree_sitter_syntax_error", "path": path, "message": "Tree-sitter reported syntax error"}
                )
            # 2. Python ast.parse (no execution)
            try:
                ast.parse(content)
            except SyntaxError as exc:
                findings.append(
                    {
                        "code": "ast_syntax_error",
                        "path": path,
                        "message": f"ast.parse SyntaxError: {exc.msg} (line {exc.lineno})",
                    }
                )
            else:
                all_present_symbols |= extract_python_symbols(content)

        if py_files_checked > 0 and plan.target_symbols and not findings:
            for sym in plan.target_symbols:
                short_sym = sym.rsplit(".", 1)[-1]
                if sym not in all_present_symbols and short_sym not in all_present_symbols:
                    findings.append(
                        {
                            "code": "missing_target_symbol",
                            "symbol": sym,
                            "message": f"Expected target symbol '{sym}' not found after patching",
                        }
                    )

    passed = len(findings) == 0
    return StageValidationResult(
        stage=ValidationStage.SYNTAX_VALIDATION,
        stage_order=6,
        passed=passed,
        blocking=True,
        summary="Tree-sitter and ast.parse syntax + symbol checks passed." if passed else f"{len(findings)} syntax/symbol error(s).",
        findings=tuple(findings),
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _run_bandit_static_scan(patched_py_files: Mapping[str, str]) -> list[dict[str, Any]]:
    """Run Bandit static AST analysis over temp copies of patched Python files (zero execution)."""
    if not patched_py_files:
        return []
    findings: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="aegis_bandit_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        file_map: dict[str, str] = {}
        targets: list[str] = []
        for idx, (rel_path, content) in enumerate(patched_py_files.items()):
            safe_name = f"target_{idx}.py"
            target_path = tmp_root / safe_name
            target_path.write_text(content, encoding="utf-8")
            resolved_str = str(target_path.resolve())
            file_map[resolved_str] = rel_path
            targets.append(resolved_str)

        b_conf = bandit_config.BanditConfig()
        b_mgr = bandit_manager.BanditManager(b_conf, agg_type="file")
        b_mgr.discover_files(targets, recursive=False)
        b_mgr.run_tests()
        for issue in b_mgr.get_issue_list():
            sev = str(issue.severity).upper()
            if sev in ("MEDIUM", "HIGH"):
                mapped_path = file_map.get(str(Path(issue.fname).resolve()), Path(issue.fname).name)
                findings.append(
                    {
                        "code": f"bandit_{issue.test_id}",
                        "severity": sev,
                        "path": mapped_path,
                        "line": int(issue.lineno or 0),
                        "message": f"Bandit {issue.test_id} ({sev}): {issue.text}",
                    }
                )
    return findings


def _stage_g_security_scan(
    base_files: Mapping[str, str],
    applied: AppliedPatch | None,
    *,
    redactor: RegexRedactor | None = None,
) -> StageValidationResult:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []
    active_redactor = redactor or RegexRedactor()

    if applied is None:
        findings.append({"code": "no_patch", "message": "Cannot run security scan without an applied patch"})
        return StageValidationResult(
            stage=ValidationStage.SECURITY_SCAN,
            stage_order=7,
            passed=False,
            blocking=True,
            summary="Security scan blocked: no applied patch.",
            findings=tuple(findings),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    # 1. Phase 2 secret scanner over added lines
    added = _added_lines_from_diff(applied.unified_diff)
    for fpath, line_text in added:
        red_res = active_redactor.redact_text(line_text)
        if red_res.findings:
            findings.append(
                {
                    "code": "secret_insertion",
                    "severity": "HIGH",
                    "path": fpath,
                    "message": f"Secret pattern detected in added line: {', '.join(red_res.findings)}",
                }
            )
        # 2. Dangerous line patterns over added lines
        for rule_name, pattern in _DANGEROUS_LINE_PATTERNS:
            if pattern.search(line_text):
                findings.append(
                    {
                        "code": f"dangerous_pattern_{rule_name}",
                        "severity": "HIGH",
                        "path": fpath,
                        "message": f"Dangerous pattern '{rule_name}' detected in added line",
                    }
                )

    # 3. AST check on newly introduced dangerous calls/imports
    py_files: dict[str, str] = {}
    for path, content in applied.patched_files.items():
        if not path.endswith(".py"):
            continue
        py_files[path] = content
        base_imports: set[str] = set()
        if path in base_files:
            try:
                base_tree = ast.parse(base_files[path])
                for node in ast.walk(base_tree):
                    if isinstance(node, ast.Import):
                        base_imports.update(a.name.split(".")[0] for a in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        base_imports.add(node.module.split(".")[0])
            except SyntaxError:
                pass
        try:
            patched_tree = ast.parse(content)
        except SyntaxError:
            continue
        stdlib = getattr(sys, "stdlib_module_names", frozenset())
        for node in ast.walk(patched_tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in _DANGEROUS_CALL_NAMES:
                    findings.append(
                        {
                            "code": f"dangerous_call_{node.func.id}",
                            "severity": "HIGH",
                            "path": path,
                            "message": f"Dangerous builtin call '{node.func.id}()' detected",
                        }
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    if root_mod in _DANGEROUS_IMPORT_ROOTS and root_mod not in base_imports:
                        findings.append(
                            {
                                "code": f"dangerous_import_{root_mod}",
                                "severity": "HIGH",
                                "path": path,
                                "message": f"New dangerous/network import '{root_mod}' introduced",
                            }
                        )
                    elif root_mod not in base_imports and root_mod not in stdlib and root_mod != "app":
                        findings.append(
                            {
                                "code": f"new_dependency_import_{root_mod}",
                                "severity": "MEDIUM",
                                "path": path,
                                "message": f"New external dependency import '{root_mod}' introduced",
                            }
                        )
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                root_mod = node.module.split(".")[0]
                if root_mod in _DANGEROUS_IMPORT_ROOTS and root_mod not in base_imports:
                    findings.append(
                        {
                            "code": f"dangerous_import_{root_mod}",
                            "severity": "HIGH",
                            "path": path,
                            "message": f"New dangerous/network import '{root_mod}' introduced",
                        }
                    )
                elif root_mod not in base_imports and root_mod not in stdlib and root_mod != "app":
                    findings.append(
                        {
                            "code": f"new_dependency_import_{root_mod}",
                            "severity": "MEDIUM",
                            "path": path,
                            "message": f"New external dependency import '{root_mod}' introduced",
                        }
                    )

    # 4. Bandit AST static analysis (zero execution)
    findings.extend(_run_bandit_static_scan(py_files))

    passed = len(findings) == 0
    return StageValidationResult(
        stage=ValidationStage.SECURITY_SCAN,
        stage_order=7,
        passed=passed,
        blocking=True,
        summary="Secret scanner, Bandit AST scan, and dangerous-pattern checks passed." if passed else f"{len(findings)} security finding(s) blocked patch.",
        findings=tuple(findings),
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def _stage_h_quality_check(
    base_files: Mapping[str, str],
    edits: Sequence[FileEditDraft],
    applied: AppliedPatch | None,
) -> StageValidationResult:
    t0 = time.perf_counter()
    findings: list[dict[str, Any]] = []

    seen_edit_keys: set[tuple[str, str, str]] = set()
    for edit in edits:
        key = (edit.path, edit.operation, edit.old_snippet or edit.new_content or "")
        if key in seen_edit_keys:
            findings.append(
                {"code": "duplicate_edit", "path": edit.path, "message": "Duplicate edit targeting same snippet"}
            )
        seen_edit_keys.add(key)

        if edit.operation == "modify":
            old_s = (edit.old_snippet or "").replace("\r\n", "\n")
            new_s = (edit.new_snippet or "").replace("\r\n", "\n")
            if old_s == new_s:
                findings.append(
                    {"code": "empty_noop_edit", "path": edit.path, "message": "Edit makes no change"}
                )
            elif "".join(old_s.split()) == "".join(new_s.split()):
                findings.append(
                    {
                        "code": "whitespace_only_churn",
                        "path": edit.path,
                        "message": "Edit contains only whitespace/formatting churn",
                    }
                )

    if applied is not None:
        # Check for mass reformatting
        for path, patched in applied.patched_files.items():
            if path in base_files:
                base_lines = base_files[path].splitlines()
                patched_lines = patched.splitlines()
                if len(base_lines) >= 20:
                    unchanged = sum(1 for a, b in zip(base_lines, patched_lines) if a == b)
                    ratio_changed = 1.0 - (unchanged / max(1, len(base_lines)))
                    if ratio_changed > 0.80 and applied.changed_lines_count > 30:
                        findings.append(
                            {
                                "code": "mass_reformatting",
                                "path": path,
                                "message": f"Mass reformatting detected ({ratio_changed:.0%} of file lines altered)",
                            }
                        )
        # Check incomplete fix heuristics on added lines
        for fpath, line_text in _added_lines_from_diff(applied.unified_diff):
            for rule_name, pattern in _INCOMPLETE_FIX_PATTERNS:
                if pattern.search(line_text):
                    findings.append(
                        {
                            "code": f"incomplete_fix_{rule_name}",
                            "path": fpath,
                            "message": f"Likely incomplete fix marker '{rule_name}' in added line",
                        }
                    )

    passed = len(findings) == 0
    return StageValidationResult(
        stage=ValidationStage.QUALITY_CHECK,
        stage_order=8,
        passed=passed,
        blocking=True,
        summary="Quality heuristics passed (no duplicate, no-op, whitespace-only, or mass-reformat churn)." if passed else f"{len(findings)} quality issue(s) detected.",
        findings=tuple(findings),
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )


def run_validation_pipeline(
    *,
    plan: RemediationPlanDraft,
    base_commit_hash: str,
    base_files: Mapping[str, str],
    edits: Sequence[FileEditDraft],
    regression_tests: Sequence[RegressionTestDraft] = (),
    clock: Clock,
    policy: PolicyConfig | None = None,
    symlink_paths: frozenset[str] = frozenset(),
    has_admin_security_override: bool = False,
    base_repo_modules: Sequence[str] = ("app",),
    declared_test_deps: Sequence[str] = ("pytest",),
    max_files: int | None = None,
    max_changed_lines: int | None = None,
    max_patch_bytes: int | None = None,
    redactor: RegexRedactor | None = None,
) -> ValidationPipelineResult:
    """Run all 9 deterministic validation stages (D5 A-H + D6) without skipping any stage."""
    _ = clock.now()  # Pure clock hook for deterministic auditability (Rule 11).
    cfg = get_settings()
    active_policy = policy or PolicyConfig.from_settings()
    f_cap = max_files if max_files is not None else cfg.remediation_max_files
    l_cap = max_changed_lines if max_changed_lines is not None else cfg.remediation_max_changed_lines
    b_cap = max_patch_bytes if max_patch_bytes is not None else cfg.remediation_max_patch_bytes

    stage_a, applied = _stage_a_diff_construction(base_files, edits)
    stage_b = _stage_b_path_validation(
        edits,
        policy=active_policy,
        symlink_paths=symlink_paths,
        has_admin_security_override=has_admin_security_override,
    )
    stage_c = _stage_c_base_verification(
        base_commit_hash=base_commit_hash,
        expected_base_commit=plan.base_commit_hash,
        base_files=base_files,
        edits=edits,
    )
    stage_d = _stage_d_in_memory_apply(base_files, edits, applied)
    stage_e = _stage_e_scope_validation(
        plan,
        edits,
        applied,
        max_files=f_cap,
        max_changed_lines=l_cap,
        max_patch_bytes=b_cap,
    )
    stage_f = _stage_f_syntax_validation(plan, applied)
    stage_g = _stage_g_security_scan(base_files, applied, redactor=redactor)
    stage_h = _stage_h_quality_check(base_files, edits, applied)

    # Stage 9 (D6): Regression test static validation
    t9 = time.perf_counter()
    test_outcomes = validate_regression_tests(
        regression_tests,
        base_repo_modules=base_repo_modules,
        declared_test_deps=declared_test_deps,
        target_symbols=plan.target_symbols,
        policy=active_policy,
    )
    test_findings: list[dict[str, Any]] = []
    for outcome in test_outcomes:
        if not outcome.valid:
            for issue in outcome.issues:
                test_findings.append(
                    {
                        "code": "invalid_regression_test",
                        "test_id": outcome.test_id,
                        "path": outcome.file_path,
                        "message": issue,
                    }
                )
    stage_9 = StageValidationResult(
        stage=ValidationStage.REGRESSION_TEST_VALIDATION,
        stage_order=9,
        passed=len(test_findings) == 0,
        blocking=True,
        summary=(
            f"Validated {len(test_outcomes)} regression test(s) statically (requires Phase 6 execution)."
            if not test_findings
            else f"{len(test_findings)} regression test validation issue(s)."
        ),
        findings=tuple(test_findings),
        duration_ms=round((time.perf_counter() - t9) * 1000.0, 2),
    )

    stages = (stage_a, stage_b, stage_c, stage_d, stage_e, stage_f, stage_g, stage_h, stage_9)
    all_passed = all(s.passed for s in stages if s.blocking)

    return ValidationPipelineResult(
        all_passed=all_passed,
        stages=stages,
        applied_patch=applied,
        test_outcomes=tuple(test_outcomes),
        security_findings=stage_g.findings,
    )
