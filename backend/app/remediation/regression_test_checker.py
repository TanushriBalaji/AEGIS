"""D6 non-executed regression test validator (AST-only, zero code execution).

Validates generated regression tests statically without ever importing,
compiling for execution, or running them. All tests remain marked
``requires_phase6_verification=True``.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass
import sys

from app.remediation.schemas import RegressionTestDraft
from app.remediation.sensitive_policy import PolicyConfig, is_forbidden_path
from app.remediation.source_reader import SourceReadSecurityError, validate_safe_repo_path

MAX_ALLOWED_SLEEP_SECONDS = 1.0

_FORBIDDEN_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "subprocess",
        "socket",
        "requests",
        "httpx",
        "httpx2",
        "aiohttp",
        "urllib3",
        "http",
        "ftplib",
        "smtplib",
        "telnetlib",
        "paramiko",
        "ctypes",
    }
)

_FORBIDDEN_CALL_NAMES: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
    }
)

_FORBIDDEN_ATTR_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("os", "system"),
        ("os", "popen"),
        ("os", "remove"),
        ("os", "unlink"),
        ("os", "rmdir"),
        ("os", "chmod"),
        ("shutil", "rmtree"),
        ("urllib", "request"),
    }
)


@dataclass(frozen=True)
class RegressionTestValidationOutcome:
    """Static validation outcome for a single generated regression test (never executed)."""

    test_id: str
    file_path: str
    valid: bool
    issues: tuple[str, ...]
    requires_phase6_verification: bool = True


def _extract_top_level_imports(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.level == 0:
                roots.add(node.module.split(".")[0])
    return roots


def _has_pytest_raises(func_node: ast.AST) -> bool:
    for node in ast.walk(func_node):
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute) and fn.attr == "raises":
                return True
            if isinstance(fn, ast.Name) and fn.id == "raises":
                return True
    return False


def _has_assert_or_raises(func_node: ast.AST) -> bool:
    for node in ast.walk(func_node):
        if isinstance(node, ast.Assert):
            return True
    return _has_pytest_raises(func_node)


def _referenced_identifiers(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.name)
    return names


def _is_tmp_path_rooted(expr: ast.AST) -> bool:
    current: ast.AST | None = expr
    while current is not None:
        if isinstance(current, ast.Name) and current.id == "tmp_path":
            return True
        if isinstance(current, ast.BinOp) and isinstance(current.op, ast.Div):
            current = current.left
            continue
        if isinstance(current, ast.Attribute):
            current = current.value
            continue
        if isinstance(current, ast.Call) and isinstance(current.func, ast.Attribute):
            current = current.func.value
            continue
        break
    return False


def validate_single_regression_test(
    test: RegressionTestDraft,
    *,
    base_repo_modules: Sequence[str] = ("app",),
    declared_test_deps: Sequence[str] = ("pytest",),
    target_symbols: Sequence[str] = (),
    allowed_test_dirs: Sequence[str] = ("tests/",),
    policy: PolicyConfig | None = None,
) -> RegressionTestValidationOutcome:
    """Statically validate one generated regression test using ast.parse only (zero execution)."""
    active_policy = policy or PolicyConfig.from_settings()
    issues: list[str] = []

    # 1. File path validation & test directory convention
    try:
        safe_path = validate_safe_repo_path(test.file_path)
    except SourceReadSecurityError as exc:
        issues.append(f"Unsafe test file path: {exc}")
        safe_path = test.file_path

    if not safe_path.endswith(".py"):
        issues.append(f"Regression test file '{safe_path}' must end with '.py'")

    if allowed_test_dirs and not any(safe_path.startswith(prefix) for prefix in allowed_test_dirs):
        issues.append(
            f"Regression test file '{safe_path}' must be inside allowed test directory {list(allowed_test_dirs)}"
        )

    forb = is_forbidden_path(safe_path, active_policy)
    if forb is not None:
        issues.append(f"Regression test file '{safe_path}' matches forbidden path pattern '{forb}'")

    # 2. Syntax check via ast.parse (never executes code)
    try:
        tree = ast.parse(test.code)
    except SyntaxError as exc:
        issues.append(f"SyntaxError in generated test: {exc.msg} (line {exc.lineno})")
        return RegressionTestValidationOutcome(
            test_id=test.test_id,
            file_path=safe_path,
            valid=False,
            issues=tuple(issues),
            requires_phase6_verification=True,
        )

    # 3. At least one test_* function with assertion or pytest.raises
    test_funcs = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
    ]
    if not test_funcs:
        issues.append("Generated test file must define at least one 'test_*' function")
    else:
        if not any(_has_assert_or_raises(fn) for fn in test_funcs):
            issues.append("Generated test functions must contain at least one assert or pytest.raises")

    # 4. Import allowlist: stdlib + repo modules + declared test dependencies
    stdlib = getattr(sys, "stdlib_module_names", frozenset())
    allowed_imports = set(stdlib) | {m.split(".")[0] for m in base_repo_modules} | {
        d.split(".")[0].replace("-", "_") for d in declared_test_deps
    }
    imported_roots = _extract_top_level_imports(tree)
    for mod in sorted(imported_roots):
        if mod in _FORBIDDEN_TEST_IMPORTS:
            issues.append(f"Forbidden import '{mod}' in generated test (no network/subprocess/destructive ops)")
        elif mod not in allowed_imports:
            issues.append(f"Unresolved or undeclared import '{mod}' in generated test")

    # 5. Target symbol reference check
    if target_symbols:
        referenced = _referenced_identifiers(tree)
        base_targets = {sym.rsplit(".", 1)[-1] for sym in target_symbols if sym.strip()}
        if base_targets and not (referenced & base_targets):
            issues.append(
                f"Generated test does not reference any target symbol from {sorted(base_targets)}"
            )

    # 6. AST safety checks: forbidden calls, filesystem writes outside tmp_path, excessive sleep
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                if fn.id in _FORBIDDEN_CALL_NAMES:
                    issues.append(f"Forbidden builtin call '{fn.id}()' in generated test")
                elif fn.id == "open":
                    mode = "r"
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                        mode = node.args[1].value
                    for kw in node.keywords:
                        if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            mode = kw.value.value
                    if any(flag in mode for flag in ("w", "a", "x", "+")):
                        target_arg = node.args[0] if node.args else None
                        if target_arg is None or not _is_tmp_path_rooted(target_arg):
                            issues.append("Filesystem write via open() outside tmp_path is forbidden in tests")
            elif isinstance(fn, ast.Attribute):
                if isinstance(fn.value, ast.Name) and (fn.value.id, fn.attr) in _FORBIDDEN_ATTR_CALLS:
                    issues.append(f"Forbidden call '{fn.value.id}.{fn.attr}()' in generated test")
                if fn.attr in ("write_text", "write_bytes", "unlink", "rmdir"):
                    if not _is_tmp_path_rooted(fn.value):
                        issues.append(
                            f"Filesystem mutation '.{fn.attr}()' outside tmp_path is forbidden in tests"
                        )
                if fn.attr == "sleep" and isinstance(fn.value, ast.Name) and fn.value.id == "time":
                    if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(
                        node.args[0].value, (int, float)
                    ):
                        issues.append("Non-constant time.sleep() is forbidden in generated tests")
                    elif float(node.args[0].value) > MAX_ALLOWED_SLEEP_SECONDS:
                        issues.append(
                            f"time.sleep({node.args[0].value}) exceeds {MAX_ALLOWED_SLEEP_SECONDS}s cap"
                        )

    return RegressionTestValidationOutcome(
        test_id=test.test_id,
        file_path=safe_path,
        valid=len(issues) == 0,
        issues=tuple(issues),
        requires_phase6_verification=True,
    )


def validate_regression_tests(
    tests: Sequence[RegressionTestDraft],
    *,
    base_repo_modules: Sequence[str] = ("app",),
    declared_test_deps: Sequence[str] = ("pytest",),
    target_symbols: Sequence[str] = (),
    allowed_test_dirs: Sequence[str] = ("tests/",),
    policy: PolicyConfig | None = None,
) -> list[RegressionTestValidationOutcome]:
    """Validate all generated regression test drafts statically without executing them."""
    return [
        validate_single_regression_test(
            t,
            base_repo_modules=base_repo_modules,
            declared_test_deps=declared_test_deps,
            target_symbols=target_symbols,
            allowed_test_dirs=allowed_test_dirs,
            policy=policy,
        )
        for t in tests
    ]
