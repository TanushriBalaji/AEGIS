# AEGIS Phase 5 — Non-Executed Regression Test Validation (D6)

## Design Principle

Phase 5 generates regression test drafts alongside structured edits, stores them in immutable `regression_test_artifacts` rows, and marks every test **`requires_phase6_verification = True`**.

Phase 5 **never imports, compiles for execution, or runs** generated tests (`pytest`, `python`, `exec`, `eval`, `importlib.import_module` are never invoked on generated code). Therefore Phase 5 records the **expected** failure/reproduction behavior as text and **never claims** that a test fails before the patch or passes after the patch.

---

## Static Validation Rules (`app/remediation/regression_test_checker.py`)

Every generated test is validated using `ast.parse` only:

1. **Path safety & convention:** safe relative POSIX path ending in `.py`, inside `tests/`, not matching `REMEDIATION_FORBIDDEN_PATHS`.
2. **Valid Python syntax:** `ast.parse(code)` must succeed.
3. **Executable test structure:** at least one `def test_*` or `async def test_*` function containing at least one `assert` statement or `pytest.raises(...)`.
4. **Import allowlist:** every top-level import must resolve to Python `sys.stdlib_module_names`, the repository's own top-level modules at the base commit (e.g., `app`), or declared test dependencies (`pytest`).
5. **Target symbol linkage:** the test AST must reference at least one target symbol from the remediation plan/hypothesis.
6. **Forbidden operations:**
   - No network/subprocess/destructive imports (`subprocess`, `socket`, `requests`, `httpx`, `aiohttp`, `urllib3`, `http`, `ctypes`, etc.).
   - No `eval()`, `exec()`, `compile()`, `__import__()`, `os.system()`, `os.popen()`, `os.remove()`, `shutil.rmtree()`.
   - No filesystem writes (`open(..., "w"/"a"/"x")`, `.write_text()`, `.write_bytes()`, `.unlink()`, `.rmdir()`) outside pytest's `tmp_path` fixture.
   - No `time.sleep(n)` with `n > 1.0` or non-constant duration.

---

## Limits of Static-Only Validation & Phase 6 Requirements

Static AST validation cannot prove runtime correctness, fixture wiring, behavioral reproduction, or absence of regressions in the broader test suite. Phase 6 must:

1. Verify the signed handoff manifest (`verify_handoff`) and repository base commit.
2. Run each generated regression test against the **unpatched** base commit in an isolated, network-disabled sandbox to confirm it reproduces the defect.
3. Apply `unified_diff` in the sandbox and re-run the generated regression tests to confirm they pass.
4. Run the repository's existing test suite in the sandbox to detect regressions before any human-approved PR step.
