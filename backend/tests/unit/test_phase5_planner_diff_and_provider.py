"""Phase 5 Milestone 4 unit tests: planner, D2 prompts, strict schemas, exact-once diff engine,
and zero-tool OpenAI/Fake remediation providers (D1, D2, D4).
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace
from typing import Any

from pydantic import ValidationError
import pytest

from app.investigation.llm.openai_provider import OpenAIProvider
from app.investigation.llm.provider import LLMInvalidOutputError, LLMTimeoutError
from app.remediation.diff_engine import (
    DiffParseError,
    PatchApplyError,
    apply_structured_edits,
    parse_unified_diff,
    reapply_parsed_diff,
)
from app.remediation.llm_provider import (
    FakeRemediationProvider,
    OpenAIRemediationProvider,
)
from app.remediation.planner import (
    build_remediation_plan,
    refine_plan_without_widening_scope,
)
from app.remediation.prompts import (
    REMEDIATION_PROMPT_VERSION,
    RemediationPromptBuildError,
    build_remediation_prompt,
)
from app.remediation.schemas import FileEditDraft, StructuredRemediationOutput

BASE_COMMIT = "b76411889f6a615538e44ca14bb6cececa8bb9ee"
_FAKE_OPENAI_KEY_A = "sk-" + "proj-FAKE0123456789abcdefghijklmnopqrstuvwxyz"
_FAKE_OPENAI_KEY_B = "sk-" + "proj-FAKE9876543210zyxwvutsrqponmlkjihgfedcba"

SAMPLE_PRICING = (
    '"""Pricing helpers."""\n'
    "\n"
    "def calculate_order_discount(subtotal_cents: int, customer) -> int:\n"
    "    if subtotal_cents <= 0:\n"
    "        return 0\n"
    "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
)


def _sample_plan():
    return build_remediation_plan(
        base_commit_hash=BASE_COMMIT,
        hypothesis_title="Missing None guard in calculate_order_discount",
        hypothesis_summary="customer can be None when order has no customer profile.",
        code_references=[
            {
                "file_path": "app/pricing.py",
                "symbol_name": "calculate_order_discount",
                "start_line": 3,
                "end_line": 6,
                "commit_hash": BASE_COMMIT,
            }
        ],
        recommended_actions=["Restore None check on customer before dereferencing discount_bps."],
        recommended_tests=["Add unit test passing customer=None."],
    )


# --- Planner ---


def test_remediation_plan_is_deterministic_and_cannot_widen_scope() -> None:
    plan1 = _sample_plan()
    plan2 = _sample_plan()
    assert plan1.plan_sha256 == plan2.plan_sha256
    assert len(plan1.plan_sha256) == 64
    assert plan1.allowed_files == ("app/pricing.py",)
    assert "calculate_order_discount" in plan1.target_symbols
    assert "app/pricing.py" in plan1.file_justifications
    assert len(plan1.out_of_scope) >= 5

    # Narrowing/annotating works
    refined = refine_plan_without_widening_scope(
        plan1,
        refined_files=["app/pricing.py"],
        additional_security_notes=["Verify no new imports are added."],
    )
    assert refined.allowed_files == ("app/pricing.py",)
    assert "Verify no new imports are added." in refined.security_considerations

    # Widening scope is strictly rejected
    with pytest.raises(ValueError, match="widen plan scope"):
        refine_plan_without_widening_scope(plan1, refined_files=["app/pricing.py", "app/main.py"])


# --- D2 Untrusted-Data Prompt Builder ---


def test_prompt_builder_uses_random_boundary_redacts_secrets_and_logs_metadata_only(
    caplog: pytest.LogCaptureFixture,
) -> None:
    plan = _sample_plan()
    fake_secret = _FAKE_OPENAI_KEY_A
    files = {"app/pricing.py": SAMPLE_PRICING + f"# leaked token: {fake_secret}\n"}

    with caplog.at_level(logging.INFO, logger="app.remediation.prompts"):
        built1 = build_remediation_prompt(
            plan=plan,
            base_files=files,
            hypothesis_title="Null ref",
            hypothesis_summary="Summary with secret " + fake_secret,
        )
        built2 = build_remediation_prompt(
            plan=plan,
            base_files=files,
            hypothesis_title="Null ref",
            hypothesis_summary="Summary",
        )

    assert built1.boundary_token != built2.boundary_token
    assert f"BEGIN_UNTRUSTED_DATA_{built1.boundary_token}" in built1.request.user_prompt
    assert f"END_UNTRUSTED_DATA_{built1.boundary_token}" in built1.request.user_prompt
    assert built1.request.prompt_version == REMEDIATION_PROMPT_VERSION
    assert built1.redaction_count >= 1
    assert fake_secret not in built1.request.user_prompt

    # Metadata-only logging: secret and source code must never appear in logs
    log_text = " ".join(rec.getMessage() for rec in caplog.records)
    assert fake_secret not in log_text
    assert "discount_bps" not in log_text


def test_prompt_builder_fails_closed_on_redactor_error_and_budget_exceeded() -> None:
    plan = _sample_plan()

    class _BrokenRedactor:
        def redact_text(self, text: str) -> Any:
            raise RuntimeError("redactor crashed")

    with pytest.raises(RemediationPromptBuildError, match="Fail-closed redaction"):
        build_remediation_prompt(
            plan=plan,
            base_files={"app/pricing.py": SAMPLE_PRICING},
            hypothesis_title="Null ref",
            hypothesis_summary="Summary",
            redactor=_BrokenRedactor(),  # type: ignore[arg-type]
        )

    with pytest.raises(RemediationPromptBuildError, match="exceeds budget"):
        build_remediation_prompt(
            plan=plan,
            base_files={"app/pricing.py": SAMPLE_PRICING},
            hypothesis_title="Null ref",
            hypothesis_summary="Summary",
            max_prompt_bytes=200,
        )


# --- Strict extra='forbid' schemas ---


def test_schema_rejects_unknown_fields_and_forbidden_delete_operation() -> None:
    valid_edit = {
        "path": "app/pricing.py",
        "operation": "modify",
        "old_snippet": "return 0",
        "new_snippet": "return 1",
        "explanation": "test",
    }

    # Unknown top-level field rejected
    with pytest.raises(ValidationError):
        StructuredRemediationOutput.model_validate(
            {
                "edits": [valid_edit],
                "expected_behavior": "ok",
                "shell_command": "whoami",
            }
        )

    # Unknown edit field (e.g. line_number) rejected
    with pytest.raises(ValidationError):
        FileEditDraft.model_validate({**valid_edit, "line_number": 4})

    # Delete operation rejected (D1)
    with pytest.raises(ValidationError):
        FileEditDraft.model_validate(
            {
                "path": "app/pricing.py",
                "operation": "delete",
                "explanation": "delete file",
            }
        )


# --- Exact-once snippet applier & unified diff round-trip ---


def test_exact_once_apply_and_diff_round_trip_for_modify_and_add() -> None:
    base_files = {"app/pricing.py": SAMPLE_PRICING}
    edits = [
        FileEditDraft(
            path="app/pricing.py",
            operation="modify",
            old_snippet=(
                "    if subtotal_cents <= 0:\n"
                "        return 0\n"
                "    return (subtotal_cents * customer.discount_bps) // 10_000"
            ),
            new_snippet=(
                "    if customer is None or subtotal_cents <= 0:\n"
                "        return 0\n"
                "    return (subtotal_cents * customer.discount_bps) // 10_000"
            ),
            explanation="Restore None guard.",
        ),
        FileEditDraft(
            path="app/null_guard.py",
            operation="add",
            new_content="def safe_int(val: int | None) -> int:\n    return 0 if val is None else val\n",
            explanation="Add helper module.",
        ),
    ]

    applied = apply_structured_edits(base_files, edits)
    assert applied.changed_files == ("app/pricing.py", "app/null_guard.py")
    assert applied.file_operations == {"app/pricing.py": "modify", "app/null_guard.py": "add"}
    assert "--- a/app/pricing.py" in applied.unified_diff
    assert "+++ b/app/pricing.py" in applied.unified_diff
    assert "--- /dev/null" in applied.unified_diff
    assert "+++ b/app/null_guard.py" in applied.unified_diff
    assert applied.changed_lines_count > 0
    assert len(applied.diff_sha256) == 64

    # Round-trip: parse the built diff and re-apply in memory -> byte-identical patched content
    parsed = parse_unified_diff(applied.unified_diff)
    reapplied = reapply_parsed_diff(base_files, parsed)
    assert reapplied == applied.patched_files


def test_apply_rejects_zero_matches_multiple_matches_and_duplicate_add() -> None:
    base_files = {"app/dup.py": "x = 1\ny = 2\nx = 1\n"}

    # Zero matches rejected
    with pytest.raises(PatchApplyError, match="not found"):
        apply_structured_edits(
            base_files,
            [
                FileEditDraft(
                    path="app/dup.py",
                    operation="modify",
                    old_snippet="z = 999",
                    new_snippet="z = 1000",
                    explanation="missing",
                )
            ],
        )

    # Multiple matches rejected
    with pytest.raises(PatchApplyError, match="matched 2 times"):
        apply_structured_edits(
            base_files,
            [
                FileEditDraft(
                    path="app/dup.py",
                    operation="modify",
                    old_snippet="x = 1",
                    new_snippet="x = 2",
                    explanation="ambiguous",
                )
            ],
        )

    # Adding an already-existing file rejected
    with pytest.raises(PatchApplyError, match="already exists"):
        apply_structured_edits(
            base_files,
            [
                FileEditDraft(
                    path="app/dup.py",
                    operation="add",
                    new_content="new = 1\n",
                    explanation="duplicate add",
                )
            ],
        )


def test_parse_unified_diff_rejects_malformed_hunks() -> None:
    with pytest.raises(DiffParseError):
        parse_unified_diff("--- a/x.py\n+++ b/x.py\n@@ bad header @@\n")

    with pytest.raises(DiffParseError):
        reapply_parsed_diff(
            {"x.py": "actual line\n"},
            parse_unified_diff("--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,1 @@\n-wrong line\n+new line\n"),
        )


# --- Hostile FakeRemediationProvider & Zero-Tool OpenAIRemediationProvider ---


def test_fake_remediation_provider_rejects_hostile_unknown_field_and_malformed_json() -> None:
    plan = _sample_plan()
    req = build_remediation_prompt(
        plan=plan,
        base_files={"app/pricing.py": SAMPLE_PRICING},
        hypothesis_title="Null ref",
        hypothesis_summary="Summary",
    ).request

    with pytest.raises(LLMInvalidOutputError, match="extra='forbid'"):
        FakeRemediationProvider(mode="hostile_unknown_field").generate_remediation(req)

    with pytest.raises(LLMInvalidOutputError):
        FakeRemediationProvider(mode="malformed_json").generate_remediation(req)

    with pytest.raises(LLMTimeoutError):
        FakeRemediationProvider(mode="timeout").generate_remediation(req)

    # Valid preset applies cleanly to SAMPLE_PRICING
    resp = FakeRemediationProvider(mode="valid_null_ref").generate_remediation(req)
    applied = apply_structured_edits({"app/pricing.py": SAMPLE_PRICING}, resp.output.edits)
    assert "if customer is None or subtotal_cents <= 0:" in applied.patched_files["app/pricing.py"]


def test_openai_remediation_provider_reuses_phase4_sdk_and_passes_zero_tools() -> None:
    """Verifies OpenAIRemediationProvider reuses Phase 4 OpenAIProvider model verification,
    cost tracking, and passes ZERO tools/functions/tool_choice to the OpenAI SDK.
    """
    captured_calls: list[dict[str, Any]] = []
    verified_models: list[str] = []

    valid_json = json.dumps(
        {
            "edits": [
                {
                    "path": "app/pricing.py",
                    "operation": "modify",
                    "old_snippet": "    if subtotal_cents <= 0:",
                    "new_snippet": "    if customer is None or subtotal_cents <= 0:",
                    "explanation": "Add None guard.",
                }
            ],
            "regression_tests": [],
            "risks": ["Low risk"],
            "expected_behavior": "Returns 0 for None customer.",
            "uncertainties": ["Not executed in Phase 5."],
        }
    )

    class _MockModels:
        def retrieve(self, model: str, timeout: float | None = None) -> dict[str, str]:
            verified_models.append(model)
            return {"id": model}

    class _MockCompletions:
        def create(self, **kwargs: Any) -> Any:
            captured_calls.append(kwargs)
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=valid_json))],
                usage=SimpleNamespace(prompt_tokens=400, completion_tokens=120, total_tokens=520),
            )

    mock_client = SimpleNamespace(
        models=_MockModels(),
        chat=SimpleNamespace(completions=_MockCompletions()),
    )

    phase4_base = OpenAIProvider(
        api_key="sk-test-unused-mock",
        model_name="gpt-4o-mini-test",
        client=mock_client,
    )
    provider = OpenAIRemediationProvider(base_provider=phase4_base)

    req = build_remediation_prompt(
        plan=_sample_plan(),
        base_files={"app/pricing.py": SAMPLE_PRICING},
        hypothesis_title="Null ref",
        hypothesis_summary="Summary",
    ).request

    resp = provider.generate_remediation(req)

    # Reused Phase 4 model verification
    assert verified_models == ["gpt-4o-mini-test"]
    assert resp.provider_name == "openai"
    assert resp.model_name == "gpt-4o-mini-test"
    assert resp.usage.prompt_tokens == 400
    assert resp.usage.completion_tokens == 120
    assert resp.usage.estimated_cost_usd > 0

    # ZERO tools passed to OpenAI SDK (D1)
    assert len(captured_calls) == 1
    call_kwargs = captured_calls[0]
    for forbidden_tool_key in ("tools", "tool_choice", "functions", "function_call"):
        assert forbidden_tool_key not in call_kwargs


def test_phase4_openai_generate_structured_still_passes_zero_tools() -> None:
    """Confirm Phase 4 OpenAIProvider.generate_structured is unchanged: verifies model,
    tracks cost, and passes zero tools after extracting generate_json_object.
    """
    from app.investigation.llm.provider import LLMRequest

    captured_calls: list[dict[str, Any]] = []
    verified: list[str] = []

    p4_json = json.dumps(
        {
            "observed_facts": ["AttributeError in calculate_order_discount"],
            "hypotheses": [],
            "unknowns": [],
            "missing_evidence": [],
        }
    )

    class _MockModels:
        def retrieve(self, model: str, timeout: float | None = None) -> dict[str, str]:
            verified.append(model)
            return {"id": model}

    class _MockCompletions:
        def create(self, **kwargs: Any) -> Any:
            captured_calls.append(kwargs)
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=p4_json))],
                usage=SimpleNamespace(prompt_tokens=200, completion_tokens=80, total_tokens=280),
            )

    provider = OpenAIProvider(
        api_key="sk-test-unused-mock",
        model_name="gpt-4o-mini-p4",
        client=SimpleNamespace(
            models=_MockModels(),
            chat=SimpleNamespace(completions=_MockCompletions()),
        ),
    )
    req = LLMRequest(
        system_prompt="sys",
        user_prompt="usr",
        prompt_version="phase4-v1",
        max_output_tokens=500,
        request_hash="a" * 64,
    )
    resp = provider.generate_structured(req)
    assert verified == ["gpt-4o-mini-p4"]
    assert resp.usage.total_tokens == 280
    assert resp.usage.estimated_cost_usd > 0
    assert len(captured_calls) == 1
    for forbidden in ("tools", "tool_choice", "functions", "function_call"):
        assert forbidden not in captured_calls[0]


def test_diff_engine_edge_cases_round_trip() -> None:
    """Round-trip diff tests for add-file, multi-file, CRLF, no trailing newline,
    whitespace-only snippet match, and non-ASCII UTF-8 content.
    """
    # 1. Multi-file + add-file + non-ASCII
    base_multi = {
        "app/a.py": "greeting = 'héllo café'\nvalue = 1\n",
        "app/b.py": "def run():\n    return 'naïve'\n",
    }
    applied_multi = apply_structured_edits(
        base_multi,
        [
            FileEditDraft(
                path="app/a.py",
                operation="modify",
                old_snippet="greeting = 'héllo café'",
                new_snippet="greeting = 'héllo résumé'",
                explanation="Update non-ASCII literal.",
            ),
            FileEditDraft(
                path="app/b.py",
                operation="modify",
                old_snippet="    return 'naïve'",
                new_snippet="    return 'résolu'",
                explanation="Update second file.",
            ),
            FileEditDraft(
                path="app/new_file.py",
                operation="add",
                new_content="# 日本語コメント\nX = 42\n",
                explanation="Add new UTF-8 file.",
            ),
        ],
    )
    assert reapply_parsed_diff(base_multi, parse_unified_diff(applied_multi.unified_diff)) == (
        applied_multi.patched_files
    )

    # 2. CRLF input normalized cleanly and round-trips
    base_crlf = {"app/crlf.py": "a = 1\r\nb = 2\r\nc = 3\r\n"}
    applied_crlf = apply_structured_edits(
        base_crlf,
        [
            FileEditDraft(
                path="app/crlf.py",
                operation="modify",
                old_snippet="b = 2",
                new_snippet="b = 20",
                explanation="Modify CRLF file.",
            )
        ],
    )
    assert reapply_parsed_diff(base_crlf, parse_unified_diff(applied_crlf.unified_diff)) == (
        applied_crlf.patched_files
    )

    # 3. File with NO trailing newline
    base_no_nl = {"app/no_nl.py": "first = 1\nlast = 2"}
    applied_no_nl = apply_structured_edits(
        base_no_nl,
        [
            FileEditDraft(
                path="app/no_nl.py",
                operation="modify",
                old_snippet="last = 2",
                new_snippet="last = 99",
                explanation="Modify last line without trailing newline.",
            )
        ],
    )
    assert reapply_parsed_diff(base_no_nl, parse_unified_diff(applied_no_nl.unified_diff)) == (
        applied_no_nl.patched_files
    )

    # 4. Whitespace-only snippet match (unique indented blank block)
    base_ws = {"app/ws.py": "def f():\n    x = 1\n\t  \n    return x\n"}
    applied_ws = apply_structured_edits(
        base_ws,
        [
            FileEditDraft(
                path="app/ws.py",
                operation="modify",
                old_snippet="\t  \n",
                new_snippet="    y = 2\n",
                explanation="Replace unique whitespace-only line.",
            )
        ],
    )
    assert reapply_parsed_diff(base_ws, parse_unified_diff(applied_ws.unified_diff)) == (
        applied_ws.patched_files
    )


def test_prompt_contains_no_line_numbers_and_redacts_base_source_secrets() -> None:
    plan = _sample_plan()
    fake_secret = _FAKE_OPENAI_KEY_B
    built = build_remediation_prompt(
        plan=plan,
        base_files={"app/pricing.py": SAMPLE_PRICING + f"# key={fake_secret}\n"},
        hypothesis_title="Null ref",
        hypothesis_summary="Summary",
    )
    assert fake_secret not in built.request.user_prompt
    assert "lines 3-6" not in built.request.user_prompt
    assert "start_line" not in built.request.user_prompt
    assert "end_line" not in built.request.user_prompt
    assert "1: " not in built.request.user_prompt
