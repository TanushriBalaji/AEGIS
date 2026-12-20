"""Optional live-provider test for Phase 5 remediation (skipped by default; Rule 9).

Run ONLY with explicit user approval and OPENAI_API_KEY / LLM_MODEL configured:
    pytest -m llm_live tests/unit/test_phase5_llm_live.py -v
"""

from __future__ import annotations

import pytest

from app.core.config import settings
from app.remediation.llm_provider import OpenAIRemediationProvider
from app.remediation.planner import build_remediation_plan
from app.remediation.prompts import build_remediation_prompt


@pytest.mark.llm_live
def test_phase5_openai_live_structured_remediation() -> None:
    if not settings.llm_enabled or settings.llm_provider != "openai":
        pytest.skip("LLM_ENABLED=true and LLM_PROVIDER=openai required for llm_live test")

    base_commit = "b76411889f6a615538e44ca14bb6cececa8bb9ee"
    sample_code = (
        "def calculate_order_discount(*, subtotal_cents: int, customer) -> int:\n"
        "    if subtotal_cents <= 0:\n"
        "        return 0\n"
        "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
    )
    plan = build_remediation_plan(
        base_commit_hash=base_commit,
        hypothesis_title="Missing None guard in calculate_order_discount",
        hypothesis_summary="customer can be None and raises AttributeError on customer.discount_bps.",
        code_references=[{"file_path": "app/pricing.py", "symbol_name": "calculate_order_discount"}],
    )
    built = build_remediation_prompt(
        plan=plan,
        base_files={"app/pricing.py": sample_code},
        hypothesis_title="Missing None guard in calculate_order_discount",
        hypothesis_summary="customer can be None.",
    )
    provider = OpenAIRemediationProvider()
    resp = provider.generate_remediation(built.request)
    assert len(resp.output.edits) >= 1
    assert resp.usage.total_tokens > 0
