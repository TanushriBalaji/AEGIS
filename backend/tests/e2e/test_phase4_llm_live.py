"""Optional live LLM provider test (Milestone 9, Rule 9).

SKIPPED BY DEFAULT. Run ONLY with explicit user approval because it calls a real
paid LLM API:
    pytest -m llm_live tests/e2e/test_phase4_llm_live.py -v
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.core.config import settings
from app.investigation.llm.openai_provider import OpenAIProvider
from app.investigation.llm.provider import LLMRequest, StructuredInvestigationOutput
from app.investigation.prompts import PROMPT_VERSION

pytestmark = [pytest.mark.llm_live]


def test_openai_live_zero_tool_structured_output() -> None:
    """Verify real OpenAIProvider model verification and strict JSON schema output."""
    if not settings.llm_enabled or settings.llm_provider != "openai":
        pytest.skip("LLM_ENABLED=true and LLM_PROVIDER=openai required for llm_live")

    provider = OpenAIProvider()
    provider.verify_model()

    req = LLMRequest(
        system_prompt=(
            "You are a read-only analyst with zero tools. Return ONLY valid JSON with keys: "
            "observed_facts (list[str]), hypotheses (list), unknowns (list[str]), missing_evidence (list[str])."
        ),
        user_prompt=(
            "<<<UNTRUSTED_DATA_livecheck123456>>>\n"
            '{"incident": {"title": "Sparse test incident"}, "evidence": []}\n'
            "<<<END_UNTRUSTED_DATA_livecheck123456>>>\n"
            "Return empty hypotheses since evidence is empty."
        ),
        prompt_version=PROMPT_VERSION,
        max_output_tokens=256,
        temperature=0.0,
        timeout_seconds=30.0,
        request_hash=f"live-{datetime.now(timezone.utc).isoformat()}",
    )
    resp = provider.generate_structured(req)
    assert isinstance(resp.output, StructuredInvestigationOutput)
    assert resp.usage.total_tokens > 0
    assert resp.usage.estimated_cost_usd >= 0.0
