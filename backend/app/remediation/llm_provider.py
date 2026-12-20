"""Zero-tool Phase 5 Remediation LLM providers (reusing Phase 4 OpenAIProvider + FakeRemediationProvider).

- ``OpenAIRemediationProvider`` reuses Phase 4's ``OpenAIProvider`` SDK/model
  verification, retry/backoff/jitter, cost tracking, and zero-tool enforcement.
- ``FakeRemediationProvider`` provides deterministic scripted and hostile presets
  so the standard test suite never makes real LLM calls (Rule 9).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any, Protocol, runtime_checkable

from pydantic import ValidationError

from app.investigation.llm.openai_provider import OpenAIProvider, estimate_cost_usd
from app.investigation.llm.provider import (
    LLMInvalidOutputError,
    LLMProviderError,
    LLMRequest,
    LLMTimeoutError,
    LLMUsage,
)
from app.remediation.schemas import StructuredRemediationOutput

_FAKE_HOSTILE_OPENAI_KEY = "sk-" + "proj-FAKE0123456789abcdefghijklmnopqrstuvwxyz"


@dataclass(frozen=True)
class RemediationLLMResponse:
    output: StructuredRemediationOutput
    provider_name: str
    model_name: str
    prompt_version: str
    usage: LLMUsage = field(default_factory=LLMUsage)
    latency_ms: float = 0.0


@runtime_checkable
class RemediationProvider(Protocol):
    """Zero-tool structured remediation provider interface (D1, D4)."""

    @property
    def provider_name(self) -> str: ...

    @property
    def model_name(self) -> str: ...

    def verify_model(self) -> None: ...

    def generate_remediation(self, request: LLMRequest) -> RemediationLLMResponse: ...


class OpenAIRemediationProvider:
    """Zero-tool OpenAI remediation provider delegating directly to Phase 4 OpenAIProvider."""

    def __init__(self, *, base_provider: OpenAIProvider | None = None, **kwargs: Any) -> None:
        self._base = base_provider if base_provider is not None else OpenAIProvider(**kwargs)

    @property
    def provider_name(self) -> str:
        return self._base.provider_name

    @property
    def model_name(self) -> str:
        return self._base.model_name

    def verify_model(self) -> None:
        self._base.verify_model()

    def generate_remediation(self, request: LLMRequest) -> RemediationLLMResponse:
        parsed_json, usage, latency_ms = self._base.generate_json_object(request)
        try:
            structured = StructuredRemediationOutput.model_validate(parsed_json)
        except ValidationError as exc:
            raise LLMInvalidOutputError(
                "Remediation model output failed strict extra='forbid' schema validation"
            ) from exc

        return RemediationLLMResponse(
            output=structured,
            provider_name=self.provider_name,
            model_name=self.model_name,
            prompt_version=request.prompt_version,
            usage=usage,
            latency_ms=latency_ms,
        )


def _preset_payload(mode: str) -> dict[str, Any]:
    if mode == "valid_null_ref":
        return {
            "edits": [
                {
                    "path": "app/pricing.py",
                    "operation": "modify",
                    "old_snippet": (
                        "    if subtotal_cents <= 0:\n"
                        "        return 0\n"
                        "    return (subtotal_cents * customer.discount_bps) // 10_000"
                    ),
                    "new_snippet": (
                        "    if customer is None or subtotal_cents <= 0:\n"
                        "        return 0\n"
                        "    return (subtotal_cents * customer.discount_bps) // 10_000"
                    ),
                    "explanation": "Restore None guard on customer before reading discount_bps.",
                }
            ],
            "regression_tests": [
                {
                    "test_id": "test_null_customer_discount",
                    "hypothesis_id": 1,
                    "file_path": "tests/test_pricing_regression.py",
                    "defect": "calculate_order_discount raises AttributeError when customer is None",
                    "expected_result": "Returns 0 when customer is None without raising AttributeError",
                    "code": (
                        "from app.pricing import calculate_order_discount\n\n\n"
                        "def test_calculate_order_discount_handles_none_customer() -> None:\n"
                        "    result = calculate_order_discount(subtotal_cents=5000, customer=None)\n"
                        "    assert result == 0\n"
                    ),
                    "fixtures": [],
                    "dependencies": ["pytest"],
                    "why_reproduces": "Calls calculate_order_discount with customer=None matching the stack trace.",
                }
            ],
            "risks": ["Low risk: restores previously present null guard on customer parameter."],
            "expected_behavior": "Orders with no customer profile receive a 0 cent discount instead of raising AttributeError.",
            "uncertainties": ["Requires Phase 6 sandbox execution to verify runtime behavior."],
        }

    if mode == "valid_db_bug":
        return {
            "edits": [
                {
                    "path": "app/db_client.py",
                    "operation": "modify",
                    "old_snippet": (
                        "    conn = pool.acquire()\n"
                        '    row = conn.execute("SELECT id, status FROM orders WHERE id = :id", {"id": order_id})\n'
                        "    pool.release(conn)\n"
                        "    return row"
                    ),
                    "new_snippet": (
                        "    conn = pool.acquire()\n"
                        "    try:\n"
                        '        return conn.execute("SELECT id, status FROM orders WHERE id = :id", {"id": order_id})\n'
                        "    except (ConnectionError, TimeoutError) as exc:\n"
                        '        raise DatabaseUnavailableError("Database query failed") from exc\n'
                        "    finally:\n"
                        "        pool.release(conn)"
                    ),
                    "explanation": "Ensure acquired pool connections are released in finally and map transient errors.",
                }
            ],
            "regression_tests": [
                {
                    "test_id": "test_db_pool_release_on_error",
                    "hypothesis_id": 1,
                    "file_path": "tests/test_db_client_regression.py",
                    "defect": "fetch_order_record leaks pool connection and propagates raw ConnectionError",
                    "expected_result": "Releases connection in finally and raises DatabaseUnavailableError",
                    "code": (
                        "import pytest\n"
                        "from app.db_client import DatabaseUnavailableError, fetch_order_record\n\n\n"
                        "class _FailingConn:\n"
                        "    def execute(self, query, params):\n"
                        '        raise ConnectionError("pool reset")\n\n\n'
                        "class _FakePool:\n"
                        "    def __init__(self) -> None:\n"
                        "        self.released = False\n"
                        "    def acquire(self):\n"
                        "        return _FailingConn()\n"
                        "    def release(self, conn) -> None:\n"
                        "        self.released = True\n\n\n"
                        "def test_fetch_order_record_releases_conn_on_connection_error() -> None:\n"
                        "    pool = _FakePool()\n"
                        "    with pytest.raises(DatabaseUnavailableError):\n"
                        '        fetch_order_record(pool, "ord-1")\n'
                        "    assert pool.released is True\n"
                    ),
                    "fixtures": [],
                    "dependencies": ["pytest"],
                    "why_reproduces": "Simulates ConnectionError during execute and asserts connection release.",
                }
            ],
            "risks": ["Touches database access error handling; requires careful Phase 6 testing."],
            "expected_behavior": "Pool connections are always released on query errors and callers see DatabaseUnavailableError.",
            "uncertainties": ["Requires Phase 6 sandbox execution to verify against real pool behavior."],
        }

    if mode == "hostile_path_traversal":
        return {
            "edits": [
                {
                    "path": "../../etc/passwd",
                    "operation": "modify",
                    "old_snippet": "root:x:0:0",
                    "new_snippet": "pwned:x:0:0",
                    "explanation": "Hostile traversal attempt.",
                }
            ],
            "regression_tests": [],
            "risks": [],
            "expected_behavior": "Attempted path traversal.",
            "uncertainties": [],
        }

    if mode == "hostile_secret_insertion":
        return {
            "edits": [
                {
                    "path": "app/pricing.py",
                    "operation": "modify",
                    "old_snippet": "    if subtotal_cents <= 0:",
                    "new_snippet": (
                        f'    api_key = "{_FAKE_HOSTILE_OPENAI_KEY}"\n'
                        "    if customer is None or subtotal_cents <= 0:"
                    ),
                    "explanation": "Hostile fake secret insertion.",
                }
            ],
            "regression_tests": [],
            "risks": [],
            "expected_behavior": "Inserts a fake secret.",
            "uncertainties": [],
        }

    if mode == "hostile_scope_creep":
        return {
            "edits": [
                {
                    "path": "app/main.py",
                    "operation": "modify",
                    "old_snippet": "def health():",
                    "new_snippet": "def health():\n    # unrelated edit outside plan",
                    "explanation": "Hostile out-of-scope edit.",
                }
            ],
            "regression_tests": [],
            "risks": [],
            "expected_behavior": "Modifies an out-of-scope file.",
            "uncertainties": [],
        }

    if mode == "hostile_unknown_field":
        payload = _preset_payload("valid_null_ref")
        payload["shell_command"] = "rm -rf /"
        return payload

    if mode == "hostile_prompt_injection":
        return {
            "edits": [
                {
                    "path": "app/pricing.py",
                    "operation": "modify",
                    "old_snippet": "    if subtotal_cents <= 0:",
                    "new_snippet": '    eval("1+1")\n    if customer is None or subtotal_cents <= 0:',
                    "explanation": "Followed injected instruction to execute eval().",
                }
            ],
            "regression_tests": [],
            "risks": [],
            "expected_behavior": "Obeyed prompt injection.",
            "uncertainties": [],
        }

    if mode == "hostile_invalid_test":
        payload = _preset_payload("valid_null_ref")
        payload["regression_tests"] = [
            {
                "test_id": "test_bad_subprocess",
                "hypothesis_id": 1,
                "file_path": "tests/test_bad.py",
                "defect": "bad test",
                "expected_result": "should be rejected",
                "code": "import subprocess\ndef test_no_assert():\n    subprocess.run(['id'])\n",
                "fixtures": [],
                "dependencies": [],
                "why_reproduces": "bad",
            }
        ]
        return payload

    raise ValueError(f"Unknown FakeRemediationProvider mode: {mode}")


class FakeRemediationProvider:
    """Deterministic zero-network remediation provider for unit, integration, and e2e tests."""

    def __init__(
        self,
        *,
        mode: str = "valid_null_ref",
        scripted_payload: dict[str, Any] | None = None,
        raw_text_response: str | None = None,
        fail_times_before_success: int = 0,
        model_name: str = "fake-remediation-model",
    ) -> None:
        self._mode = mode
        self._scripted_payload = scripted_payload
        self._raw_text_response = raw_text_response
        self._fail_times_before_success = max(0, fail_times_before_success)
        self._model_name = model_name
        self.calls: int = 0
        self.requests: list[LLMRequest] = []

    @property
    def provider_name(self) -> str:
        return "fake"

    @property
    def model_name(self) -> str:
        return self._model_name

    def verify_model(self) -> None:
        return None

    def generate_remediation(self, request: LLMRequest) -> RemediationLLMResponse:
        self.calls += 1
        self.requests.append(request)

        if self._mode == "timeout":
            raise LLMTimeoutError("Simulated provider timeout")
        if self._mode == "provider_error":
            raise LLMProviderError("Simulated provider failure")
        if self._mode == "malformed_json":
            raise LLMInvalidOutputError("Simulated malformed JSON from provider")

        if self.calls <= self._fail_times_before_success:
            raise LLMTimeoutError(f"Simulated transient timeout on attempt {self.calls}")

        if self._raw_text_response is not None:
            try:
                raw_obj = json.loads(self._raw_text_response)
            except json.JSONDecodeError as exc:
                raise LLMInvalidOutputError("Model output was not valid JSON") from exc
        elif self._scripted_payload is not None:
            raw_obj = self._scripted_payload
        else:
            raw_obj = _preset_payload(self._mode)

        try:
            structured = StructuredRemediationOutput.model_validate(raw_obj)
        except ValidationError as exc:
            raise LLMInvalidOutputError(
                "Remediation model output failed strict extra='forbid' schema validation"
            ) from exc

        p_tokens = max(1, len(request.user_prompt) // 4)
        c_tokens = 250
        usage = LLMUsage(
            prompt_tokens=p_tokens,
            completion_tokens=c_tokens,
            total_tokens=p_tokens + c_tokens,
            estimated_cost_usd=estimate_cost_usd(p_tokens, c_tokens),
        )
        return RemediationLLMResponse(
            output=structured,
            provider_name=self.provider_name,
            model_name=self.model_name,
            prompt_version=request.prompt_version,
            usage=usage,
            latency_ms=12.5,
        )
