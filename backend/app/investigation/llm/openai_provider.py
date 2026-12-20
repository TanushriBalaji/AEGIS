"""Zero-tool OpenAI structured-output LLMProvider (D1, D12, Milestone 7)."""

from __future__ import annotations

import json
import logging
import random
import time
from typing import Any

import openai
from pydantic import ValidationError

from app.core.config import settings
from app.investigation.llm.provider import (
    LLMAuthenticationError,
    LLMInvalidOutputError,
    LLMModelNotFoundError,
    LLMProviderError,
    LLMRateLimitError,
    LLMRequest,
    LLMResponse,
    LLMTimeoutError,
    LLMUsage,
    StructuredInvestigationOutput,
)

logger = logging.getLogger(__name__)

# Conservative default per-1M-token USD estimates when model-specific pricing is unknown.
_DEFAULT_INPUT_COST_PER_1M = 0.50
_DEFAULT_OUTPUT_COST_PER_1M = 1.50


def estimate_cost_usd(prompt_tokens: int, completion_tokens: int) -> float:
    in_cost = (max(0, prompt_tokens) / 1_000_000.0) * _DEFAULT_INPUT_COST_PER_1M
    out_cost = (max(0, completion_tokens) / 1_000_000.0) * _DEFAULT_OUTPUT_COST_PER_1M
    return round(in_cost + out_cost, 6)


class OpenAIProvider:
    """Zero-tool OpenAI provider using the official openai SDK.

    - Model comes exclusively from settings (no hardcoded default; D12).
    - Verifies model existence via ``client.models.retrieve(model)`` on first use.
    - Passes ZERO tools/functions to ``chat.completions.create`` (D1).
    - Validates JSON output strictly with ``StructuredInvestigationOutput`` (extra="forbid").
    - Never logs API keys, raw prompts, or full model responses (Rule 2).
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model_name: str | None = None,
        timeout_seconds: float | None = None,
        max_retries: int = 2,
        client: Any | None = None,
    ) -> None:
        resolved_model = (model_name if model_name is not None else settings.llm_model).strip()
        if not resolved_model:
            raise LLMModelNotFoundError("LLM_MODEL must be configured before using OpenAIProvider")
        resolved_key = (
            api_key
            if api_key is not None
            else (settings.openai_api_key or "")
        )
        if client is None and not resolved_key.strip():
            raise LLMAuthenticationError("OPENAI_API_KEY is not configured")

        self._model_name = resolved_model
        self._timeout = float(timeout_seconds if timeout_seconds is not None else settings.llm_timeout_seconds)
        self._max_retries = max(0, min(int(max_retries), 4))
        self._verified = False
        self._client = client if client is not None else openai.OpenAI(
            api_key=resolved_key,
            timeout=self._timeout,
            max_retries=0,  # Managed explicitly with backoff + jitter below.
        )

    @property
    def provider_name(self) -> str:
        return "openai"

    @property
    def model_name(self) -> str:
        return self._model_name

    def verify_model(self) -> None:
        """Verify the configured model exists via the OpenAI SDK."""
        try:
            self._client.models.retrieve(self._model_name, timeout=min(10.0, self._timeout))
            self._verified = True
        except openai.AuthenticationError as exc:
            raise LLMAuthenticationError("OpenAI authentication failed") from exc
        except openai.NotFoundError as exc:
            raise LLMModelNotFoundError(f"Configured model '{self._model_name}' not found") from exc
        except openai.APITimeoutError as exc:
            raise LLMTimeoutError("OpenAI model verification timed out") from exc
        except openai.RateLimitError as exc:
            raise LLMRateLimitError("OpenAI rate limit during model verification") from exc
        except Exception as exc:
            raise LLMProviderError(f"OpenAI model verification failed: {type(exc).__name__}") from exc

    def generate_json_object(self, request: LLMRequest) -> tuple[dict[str, Any], LLMUsage, float]:
        """Shared zero-tool JSON object generation with model verification, retries, and cost tracking."""
        if not self._verified:
            self.verify_model()

        last_error: LLMProviderError | None = None
        for attempt in range(self._max_retries + 1):
            started = time.perf_counter()
            try:
                # Zero tools (D1): never pass tools, tool_choice, or functions.
                completion = self._client.chat.completions.create(
                    model=self._model_name,
                    messages=[
                        {"role": "system", "content": request.system_prompt},
                        {"role": "user", "content": request.user_prompt},
                    ],
                    response_format={"type": "json_object"},
                    max_completion_tokens=request.max_output_tokens,
                    temperature=request.temperature,
                    timeout=request.timeout_seconds,
                )
                latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                raw_content = (
                    completion.choices[0].message.content
                    if getattr(completion, "choices", None)
                    else None
                )
                if not isinstance(raw_content, str) or not raw_content.strip():
                    raise LLMInvalidOutputError("Model returned empty content")

                try:
                    parsed_json = json.loads(raw_content)
                except json.JSONDecodeError as exc:
                    raise LLMInvalidOutputError("Model output was not valid JSON") from exc

                if not isinstance(parsed_json, dict):
                    raise LLMInvalidOutputError("Model output must be a JSON object")

                raw_usage = getattr(completion, "usage", None)
                p_tokens = int(getattr(raw_usage, "prompt_tokens", 0) or 0)
                c_tokens = int(getattr(raw_usage, "completion_tokens", 0) or 0)
                t_tokens = int(getattr(raw_usage, "total_tokens", p_tokens + c_tokens) or (p_tokens + c_tokens))
                usage = LLMUsage(
                    prompt_tokens=p_tokens,
                    completion_tokens=c_tokens,
                    total_tokens=t_tokens,
                    estimated_cost_usd=estimate_cost_usd(p_tokens, c_tokens),
                )
                logger.info(
                    "openai_structured_generation_completed",
                    extra={
                        "model": self._model_name,
                        "prompt_version": request.prompt_version,
                        "request_hash": request.request_hash[:16],
                        "prompt_tokens": p_tokens,
                        "completion_tokens": c_tokens,
                        "estimated_cost_usd": usage.estimated_cost_usd,
                        "latency_ms": latency_ms,
                    },
                )
                return parsed_json, usage, latency_ms
            except LLMInvalidOutputError:
                raise
            except openai.AuthenticationError as exc:
                raise LLMAuthenticationError("OpenAI authentication failed") from exc
            except openai.NotFoundError as exc:
                raise LLMModelNotFoundError(f"Configured model '{self._model_name}' not found") from exc
            except openai.APITimeoutError as exc:
                last_error = LLMTimeoutError("OpenAI request timed out")
            except openai.RateLimitError as exc:
                last_error = LLMRateLimitError("OpenAI rate limit exceeded")
            except (openai.APIConnectionError, openai.InternalServerError) as exc:
                last_error = LLMProviderError(f"Transient OpenAI error: {type(exc).__name__}")
            except Exception as exc:
                raise LLMProviderError(f"OpenAI request failed: {type(exc).__name__}") from exc

            if attempt < self._max_retries:
                backoff = (0.5 * (2**attempt)) + random.uniform(0.0, 0.25)
                time.sleep(backoff)

        assert last_error is not None
        raise last_error

    def generate_structured(self, request: LLMRequest) -> LLMResponse:
        parsed_json, usage, latency_ms = self.generate_json_object(request)
        try:
            structured = StructuredInvestigationOutput.model_validate(parsed_json)
        except ValidationError as exc:
            raise LLMInvalidOutputError("Model output failed strict schema validation") from exc

        return LLMResponse(
            output=structured,
            provider_name=self.provider_name,
            model_name=self._model_name,
            prompt_version=request.prompt_version,
            usage=usage,
            latency_ms=latency_ms,
        )
