"""Zero-tool structured LLM provider abstraction and strict output schemas (D1, D3, D12)."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_plain_text(value: str, *, max_length: int) -> str:
    cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip()
    return cleaned


class LLMProviderError(Exception):
    """Base safe error class for LLM provider failures (never embeds secrets or prompts)."""

    error_class: str = "LLMProviderError"


class LLMTimeoutError(LLMProviderError):
    error_class = "LLMTimeoutError"


class LLMRateLimitError(LLMProviderError):
    error_class = "LLMRateLimitError"


class LLMAuthenticationError(LLMProviderError):
    error_class = "LLMAuthenticationError"


class LLMModelNotFoundError(LLMProviderError):
    error_class = "LLMModelNotFoundError"


class LLMInvalidOutputError(LLMProviderError):
    error_class = "LLMInvalidOutputError"


class CodeCitationDraft(BaseModel):
    """Candidate source-code reference proposed by the model (verified deterministically in D3)."""

    model_config = ConfigDict(extra="forbid")

    repository_name: str = Field(min_length=1, max_length=128)
    file_path: str = Field(min_length=1, max_length=512)
    start_line: int = Field(ge=1, le=1_000_000)
    end_line: int = Field(ge=1, le=1_000_000)
    symbol_name: str | None = Field(default=None, max_length=256)

    @field_validator("repository_name", "file_path")
    @classmethod
    def clean_path_fields(cls, value: str) -> str:
        cleaned = _sanitize_plain_text(value, max_length=512)
        if not cleaned:
            raise ValueError("citation field must not be blank")
        return cleaned


class HypothesisDraft(BaseModel):
    """One candidate root-cause hypothesis returned by the model.

    Note: ``model_self_certainty`` is stored for telemetry/audit only and is NEVER
    used in deterministic confidence scoring (D4).
    """

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=240)
    summary: str = Field(min_length=1, max_length=2000)
    supporting_evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    contradicting_evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    code_citations: list[CodeCitationDraft] = Field(default_factory=list, max_length=20)
    commit_hashes: list[str] = Field(default_factory=list, max_length=10)
    model_self_certainty: Literal["HIGH", "MEDIUM", "LOW", "UNKNOWN"] = "UNKNOWN"
    recommended_actions: list[str] = Field(default_factory=list, max_length=10)
    recommended_tests: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        cleaned = _sanitize_plain_text(value, max_length=240)
        if not cleaned:
            raise ValueError("title must not be blank")
        return cleaned

    @field_validator("summary")
    @classmethod
    def clean_summary(cls, value: str) -> str:
        cleaned = _sanitize_plain_text(value, max_length=2000)
        if not cleaned:
            raise ValueError("summary must not be blank")
        return cleaned

    @field_validator("recommended_actions", "recommended_tests")
    @classmethod
    def clean_string_lists(cls, values: list[str]) -> list[str]:
        return [
            cleaned
            for item in values[:10]
            if (cleaned := _sanitize_plain_text(item, max_length=400))
        ]


class StructuredInvestigationOutput(BaseModel):
    """Single JSON object returned by the zero-tool LLM step (D1, D3)."""

    model_config = ConfigDict(extra="forbid")

    observed_facts: list[str] = Field(default_factory=list, max_length=30)
    hypotheses: list[HypothesisDraft] = Field(default_factory=list, max_length=5)
    unknowns: list[str] = Field(default_factory=list, max_length=20)
    missing_evidence: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("observed_facts", "unknowns", "missing_evidence")
    @classmethod
    def clean_notes(cls, values: list[str]) -> list[str]:
        return [
            cleaned
            for item in values[:30]
            if (cleaned := _sanitize_plain_text(item, max_length=500))
        ]


@dataclass(frozen=True)
class LLMRequest:
    """Bounded, zero-tool request sent to an LLMProvider."""

    system_prompt: str
    user_prompt: str
    prompt_version: str
    max_output_tokens: int
    temperature: float = 0.0
    timeout_seconds: float = 30.0
    request_hash: str = ""


@dataclass(frozen=True)
class LLMUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0


@dataclass(frozen=True)
class LLMResponse:
    output: StructuredInvestigationOutput
    provider_name: str
    model_name: str
    prompt_version: str
    usage: LLMUsage = field(default_factory=LLMUsage)
    latency_ms: float = 0.0


@runtime_checkable
class LLMProvider(Protocol):
    """Provider interface for zero-tool structured investigation generation (D1, D12)."""

    @property
    def provider_name(self) -> str: ...

    @property
    def model_name(self) -> str: ...

    def verify_model(self) -> None:
        """Verify the configured model exists/is accessible via the provider SDK."""
        ...

    def generate_structured(self, request: LLMRequest) -> LLMResponse:
        """Send one bounded evidence payload and return a schema-validated JSON object."""
        ...
