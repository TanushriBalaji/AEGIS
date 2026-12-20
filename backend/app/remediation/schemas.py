"""Strict extra='forbid' Pydantic v2 schemas for Phase 5 structured LLM outputs (D1).

The LLM emits structured file edits (never raw unified diffs or line numbers)
and non-executed regression test definitions. Unknown JSON fields are rejected.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_plain_text(value: str, *, max_length: int) -> str:
    cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip()
    return cleaned


class FileEditDraft(BaseModel):
    """Single structured file edit returned by the LLM (D1: modify or add only; no delete)."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=512)
    operation: Literal["modify", "add"]
    old_snippet: str | None = Field(default=None, max_length=65_536)
    new_snippet: str | None = Field(default=None, max_length=65_536)
    new_content: str | None = Field(default=None, max_length=65_536)
    explanation: str = Field(min_length=1, max_length=1000)

    @field_validator("path")
    @classmethod
    def clean_path(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("path must not contain NUL bytes")
        cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
        if not cleaned:
            raise ValueError("path must not be blank")
        return cleaned

    @field_validator("explanation")
    @classmethod
    def clean_explanation(cls, value: str) -> str:
        cleaned = _sanitize_plain_text(value, max_length=1000)
        if not cleaned:
            raise ValueError("explanation must not be blank")
        return cleaned

    @model_validator(mode="after")
    def validate_operation_fields(self) -> FileEditDraft:
        if self.operation == "modify":
            if not self.old_snippet:
                raise ValueError("modify operation requires a non-empty old_snippet")
            if self.new_snippet is None:
                raise ValueError("modify operation requires new_snippet")
            if self.new_content is not None:
                raise ValueError("modify operation must not set new_content")
        elif self.operation == "add":
            if self.new_content is None or not self.new_content.strip():
                raise ValueError("add operation requires non-empty new_content")
            if self.old_snippet is not None or self.new_snippet is not None:
                raise ValueError("add operation must not set old_snippet or new_snippet")
        return self


class RegressionTestDraft(BaseModel):
    """Structured regression test artifact proposed by the LLM (D6: validated statically, never executed)."""

    model_config = ConfigDict(extra="forbid")

    test_id: str = Field(min_length=1, max_length=64)
    hypothesis_id: int | None = Field(default=None, ge=1)
    file_path: str = Field(min_length=1, max_length=512)
    defect: str = Field(min_length=1, max_length=2000)
    expected_result: str = Field(min_length=1, max_length=2000)
    code: str = Field(min_length=1, max_length=65_536)
    fixtures: list[str] = Field(default_factory=list, max_length=20)
    dependencies: list[str] = Field(default_factory=list, max_length=20)
    why_reproduces: str = Field(min_length=1, max_length=2000)

    @field_validator("test_id", "file_path")
    @classmethod
    def clean_identifiers(cls, value: str) -> str:
        cleaned = _sanitize_plain_text(value, max_length=512)
        if not cleaned:
            raise ValueError("identifier field must not be blank")
        return cleaned

    @field_validator("defect", "expected_result", "why_reproduces")
    @classmethod
    def clean_descriptions(cls, value: str) -> str:
        cleaned = _sanitize_plain_text(value, max_length=2000)
        if not cleaned:
            raise ValueError("description field must not be blank")
        return cleaned

    @field_validator("fixtures", "dependencies")
    @classmethod
    def clean_string_lists(cls, values: list[str]) -> list[str]:
        return [
            cleaned
            for item in values[:20]
            if (cleaned := _sanitize_plain_text(item, max_length=200))
        ]


class StructuredRemediationOutput(BaseModel):
    """Single JSON object returned by the zero-tool Phase 5 LLM call (D1)."""

    model_config = ConfigDict(extra="forbid")

    edits: list[FileEditDraft] = Field(min_length=1, max_length=20)
    regression_tests: list[RegressionTestDraft] = Field(default_factory=list, max_length=10)
    risks: list[str] = Field(default_factory=list, max_length=20)
    expected_behavior: str = Field(min_length=1, max_length=4000)
    uncertainties: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("expected_behavior")
    @classmethod
    def clean_expected_behavior(cls, value: str) -> str:
        cleaned = _sanitize_plain_text(value, max_length=4000)
        if not cleaned:
            raise ValueError("expected_behavior must not be blank")
        return cleaned

    @field_validator("risks", "uncertainties")
    @classmethod
    def clean_notes(cls, values: list[str]) -> list[str]:
        return [
            cleaned
            for item in values[:20]
            if (cleaned := _sanitize_plain_text(item, max_length=500))
        ]
