"""Deterministic evidence model, provenance hashing, and plain-text sanitization (Milestone 6)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re

from app.models.investigation import InvestigationEvidenceType
from app.processing.redaction import RegexRedactor

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")


def sanitize_plain_text(
    text: str | None,
    *,
    max_length: int = 1024,
    allow_newlines: bool = False,
) -> str:
    """Return plain text with control characters stripped and length capped.

    Never emits HTML/markup transformations; strips ASCII control characters so
    rendered text is safe in API responses and UIs.
    """
    if not text:
        return ""
    cleaned = _CONTROL_CHAR_RE.sub("", str(text))
    if allow_newlines:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    else:
        cleaned = cleaned.replace("\r", " ").replace("\n", " ")
        cleaned = _MULTI_SPACE_RE.sub(" ", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip()
    return cleaned


def compute_provenance_hash(
    *,
    evidence_type: InvestigationEvidenceType,
    source_reference: str,
    repository_id: int | None,
    commit_hash: str | None,
    path: str | None,
    start_line: int | None,
    end_line: int | None,
    symbol_name: str | None,
    explanation: str,
) -> str:
    """Compute a deterministic 64-char SHA-256 provenance digest over canonical fields."""
    canonical = "|".join(
        [
            evidence_type.value,
            source_reference,
            "" if repository_id is None else str(repository_id),
            commit_hash or "",
            path or "",
            "" if start_line is None else str(start_line),
            "" if end_line is None else str(end_line),
            symbol_name or "",
            explanation,
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


@dataclass(frozen=True)
class EvidenceRecord:
    """One verifiable, provenance-hashed evidence item (no raw event duplication)."""

    evidence_id: str
    evidence_type: InvestigationEvidenceType
    source_reference: str
    timestamp: datetime | None
    repository_id: int | None
    commit_hash: str | None
    path: str | None
    start_line: int | None
    end_line: int | None
    symbol_name: str | None
    relevance_score: float
    provenance_hash: str
    explanation: str
    excerpt: str = ""
    contradicts: bool = False


@dataclass(frozen=True)
class EvidenceSet:
    """Immutable, bounded set of evidence items collected for an investigation."""

    items: tuple[EvidenceRecord, ...]
    dropped_count: int = 0

    @property
    def by_id(self) -> Mapping[str, EvidenceRecord]:
        return {item.evidence_id: item for item in self.items}

    def evidence_ids(self) -> frozenset[str]:
        return frozenset(item.evidence_id for item in self.items)

    def types_present(self) -> frozenset[InvestigationEvidenceType]:
        return frozenset(item.evidence_type for item in self.items if not item.contradicts)

    def get(self, evidence_id: str) -> EvidenceRecord | None:
        for item in self.items:
            if item.evidence_id == evidence_id:
                return item
        return None


class EvidenceBuilder:
    """Deterministic, deduplicating, bounded builder for EvidenceSet."""

    def __init__(self, *, max_items: int = 40, redactor: RegexRedactor | None = None) -> None:
        self._max_items = max(1, int(max_items))
        self._redactor = redactor or RegexRedactor()
        self._items: list[EvidenceRecord] = []
        self._seen_keys: set[tuple[str, str]] = set()
        self._dropped_count = 0

    def add(
        self,
        *,
        evidence_type: InvestigationEvidenceType,
        source_reference: str,
        explanation: str,
        relevance_score: float = 0.5,
        timestamp: datetime | None = None,
        repository_id: int | None = None,
        commit_hash: str | None = None,
        path: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
        symbol_name: str | None = None,
        excerpt: str = "",
        contradicts: bool = False,
    ) -> EvidenceRecord | None:
        cleaned_ref = sanitize_plain_text(source_reference, max_length=255)
        if not cleaned_ref:
            raise ValueError("source_reference must be non-empty")

        dedupe_key = (evidence_type.value, cleaned_ref)
        if dedupe_key in self._seen_keys:
            return None

        if len(self._items) >= self._max_items:
            self._dropped_count += 1
            return None

        redacted_explanation = str(self._redactor.redact_text(explanation).value) if explanation else ""
        redacted_excerpt = str(self._redactor.redact_text(excerpt).value) if excerpt else ""
        cleaned_explanation = sanitize_plain_text(redacted_explanation, max_length=1024)
        cleaned_excerpt = sanitize_plain_text(redacted_excerpt, max_length=1500, allow_newlines=True)
        cleaned_path = sanitize_plain_text(path, max_length=512) if path else None
        cleaned_symbol = sanitize_plain_text(symbol_name, max_length=255) if symbol_name else None
        bounded_score = round(max(0.0, min(1.0, float(relevance_score))), 4)

        prov_hash = compute_provenance_hash(
            evidence_type=evidence_type,
            source_reference=cleaned_ref,
            repository_id=repository_id,
            commit_hash=commit_hash,
            path=cleaned_path,
            start_line=start_line,
            end_line=end_line,
            symbol_name=cleaned_symbol,
            explanation=cleaned_explanation,
        )
        evidence_id = f"EVID-{len(self._items) + 1:03d}"
        record = EvidenceRecord(
            evidence_id=evidence_id,
            evidence_type=evidence_type,
            source_reference=cleaned_ref,
            timestamp=_utc(timestamp),
            repository_id=repository_id,
            commit_hash=commit_hash,
            path=cleaned_path,
            start_line=start_line,
            end_line=end_line,
            symbol_name=cleaned_symbol,
            relevance_score=bounded_score,
            provenance_hash=prov_hash,
            explanation=cleaned_explanation,
            excerpt=cleaned_excerpt,
            contradicts=contradicts,
        )
        self._seen_keys.add(dedupe_key)
        self._items.append(record)
        return record

    def build(self) -> EvidenceSet:
        return EvidenceSet(items=tuple(self._items), dropped_count=self._dropped_count)
