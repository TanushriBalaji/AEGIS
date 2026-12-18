"""Deterministic anti-fabrication citation & schema validator (D3, Milestone 6)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.investigation.evidence import EvidenceSet, sanitize_plain_text

INSUFFICIENT_EVIDENCE_MESSAGE = "Insufficient evidence to determine the root cause."


class CodeCitationInput(BaseModel):
    """Strict schema for a source-code citation; unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=512)
    start_line: int = Field(..., ge=1)
    end_line: int = Field(..., ge=1)
    symbol_name: str | None = Field(default=None, max_length=255)
    commit_hash: str | None = Field(default=None, min_length=7, max_length=40)


class HypothesisInput(BaseModel):
    """Strict schema for a single model hypothesis; unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=255)
    summary: str = Field(..., min_length=1, max_length=1024)
    reasoning: str = Field(..., min_length=1, max_length=4096)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    contradicting_evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    code_citations: list[CodeCitationInput] = Field(default_factory=list, max_length=20)
    commit_hashes: list[str] = Field(default_factory=list, max_length=20)
    recommended_actions: list[str] = Field(default_factory=list, max_length=10)
    recommended_tests: list[str] = Field(default_factory=list, max_length=10)
    uncertainties: list[str] = Field(default_factory=list, max_length=10)
    llm_certainty: str | None = Field(default=None, max_length=64)


class ModelInvestigationOutput(BaseModel):
    """Strict top-level JSON schema expected from an LLM provider (D3)."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(..., min_length=1, max_length=2048)
    hypotheses: list[HypothesisInput] = Field(default_factory=list, max_length=10)
    unknowns: list[str] = Field(default_factory=list, max_length=20)
    security_notes: list[str] = Field(default_factory=list, max_length=10)


@dataclass(frozen=True)
class IndexedSymbolSpan:
    start_line: int
    end_line: int
    symbol_name: str | None


@dataclass(frozen=True)
class FileIndexBounds:
    path: str
    max_end_line: int
    spans: tuple[IndexedSymbolSpan, ...]


@dataclass(frozen=True)
class ValidationCatalog:
    """Authoritative ground truth built deterministically from Postgres + Git."""

    valid_evidence_ids: frozenset[str]
    repository_id: int | None = None
    indexed_commit_hash: str | None = None
    indexed_files: Mapping[str, FileIndexBounds] = field(default_factory=dict)
    valid_commit_hashes: frozenset[str] = field(default_factory=frozenset)

    def commit_is_valid(self, candidate: str) -> bool:
        cleaned = candidate.strip().lower()
        if not cleaned:
            return False
        for known in self.valid_commit_hashes:
            known_l = known.lower()
            if cleaned == known_l or (len(cleaned) >= 7 and known_l.startswith(cleaned)):
                return True
        if self.indexed_commit_hash:
            idx_l = self.indexed_commit_hash.lower()
            if cleaned == idx_l or (len(cleaned) >= 7 and idx_l.startswith(cleaned)):
                return True
        return False


def build_validation_catalog(
    *,
    evidence_set: EvidenceSet,
    code_chunks: Sequence[Any] = (),
    valid_commit_hashes: Sequence[str] = (),
    repository_id: int | None = None,
    indexed_commit_hash: str | None = None,
) -> ValidationCatalog:
    """Build a ValidationCatalog from the real EvidenceSet, indexed CodeChunks, and Git hashes."""
    by_path: dict[str, list[IndexedSymbolSpan]] = {}
    for chunk in code_chunks:
        c_repo = getattr(chunk, "repository_id", None)
        c_commit = getattr(chunk, "commit_hash", None)
        if repository_id is not None and c_repo is not None and c_repo != repository_id:
            continue
        if indexed_commit_hash is not None and c_commit is not None and c_commit != indexed_commit_hash:
            continue
        norm_path = str(getattr(chunk, "path")).strip().replace("\\", "/").lstrip("/")
        span = IndexedSymbolSpan(
            start_line=int(getattr(chunk, "start_line")),
            end_line=int(getattr(chunk, "end_line")),
            symbol_name=getattr(chunk, "symbol_name", None),
        )
        by_path.setdefault(norm_path, []).append(span)

    indexed_files = {
        path: FileIndexBounds(
            path=path,
            max_end_line=max(s.end_line for s in spans),
            spans=tuple(spans),
        )
        for path, spans in by_path.items()
    }

    commits = {c.strip().lower() for c in valid_commit_hashes if c and c.strip()}
    if indexed_commit_hash:
        commits.add(indexed_commit_hash.strip().lower())

    return ValidationCatalog(
        valid_evidence_ids=evidence_set.evidence_ids(),
        repository_id=repository_id,
        indexed_commit_hash=indexed_commit_hash,
        indexed_files=indexed_files,
        valid_commit_hashes=frozenset(commits),
    )


@dataclass(frozen=True)
class ValidatedCodeCitation:
    path: str
    start_line: int
    end_line: int
    symbol_name: str | None
    commit_hash: str | None


@dataclass(frozen=True)
class ValidatedHypothesis:
    title: str
    summary: str
    reasoning: str
    evidence_ids: tuple[str, ...]
    contradicting_evidence_ids: tuple[str, ...]
    code_citations: tuple[ValidatedCodeCitation, ...]
    commit_hashes: tuple[str, ...]
    recommended_actions: tuple[str, ...]
    recommended_tests: tuple[str, ...]
    uncertainties: tuple[str, ...]
    llm_certainty: str | None


@dataclass(frozen=True)
class RejectedHypothesis:
    title: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ValidatedInvestigationOutput:
    summary: str
    hypotheses: tuple[ValidatedHypothesis, ...]
    rejected_hypotheses: tuple[RejectedHypothesis, ...]
    unknowns: tuple[str, ...]
    security_notes: tuple[str, ...]
    insufficient_evidence: bool
    schema_errors: tuple[str, ...] = field(default_factory=tuple)


def _symbol_matches_at_location(
    bounds: FileIndexBounds,
    *,
    start_line: int,
    end_line: int,
    symbol_name: str,
) -> bool:
    target = symbol_name.strip()
    target_short = target.rsplit(".", 1)[-1]
    for span in bounds.spans:
        if span.end_line < start_line or span.start_line > end_line:
            continue
        if not span.symbol_name:
            continue
        span_sym = span.symbol_name.strip()
        span_short = span_sym.rsplit(".", 1)[-1]
        if target == span_sym or target_short == span_short:
            return True
    return False


def validate_model_output(
    raw_payload: Mapping[str, Any],
    catalog: ValidationCatalog,
) -> ValidatedInvestigationOutput:
    """Deterministically validate model JSON output against D3 anti-fabrication rules.

    - Rejects unknown JSON fields (Pydantic ``extra="forbid"``).
    - Rejects/drops any hypothesis citing unknown evidence IDs, unindexed files,
      out-of-bounds line ranges, missing symbols at that location, or unknown commits.
    - Sanitizes all surviving free-text fields (plain text, control chars stripped).
    - If no hypothesis survives, returns ``INSUFFICIENT_EVIDENCE_MESSAGE``.
    """
    try:
        parsed = ModelInvestigationOutput.model_validate(dict(raw_payload))
    except ValidationError as exc:
        err_msgs = tuple(
            sanitize_plain_text(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}", max_length=256)
            for err in exc.errors()[:10]
        )
        return ValidatedInvestigationOutput(
            summary=INSUFFICIENT_EVIDENCE_MESSAGE,
            hypotheses=(),
            rejected_hypotheses=(),
            unknowns=("Model output failed strict schema validation",),
            security_notes=("Rejected malformed or extra-field model JSON payload",),
            insufficient_evidence=True,
            schema_errors=err_msgs,
        )

    valid_hypotheses: list[ValidatedHypothesis] = []
    rejected: list[RejectedHypothesis] = []

    for hyp in parsed.hypotheses:
        reasons: list[str] = []

        if not hyp.evidence_ids:
            reasons.append("Hypothesis cites zero evidence IDs")
        else:
            unknown_ev = [eid for eid in hyp.evidence_ids if eid not in catalog.valid_evidence_ids]
            if unknown_ev:
                reasons.append(f"Unknown supporting evidence_id(s): {', '.join(unknown_ev[:5])}")

        unknown_contra = [
            eid for eid in hyp.contradicting_evidence_ids if eid not in catalog.valid_evidence_ids
        ]
        if unknown_contra:
            reasons.append(f"Unknown contradicting evidence_id(s): {', '.join(unknown_contra[:5])}")

        validated_citations: list[ValidatedCodeCitation] = []
        for cit in hyp.code_citations:
            norm_path = cit.path.strip().replace("\\", "/").lstrip("/")
            if cit.end_line < cit.start_line:
                reasons.append(f"Invalid line range {cit.start_line}-{cit.end_line} in {norm_path}")
                continue
            bounds = catalog.indexed_files.get(norm_path)
            if bounds is None:
                reasons.append(f"Cited file not in repository index: {norm_path}")
                continue
            if cit.start_line < 1 or cit.end_line > bounds.max_end_line:
                reasons.append(
                    f"Cited line range {cit.start_line}-{cit.end_line} exceeds indexed file bounds "
                    f"(1-{bounds.max_end_line}) for {norm_path}"
                )
                continue
            if cit.symbol_name and not _symbol_matches_at_location(
                bounds,
                start_line=cit.start_line,
                end_line=cit.end_line,
                symbol_name=cit.symbol_name,
            ):
                reasons.append(
                    f"Symbol '{cit.symbol_name}' not found at {norm_path}:{cit.start_line}-{cit.end_line}"
                )
                continue
            if cit.commit_hash and not catalog.commit_is_valid(cit.commit_hash):
                reasons.append(f"Cited commit hash not found in repository: {cit.commit_hash}")
                continue

            validated_citations.append(
                ValidatedCodeCitation(
                    path=norm_path,
                    start_line=cit.start_line,
                    end_line=cit.end_line,
                    symbol_name=sanitize_plain_text(cit.symbol_name, max_length=255) if cit.symbol_name else None,
                    commit_hash=cit.commit_hash.strip().lower() if cit.commit_hash else None,
                )
            )

        for sha in hyp.commit_hashes:
            if not catalog.commit_is_valid(sha):
                reasons.append(f"Cited commit hash not found in repository: {sha}")

        if reasons:
            rejected.append(
                RejectedHypothesis(
                    title=sanitize_plain_text(hyp.title, max_length=255),
                    reasons=tuple(reasons),
                )
            )
            continue

        valid_hypotheses.append(
            ValidatedHypothesis(
                title=sanitize_plain_text(hyp.title, max_length=255),
                summary=sanitize_plain_text(hyp.summary, max_length=1024),
                reasoning=sanitize_plain_text(hyp.reasoning, max_length=4096),
                evidence_ids=tuple(dict.fromkeys(hyp.evidence_ids)),
                contradicting_evidence_ids=tuple(dict.fromkeys(hyp.contradicting_evidence_ids)),
                code_citations=tuple(validated_citations),
                commit_hashes=tuple(dict.fromkeys(s.strip().lower() for s in hyp.commit_hashes)),
                recommended_actions=tuple(
                    sanitize_plain_text(a, max_length=512) for a in hyp.recommended_actions if a.strip()
                ),
                recommended_tests=tuple(
                    sanitize_plain_text(t, max_length=512) for t in hyp.recommended_tests if t.strip()
                ),
                uncertainties=tuple(
                    sanitize_plain_text(u, max_length=512) for u in hyp.uncertainties if u.strip()
                ),
                llm_certainty=sanitize_plain_text(hyp.llm_certainty, max_length=64) if hyp.llm_certainty else None,
            )
        )

    unknowns = tuple(sanitize_plain_text(u, max_length=512) for u in parsed.unknowns if u.strip())
    security_notes = tuple(sanitize_plain_text(n, max_length=512) for n in parsed.security_notes if n.strip())

    if not valid_hypotheses:
        return ValidatedInvestigationOutput(
            summary=INSUFFICIENT_EVIDENCE_MESSAGE,
            hypotheses=(),
            rejected_hypotheses=tuple(rejected),
            unknowns=unknowns,
            security_notes=security_notes,
            insufficient_evidence=True,
        )

    return ValidatedInvestigationOutput(
        summary=sanitize_plain_text(parsed.summary, max_length=2048),
        hypotheses=tuple(valid_hypotheses),
        rejected_hypotheses=tuple(rejected),
        unknowns=unknowns,
        security_notes=security_notes,
        insufficient_evidence=False,
    )


def validate_structured_output(
    structured: Any,
    catalog: ValidationCatalog,
) -> ValidatedInvestigationOutput:
    """Adapt a StructuredInvestigationOutput (from LLMProvider/FakeProvider) into validate_model_output."""
    hypotheses_payload: list[dict[str, Any]] = []
    for hyp in getattr(structured, "hypotheses", []):
        citations_payload = [
            {
                "path": cit.file_path,
                "start_line": cit.start_line,
                "end_line": cit.end_line,
                "symbol_name": cit.symbol_name,
                "commit_hash": catalog.indexed_commit_hash,
            }
            for cit in getattr(hyp, "code_citations", [])
        ]
        hypotheses_payload.append(
            {
                "title": hyp.title,
                "summary": hyp.summary,
                "reasoning": hyp.summary,
                "evidence_ids": list(hyp.supporting_evidence_ids),
                "contradicting_evidence_ids": list(hyp.contradicting_evidence_ids),
                "code_citations": citations_payload,
                "commit_hashes": list(hyp.commit_hashes),
                "recommended_actions": list(hyp.recommended_actions),
                "recommended_tests": list(hyp.recommended_tests),
                "uncertainties": [],
                "llm_certainty": hyp.model_self_certainty,
            }
        )

    observed = list(getattr(structured, "observed_facts", []))
    summary = (
        observed[0]
        if observed
        else (hypotheses_payload[0]["summary"] if hypotheses_payload else INSUFFICIENT_EVIDENCE_MESSAGE)
    )
    raw = {
        "summary": summary,
        "hypotheses": hypotheses_payload,
        "unknowns": list(getattr(structured, "unknowns", [])) + list(getattr(structured, "missing_evidence", [])),
        "security_notes": [],
    }
    return validate_model_output(raw, catalog)
