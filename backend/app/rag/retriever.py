"""Hybrid retriever combining Qdrant vector search + Postgres 'simple' keyword search via RRF (D8)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.code_intelligence.indexer import keyword_search_chunks
from app.core.config import get_settings
from app.models.investigation import CodeChunk, CodeSymbolType
from app.rag.embeddings import EmbeddingService
from app.rag.qdrant_store import QdrantVectorStore, VectorSearchHit

RetrievalCategory = Literal[
    "source_code",
    "documentation",
    "stack_trace_code",
    "git_change_summary",
]


@dataclass(frozen=True)
class FusedCandidate:
    chunk_id: str
    rrf_score: float
    vector_score: float | None
    keyword_score: float | None
    sources: tuple[str, ...]


@dataclass(frozen=True)
class RetrievedChunk:
    chunk_id: str
    repository_id: int
    commit_hash: str
    path: str
    symbol_name: str | None
    symbol_type: str
    language: str
    start_line: int
    end_line: int
    content: str
    rrf_score: float
    vector_score: float | None
    keyword_score: float | None
    retrieval_sources: tuple[str, ...]
    category: RetrievalCategory


@dataclass(frozen=True)
class RetrievalResult:
    chunks: tuple[RetrievedChunk, ...]
    total_bytes: int
    truncated: bool
    category_counts: dict[str, int] = field(default_factory=dict)


def reciprocal_rank_fusion(
    vector_hits: Sequence[VectorSearchHit],
    keyword_hits: Sequence[tuple[CodeChunk, float]],
    *,
    k: int = 60,
) -> list[FusedCandidate]:
    """Pure RRF merger: deduplicates by chunk_id and ranks deterministically."""
    if k <= 0:
        raise ValueError("RRF k parameter must be positive")

    scores: dict[str, float] = {}
    vec_scores: dict[str, float] = {}
    kw_scores: dict[str, float] = {}
    sources: dict[str, list[str]] = {}

    seen_vec: set[str] = set()
    rank = 0
    for hit in vector_hits:
        if hit.chunk_id in seen_vec:
            continue
        seen_vec.add(hit.chunk_id)
        rank += 1
        scores[hit.chunk_id] = scores.get(hit.chunk_id, 0.0) + 1.0 / (k + rank)
        vec_scores[hit.chunk_id] = hit.score
        sources.setdefault(hit.chunk_id, []).append("vector")

    seen_kw: set[str] = set()
    rank = 0
    for chunk, kw_score in keyword_hits:
        if chunk.chunk_id in seen_kw:
            continue
        seen_kw.add(chunk.chunk_id)
        rank += 1
        scores[chunk.chunk_id] = scores.get(chunk.chunk_id, 0.0) + 1.0 / (k + rank)
        kw_scores[chunk.chunk_id] = kw_score
        sources.setdefault(chunk.chunk_id, []).append("keyword")

    fused = [
        FusedCandidate(
            chunk_id=cid,
            rrf_score=score,
            vector_score=vec_scores.get(cid),
            keyword_score=kw_scores.get(cid),
            sources=tuple(sources[cid]),
        )
        for cid, score in scores.items()
    ]
    fused.sort(key=lambda item: (-item.rrf_score, item.chunk_id))
    return fused


def _categorize_chunk(chunk: CodeChunk, *, requested_category: RetrievalCategory | None) -> RetrievalCategory:
    if requested_category is not None:
        return requested_category
    if chunk.symbol_type is CodeSymbolType.DOCUMENTATION or chunk.language in ("markdown", "rst", "text"):
        return "documentation"
    return "source_code"


def assemble_bounded_context(
    chunks: Sequence[RetrievedChunk],
    *,
    max_bytes: int,
) -> RetrievalResult:
    """Enforce a strict UTF-8 byte budget over retrieved chunks."""
    selected: list[RetrievedChunk] = []
    total_bytes = 0
    truncated = False
    category_counts: dict[str, int] = {}

    for chunk in chunks:
        chunk_bytes = len(chunk.content.encode("utf-8")) + len(chunk.path.encode("utf-8")) + 64
        if total_bytes + chunk_bytes > max_bytes:
            truncated = True
            continue
        selected.append(chunk)
        total_bytes += chunk_bytes
        category_counts[chunk.category] = category_counts.get(chunk.category, 0) + 1

    return RetrievalResult(
        chunks=tuple(selected),
        total_bytes=total_bytes,
        truncated=truncated,
        category_counts=category_counts,
    )


class HybridRetriever:
    """Retrieves bounded code/doc context using Qdrant vector search + Postgres 'simple' keyword search."""

    def __init__(
        self,
        *,
        embedder: EmbeddingService,
        vector_store: QdrantVectorStore,
        rrf_k: int = 60,
        similarity_threshold: float | None = None,
        max_context_bytes: int | None = None,
    ) -> None:
        cfg = get_settings()
        self._embedder = embedder
        self._vector_store = vector_store
        self._rrf_k = rrf_k
        self._similarity_threshold = (
            similarity_threshold
            if similarity_threshold is not None
            else cfg.embedding_similarity_threshold
        )
        self._max_context_bytes = (
            max_context_bytes
            if max_context_bytes is not None
            else cfg.investigation_max_context_bytes
        )

    def retrieve(
        self,
        db: Session,
        *,
        repository_id: int,
        commit_hash: str,
        query: str,
        top_k: int = 8,
        mode: Literal["hybrid", "vector", "keyword"] = "hybrid",
        language: str | None = None,
        symbol_type: str | None = None,
        category: RetrievalCategory | None = None,
        similarity_threshold: float | None = None,
        max_context_bytes: int | None = None,
    ) -> RetrievalResult:
        cleaned = query.strip()
        if not cleaned or top_k <= 0:
            return RetrievalResult(chunks=(), total_bytes=0, truncated=False)

        threshold = self._similarity_threshold if similarity_threshold is None else similarity_threshold
        budget = self._max_context_bytes if max_context_bytes is None else max_context_bytes
        candidate_k = max(top_k * 2, 16)

        vector_hits: list[VectorSearchHit] = []
        keyword_hits: list[tuple[CodeChunk, float]] = []

        if mode in ("hybrid", "vector"):
            q_vec = self._embedder.embed_query(cleaned)
            vector_hits = self._vector_store.search(
                q_vec,
                repository_id=repository_id,
                commit_hash=commit_hash,
                limit=candidate_k,
                score_threshold=threshold,
                language=language,
                symbol_type=symbol_type,
            )

        if mode in ("hybrid", "keyword"):
            raw_kw = keyword_search_chunks(
                db,
                repository_id=repository_id,
                commit_hash=commit_hash,
                query=cleaned,
                limit=candidate_k,
            )
            for row, score in raw_kw:
                if language is not None and row.language != language:
                    continue
                if symbol_type is not None and row.symbol_type.value != symbol_type:
                    continue
                keyword_hits.append((row, score))

        fused = reciprocal_rank_fusion(vector_hits, keyword_hits, k=self._rrf_k)
        if not fused:
            return RetrievalResult(chunks=(), total_bytes=0, truncated=False)

        top_candidates = fused[:top_k]
        candidate_ids = [c.chunk_id for c in top_candidates]

        # Authoritative fetch from Postgres scoped strictly to (repository_id, commit_hash).
        db_chunks = {
            row.chunk_id: row
            for row in db.scalars(
                select(CodeChunk).where(
                    CodeChunk.repository_id == repository_id,
                    CodeChunk.commit_hash == commit_hash,
                    CodeChunk.chunk_id.in_(candidate_ids),
                )
            ).all()
        }

        ordered: list[RetrievedChunk] = []
        for cand in top_candidates:
            row = db_chunks.get(cand.chunk_id)
            if row is None:
                continue
            ordered.append(
                RetrievedChunk(
                    chunk_id=row.chunk_id,
                    repository_id=row.repository_id,
                    commit_hash=row.commit_hash,
                    path=row.path,
                    symbol_name=row.symbol_name,
                    symbol_type=row.symbol_type.value,
                    language=row.language,
                    start_line=row.start_line,
                    end_line=row.end_line,
                    content=row.content,
                    rrf_score=cand.rrf_score,
                    vector_score=cand.vector_score,
                    keyword_score=cand.keyword_score,
                    retrieval_sources=cand.sources,
                    category=_categorize_chunk(row, requested_category=category),
                )
            )

        return assemble_bounded_context(ordered, max_bytes=budget)
