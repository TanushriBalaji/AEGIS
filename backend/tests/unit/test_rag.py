"""Milestone 4 unit tests: deterministic embedder, Qdrant helpers, RRF fusion, bounded context."""

from __future__ import annotations

import math
from types import SimpleNamespace

import pytest

from app.rag.embeddings import DeterministicHashEmbedder, EmbeddingService
from app.rag.qdrant_store import VectorSearchHit, chunk_id_to_point_id, collection_name_for
from app.rag.retriever import RetrievedChunk, assemble_bounded_context, reciprocal_rank_fusion


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))


def test_deterministic_hash_embedder_similarity_and_secret_redaction() -> None:
    embedder = DeterministicHashEmbedder(dimension=384)
    assert isinstance(embedder, EmbeddingService)

    v1 = embedder.embed_query("get_user_by_id discount calculation")
    v2 = embedder.embed_documents(["def get_user_by_id(users, user_id): return users.get(user_id)"])[0]
    v3 = embedder.embed_documents(["nginx ingress tls certificate renewal script"])[0]

    assert len(v1) == 384
    assert math.isclose(math.sqrt(sum(x * x for x in v1)), 1.0, rel_tol=1e-5)
    assert v1 == embedder.embed_query("get_user_by_id discount calculation")
    assert _cosine(v1, v2) > _cosine(v1, v3)

    # Secrets are redacted before embedding so raw secret values never influence vectors.
    key_a = "sk-" + "proj-FakeSecretAlpha1234567890abcd"
    key_b = "sk-" + "proj-FakeSecretBravo9876543210wxyz"
    s_a = embedder.embed_documents([f"key = {key_a}"])[0]
    s_b = embedder.embed_documents([f"key = {key_b}"])[0]
    assert s_a == s_b


def test_collection_naming_and_chunk_point_id_mapping() -> None:
    c1 = collection_name_for("aegis_code", "BAAI/bge-small-en-v1.5", 384)
    c2 = collection_name_for("aegis_code", "BAAI/bge-base-en-v1.5", 768)
    assert c1 == "aegis_code_baai_bge_small_en_v1_5_384"
    assert c1 != c2

    cid = "a" * 64
    pid = chunk_id_to_point_id(cid)
    assert pid == "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    with pytest.raises(ValueError):
        chunk_id_to_point_id("too-short")


def test_reciprocal_rank_fusion_dedupes_and_boosts_overlap() -> None:
    cid_both = "1" * 64
    cid_vec = "2" * 64
    cid_kw = "3" * 64

    vec_hits = [
        VectorSearchHit(cid_vec, 1, "a" * 40, "a.py", "fn_a", "FUNCTION", "python", 1, 5, 0.91),
        VectorSearchHit(cid_both, 1, "a" * 40, "b.py", "fn_b", "FUNCTION", "python", 1, 5, 0.85),
        # Duplicate vector hit should be ignored
        VectorSearchHit(cid_both, 1, "a" * 40, "b.py", "fn_b", "FUNCTION", "python", 1, 5, 0.80),
    ]
    kw_hits = [
        (SimpleNamespace(chunk_id=cid_both), 0.9),
        (SimpleNamespace(chunk_id=cid_kw), 0.7),
    ]

    fused = reciprocal_rank_fusion(vec_hits, kw_hits, k=60)
    assert [c.chunk_id for c in fused] == [cid_both, cid_vec, cid_kw]
    assert fused[0].sources == ("vector", "keyword")
    assert fused[0].vector_score == 0.85
    assert fused[0].keyword_score == 0.9


def test_assemble_bounded_context_enforces_byte_budget() -> None:
    chunks = [
        RetrievedChunk(
            chunk_id=f"{i}" * 64,
            repository_id=1,
            commit_hash="a" * 40,
            path=f"app/file_{i}.py",
            symbol_name=f"fn_{i}",
            symbol_type="FUNCTION",
            language="python",
            start_line=1,
            end_line=10,
            content="x" * 200,
            rrf_score=0.05 - i * 0.01,
            vector_score=0.8,
            keyword_score=0.5,
            retrieval_sources=("vector", "keyword"),
            category="source_code",
        )
        for i in range(5)
    ]
    result = assemble_bounded_context(chunks, max_bytes=600)
    assert len(result.chunks) == 2
    assert result.truncated is True
    assert result.total_bytes <= 600
    assert result.category_counts == {"source_code": 2}
