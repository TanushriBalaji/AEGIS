"""Phase 4 RAG subsystem: embeddings, Qdrant vector store, and hybrid RRF retrieval (D8)."""

from app.rag.embeddings import (
    DeterministicHashEmbedder,
    EmbeddingService,
    FastEmbedService,
)
from app.rag.qdrant_store import (
    QdrantVectorStore,
    VectorSearchHit,
    chunk_id_to_point_id,
    collection_name_for,
)
from app.rag.retriever import (
    HybridRetriever,
    RetrievalResult,
    RetrievedChunk,
    assemble_bounded_context,
    reciprocal_rank_fusion,
)

__all__ = [
    "DeterministicHashEmbedder",
    "EmbeddingService",
    "FastEmbedService",
    "HybridRetriever",
    "QdrantVectorStore",
    "RetrievalResult",
    "RetrievedChunk",
    "VectorSearchHit",
    "assemble_bounded_context",
    "chunk_id_to_point_id",
    "collection_name_for",
    "reciprocal_rank_fusion",
]
