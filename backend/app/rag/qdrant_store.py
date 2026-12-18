"""Qdrant vector store wrapper with strict repository & commit payload isolation (D8)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import re
from typing import Any
from uuid import UUID

from qdrant_client import QdrantClient, models

from app.core.config import get_settings
from app.models.investigation import CodeChunk

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def collection_name_for(prefix: str, model_name: str, dimension: int) -> str:
    """Build a deterministic Qdrant collection name scoped to model and dimension."""
    clean_prefix = _SLUG_RE.sub("_", prefix.lower()).strip("_") or "aegis_code"
    model_slug = _SLUG_RE.sub("_", model_name.lower()).strip("_") or "model"
    return f"{clean_prefix}_{model_slug}_{dimension}"


def chunk_id_to_point_id(chunk_id: str) -> str:
    """Deterministically map a 64-char hex SHA-256 chunk_id to a Qdrant UUID point ID."""
    cleaned = chunk_id.strip().lower()
    if len(cleaned) != 64:
        raise ValueError("chunk_id must be a 64-character hex string")
    return str(UUID(cleaned[:32]))


@dataclass(frozen=True)
class VectorSearchHit:
    chunk_id: str
    repository_id: int
    commit_hash: str
    path: str
    symbol_name: str | None
    symbol_type: str
    language: str
    start_line: int
    end_line: int
    score: float


class QdrantVectorStore:
    """Collection-per-model Qdrant wrapper with mandatory repository/commit filters."""

    def __init__(
        self,
        *,
        model_name: str,
        dimension: int,
        url: str | None = None,
        collection_prefix: str | None = None,
        timeout_seconds: float | None = None,
        client: QdrantClient | None = None,
    ) -> None:
        cfg = get_settings()
        self._url = url or cfg.qdrant_url
        self._timeout = timeout_seconds if timeout_seconds is not None else cfg.qdrant_timeout_seconds
        self._model_name = model_name
        self._dimension = dimension
        prefix = collection_prefix if collection_prefix is not None else cfg.qdrant_collection_prefix
        self._collection_name = collection_name_for(prefix, model_name, dimension)
        self._client = client or QdrantClient(url=self._url, timeout=self._timeout)

    @property
    def collection_name(self) -> str:
        return self._collection_name

    @property
    def dimension(self) -> int:
        return self._dimension

    def close(self) -> None:
        self._client.close()

    def ensure_collection(self) -> None:
        if not self._client.collection_exists(self._collection_name):
            self._client.create_collection(
                collection_name=self._collection_name,
                vectors_config=models.VectorParams(
                    size=self._dimension,
                    distance=models.Distance.COSINE,
                ),
            )
            self._client.create_payload_index(
                collection_name=self._collection_name,
                field_name="repository_id",
                field_schema=models.PayloadSchemaType.INTEGER,
            )
            for field_name in ("commit_hash", "language", "symbol_type", "chunk_id"):
                self._client.create_payload_index(
                    collection_name=self._collection_name,
                    field_name=field_name,
                    field_schema=models.PayloadSchemaType.KEYWORD,
                )

    def delete_collection(self) -> None:
        if self._client.collection_exists(self._collection_name):
            self._client.delete_collection(collection_name=self._collection_name)

    def upsert_chunks(
        self,
        chunks: Sequence[CodeChunk],
        vectors: Sequence[Sequence[float]],
    ) -> int:
        if len(chunks) != len(vectors):
            raise ValueError("chunks and vectors must have the same length")
        if not chunks:
            return 0
        self.ensure_collection()
        points: list[models.PointStruct] = []
        for chunk, vec in zip(chunks, vectors, strict=True):
            if len(vec) != self._dimension:
                raise ValueError(
                    f"Vector dimension mismatch: expected {self._dimension}, got {len(vec)}"
                )
            points.append(
                models.PointStruct(
                    id=chunk_id_to_point_id(chunk.chunk_id),
                    vector=[float(x) for x in vec],
                    payload={
                        "chunk_id": chunk.chunk_id,
                        "repository_id": int(chunk.repository_id),
                        "commit_hash": chunk.commit_hash,
                        "path": chunk.path,
                        "symbol_name": chunk.symbol_name,
                        "symbol_type": chunk.symbol_type.value
                        if hasattr(chunk.symbol_type, "value")
                        else str(chunk.symbol_type),
                        "language": chunk.language,
                        "start_line": int(chunk.start_line),
                        "end_line": int(chunk.end_line),
                    },
                )
            )
        self._client.upsert(collection_name=self._collection_name, points=points, wait=True)
        return len(points)

    def update_commit_hash(self, chunk_ids: Sequence[str], *, commit_hash: str) -> None:
        if not chunk_ids or not self._client.collection_exists(self._collection_name):
            return
        point_ids = [chunk_id_to_point_id(cid) for cid in chunk_ids]
        self._client.set_payload(
            collection_name=self._collection_name,
            payload={"commit_hash": commit_hash},
            points=point_ids,
            wait=True,
        )

    def delete_chunks(self, chunk_ids: Sequence[str]) -> int:
        if not chunk_ids or not self._client.collection_exists(self._collection_name):
            return 0
        point_ids = [chunk_id_to_point_id(cid) for cid in chunk_ids]
        self._client.delete(
            collection_name=self._collection_name,
            points_selector=models.PointIdsList(points=point_ids),
            wait=True,
        )
        return len(point_ids)

    def count_points(
        self,
        *,
        repository_id: int | None = None,
        commit_hash: str | None = None,
    ) -> int:
        if not self._client.collection_exists(self._collection_name):
            return 0
        conditions: list[models.Condition] = []
        if repository_id is not None:
            conditions.append(
                models.FieldCondition(
                    key="repository_id",
                    match=models.MatchValue(value=int(repository_id)),
                )
            )
        if commit_hash is not None:
            conditions.append(
                models.FieldCondition(
                    key="commit_hash",
                    match=models.MatchValue(value=commit_hash),
                )
            )
        flt = models.Filter(must=conditions) if conditions else None
        res = self._client.count(
            collection_name=self._collection_name,
            count_filter=flt,
            exact=True,
        )
        return int(res.count)

    def search(
        self,
        query_vector: Sequence[float],
        *,
        repository_id: int,
        commit_hash: str,
        limit: int = 10,
        score_threshold: float | None = None,
        language: str | None = None,
        symbol_type: str | None = None,
    ) -> list[VectorSearchHit]:
        """Vector search strictly filtered by repository_id and commit_hash (D8)."""
        if limit <= 0 or not self._client.collection_exists(self._collection_name):
            return []
        if len(query_vector) != self._dimension:
            raise ValueError(
                f"Query vector dimension mismatch: expected {self._dimension}, got {len(query_vector)}"
            )

        must_conditions: list[models.Condition] = [
            models.FieldCondition(
                key="repository_id",
                match=models.MatchValue(value=int(repository_id)),
            ),
            models.FieldCondition(
                key="commit_hash",
                match=models.MatchValue(value=commit_hash),
            ),
        ]
        if language is not None:
            must_conditions.append(
                models.FieldCondition(
                    key="language",
                    match=models.MatchValue(value=language),
                )
            )
        if symbol_type is not None:
            must_conditions.append(
                models.FieldCondition(
                    key="symbol_type",
                    match=models.MatchValue(value=symbol_type),
                )
            )

        response = self._client.query_points(
            collection_name=self._collection_name,
            query=[float(x) for x in query_vector],
            query_filter=models.Filter(must=must_conditions),
            limit=limit,
            score_threshold=score_threshold,
            with_payload=True,
        )

        hits: list[VectorSearchHit] = []
        for point in response.points:
            payload: dict[str, Any] = point.payload or {}
            # Defense-in-depth isolation check.
            if payload.get("repository_id") != int(repository_id):
                continue
            if payload.get("commit_hash") != commit_hash:
                continue
            chunk_id = payload.get("chunk_id")
            if not isinstance(chunk_id, str) or len(chunk_id) != 64:
                continue
            hits.append(
                VectorSearchHit(
                    chunk_id=chunk_id,
                    repository_id=int(payload["repository_id"]),
                    commit_hash=str(payload["commit_hash"]),
                    path=str(payload.get("path", "")),
                    symbol_name=payload.get("symbol_name"),
                    symbol_type=str(payload.get("symbol_type", "OTHER")),
                    language=str(payload.get("language", "unknown")),
                    start_line=int(payload.get("start_line", 1)),
                    end_line=int(payload.get("end_line", 1)),
                    score=float(point.score),
                )
            )
        return hits
