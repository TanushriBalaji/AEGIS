"""Embedding service: FastEmbed (BAAI/bge-small-en-v1.5 ONNX) + deterministic test embedder (D8)."""

from __future__ import annotations

from collections.abc import Sequence
import hashlib
import math
import re
from typing import Any, Protocol, runtime_checkable

from app.core.config import get_settings
from app.processing.redaction import build_default_redactor

_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")


@runtime_checkable
class EmbeddingService(Protocol):
    @property
    def model_name(self) -> str: ...

    @property
    def dimension(self) -> int: ...

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]: ...

    def embed_query(self, query: str) -> list[float]: ...


def _redact_before_embedding(texts: Sequence[str]) -> list[str]:
    """Fail-closed Phase 2 redaction before any text is embedded (D6/D8)."""
    redactor = build_default_redactor(redact_pii=False)
    return [str(redactor.redact_text(text).value) for text in texts]


class FastEmbedService:
    """ONNX-runtime embedding service using fastembed (no PyTorch dependency)."""

    def __init__(
        self,
        *,
        model_name: str | None = None,
        dimension: int | None = None,
        cache_dir: str | None = None,
        batch_size: int | None = None,
    ) -> None:
        cfg = get_settings()
        self._model_name = model_name or cfg.embedding_model
        self._dimension = dimension if dimension is not None else cfg.embedding_dimension
        self._cache_dir = cache_dir or cfg.embedding_cache_dir
        self._batch_size = batch_size if batch_size is not None else cfg.embedding_batch_size
        self._model: Any = None

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def dimension(self) -> int:
        return self._dimension

    def _get_model(self) -> Any:
        if self._model is None:
            from fastembed import TextEmbedding

            self._model = TextEmbedding(
                model_name=self._model_name,
                cache_dir=self._cache_dir,
            )
        return self._model

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        sanitized = _redact_before_embedding(texts)
        model = self._get_model()
        vectors: list[list[float]] = []
        for raw_vec in model.embed(sanitized, batch_size=self._batch_size):
            vec = [float(x) for x in raw_vec.tolist()]
            if len(vec) != self._dimension:
                raise ValueError(
                    f"Embedding dimension mismatch: expected {self._dimension}, got {len(vec)}"
                )
            vectors.append(vec)
        return vectors

    def embed_query(self, query: str) -> list[float]:
        sanitized = _redact_before_embedding([query])[0]
        model = self._get_model()
        if hasattr(model, "query_embed"):
            raw_vec = next(iter(model.query_embed(sanitized)))
        else:
            raw_vec = next(iter(model.embed([sanitized], batch_size=1)))
        vec = [float(x) for x in raw_vec.tolist()]
        if len(vec) != self._dimension:
            raise ValueError(
                f"Embedding dimension mismatch: expected {self._dimension}, got {len(vec)}"
            )
        return vec


def _tokenize_for_hash_embedding(text: str) -> list[str]:
    """Split identifiers (snake_case, camelCase) and words into normalized tokens."""
    expanded = _CAMEL_RE.sub(r"\1 \2", text).replace("_", " ")
    tokens = [tok.lower() for tok in _TOKEN_RE.findall(expanded) if len(tok) >= 2]
    # Include original snake_case/dotted tokens as exact features too.
    raw_lower = [tok.lower() for tok in re.findall(r"[A-Za-z0-9_]{3,}", text)]
    return tokens + raw_lower


class DeterministicHashEmbedder:
    """Zero-network, deterministic hash-based embedder for unit and integration tests (D8)."""

    def __init__(
        self,
        *,
        model_name: str = "test-hash-embedder-v1",
        dimension: int = 384,
    ) -> None:
        if dimension <= 0:
            raise ValueError("dimension must be positive")
        self._model_name = model_name
        self._dimension = dimension

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def dimension(self) -> int:
        return self._dimension

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self._dimension
        tokens = _tokenize_for_hash_embedding(text)
        if not tokens:
            vec[0] = 1.0
            return vec
        for token in tokens:
            digest = hashlib.sha256(token.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:4], "big") % self._dimension
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            vec[0] = 1.0
            return vec
        return [v / norm for v in vec]

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        sanitized = _redact_before_embedding(texts)
        return [self._embed_one(text) for text in sanitized]

    def embed_query(self, query: str) -> list[float]:
        sanitized = _redact_before_embedding([query])[0]
        return self._embed_one(sanitized)
