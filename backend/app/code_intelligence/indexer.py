"""Incremental, idempotent repository indexer into PostgreSQL + 'simple' keyword search (D8, D9)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Sequence

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.code_intelligence.parser import CodeChunkData, chunk_file
from app.code_intelligence.provider import RepositoryProvider, ScanResult
from app.detection.clock import Clock
from app.models.investigation import (
    CodeChunk,
    IndexRunStatus,
    Repository,
    RepositoryIndexRun,
    RepositoryIndexStatus,
)


class _UtcClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


@dataclass(frozen=True)
class IndexResult:
    run_id: int
    repository_id: int
    repository_name: str
    commit_hash: str
    files_scanned: int
    files_indexed: int
    files_skipped: int
    files_deleted: int
    chunks_upserted: int
    chunks_deleted: int
    upserted_chunk_ids: tuple[str, ...] = ()
    deleted_chunk_ids: tuple[str, ...] = ()
    skipped_reasons: dict[str, int] = field(default_factory=dict)


class RepositoryIndexer:
    """Incrementally indexes a registered repository's files into ``code_chunks``."""

    def __init__(
        self,
        provider: RepositoryProvider,
        *,
        clock: Clock | None = None,
        embedder: Any | None = None,
        vector_store: Any | None = None,
    ) -> None:
        self._provider = provider
        self._clock: Clock = clock or _UtcClock()
        self._embedder = embedder
        self._vector_store = vector_store

    def index_repository(
        self,
        db: Session,
        repository: Repository,
        *,
        triggered_by: int | None = None,
    ) -> IndexResult:
        started_at = self._clock.now()
        repository.index_status = RepositoryIndexStatus.INDEXING
        repository.last_error_class = None
        db.flush()

        try:
            scan: ScanResult = self._provider.scan_files(repository.name)
        except Exception as exc:
            repository.index_status = RepositoryIndexStatus.FAILED
            repository.last_error_class = type(exc).__name__
            repository.updated_at = self._clock.now()
            db.flush()
            raise

        run = RepositoryIndexRun(
            repository_id=repository.id,
            commit_hash=scan.commit_hash,
            status=IndexRunStatus.RUNNING,
            files_scanned=scan.files_scanned,
            triggered_by=triggered_by,
            started_at=started_at,
        )
        db.add(run)
        db.flush()

        try:
            existing_rows = list(
                db.scalars(
                    select(CodeChunk).where(CodeChunk.repository_id == repository.id)
                ).all()
            )
            existing_by_path: dict[str, list[CodeChunk]] = {}
            for row in existing_rows:
                existing_by_path.setdefault(row.path, []).append(row)

            seen_paths: set[str] = set()
            files_indexed = 0
            files_skipped = 0
            upserted_ids: list[str] = []
            upserted_rows: list[CodeChunk] = []
            commit_updated_ids: list[str] = []
            deleted_ids: list[str] = []
            languages_seen: set[str] = set()

            for repo_file in scan.files:
                seen_paths.add(repo_file.rel_path)
                languages_seen.add(repo_file.language)
                prev_chunks = existing_by_path.get(repo_file.rel_path, [])

                new_chunks: list[CodeChunkData] = chunk_file(
                    repo_name=repository.name,
                    commit_hash=scan.commit_hash,
                    path=repo_file.rel_path,
                    language=repo_file.language,
                    content=repo_file.content,
                )

                # Compare semantic chunk signatures (symbol_name, symbol_type, start_line, end_line, content_hash).
                prev_sig = sorted(
                    (c.symbol_name, c.symbol_type.value, c.start_line, c.end_line, c.content_hash)
                    for c in prev_chunks
                )
                new_sig = sorted(
                    (c.symbol_name, c.symbol_type.value, c.start_line, c.end_line, c.content_hash)
                    for c in new_chunks
                )

                if not new_chunks and not prev_chunks:
                    files_skipped += 1
                    continue

                if prev_chunks and prev_sig == new_sig:
                    files_skipped += 1
                    # If the repo moved to a new commit without changing this file,
                    # update commit_hash in place so commit-scoped queries find it without re-embedding.
                    if any(c.commit_hash != scan.commit_hash for c in prev_chunks):
                        db.execute(
                            update(CodeChunk)
                            .where(
                                CodeChunk.repository_id == repository.id,
                                CodeChunk.path == repo_file.rel_path,
                            )
                            .values(commit_hash=scan.commit_hash)
                        )
                        commit_updated_ids.extend(c.chunk_id for c in prev_chunks)
                    continue

                files_indexed += 1
                if prev_chunks:
                    prev_ids = [c.chunk_id for c in prev_chunks]
                    deleted_ids.extend(prev_ids)
                    db.execute(
                        delete(CodeChunk).where(CodeChunk.chunk_id.in_(prev_ids))
                    )
                    db.flush()

                now = self._clock.now()
                for chunk in new_chunks:
                    row = CodeChunk(
                        chunk_id=chunk.chunk_id,
                        repository_id=repository.id,
                        commit_hash=scan.commit_hash,
                        path=chunk.path,
                        symbol_name=chunk.symbol_name,
                        symbol_type=chunk.symbol_type,
                        language=chunk.language,
                        start_line=chunk.start_line,
                        end_line=chunk.end_line,
                        content_hash=chunk.content_hash,
                        content=chunk.content,
                        indexed_at=now,
                    )
                    db.add(row)
                    upserted_rows.append(row)
                    upserted_ids.append(chunk.chunk_id)

            # Remove chunks for files deleted from the repository.
            deleted_paths = sorted(set(existing_by_path.keys()) - seen_paths)
            for gone_path in deleted_paths:
                gone_ids = [c.chunk_id for c in existing_by_path[gone_path]]
                deleted_ids.extend(gone_ids)
                db.execute(delete(CodeChunk).where(CodeChunk.chunk_id.in_(gone_ids)))

            # Propagate incremental changes to Qdrant when embedder + vector_store are configured.
            if self._embedder is not None and self._vector_store is not None:
                if deleted_ids:
                    self._vector_store.delete_chunks(deleted_ids)
                if commit_updated_ids:
                    self._vector_store.update_commit_hash(
                        commit_updated_ids,
                        commit_hash=scan.commit_hash,
                    )
                if upserted_rows:
                    embed_texts = [
                        f"{row.path} {row.symbol_name or ''}\n{row.content}"
                        for row in upserted_rows
                    ]
                    vectors = self._embedder.embed_documents(embed_texts)
                    self._vector_store.upsert_chunks(upserted_rows, vectors)

            finished_at = self._clock.now()
            run.status = IndexRunStatus.COMPLETED
            run.files_indexed = files_indexed
            run.files_skipped = files_skipped
            run.files_deleted = len(deleted_paths)
            run.chunks_upserted = len(upserted_ids)
            run.chunks_deleted = len(deleted_ids)
            run.finished_at = finished_at

            repository.indexed_commit = scan.commit_hash
            repository.languages = sorted(languages_seen)
            repository.index_status = RepositoryIndexStatus.READY
            repository.last_indexed_at = finished_at
            repository.last_error_class = None
            repository.updated_at = finished_at
            db.flush()

            return IndexResult(
                run_id=run.id,
                repository_id=repository.id,
                repository_name=repository.name,
                commit_hash=scan.commit_hash,
                files_scanned=scan.files_scanned,
                files_indexed=files_indexed,
                files_skipped=files_skipped,
                files_deleted=len(deleted_paths),
                chunks_upserted=len(upserted_ids),
                chunks_deleted=len(deleted_ids),
                upserted_chunk_ids=tuple(upserted_ids),
                deleted_chunk_ids=tuple(deleted_ids),
                skipped_reasons=dict(scan.skipped_counts),
            )
        except Exception as exc:
            finished_at = self._clock.now()
            run.status = IndexRunStatus.FAILED
            run.error_class = type(exc).__name__
            run.finished_at = finished_at
            repository.index_status = RepositoryIndexStatus.FAILED
            repository.last_error_class = type(exc).__name__
            repository.updated_at = finished_at
            db.flush()
            raise


def keyword_search_chunks(
    db: Session,
    *,
    repository_id: int,
    commit_hash: str,
    query: str,
    limit: int = 10,
) -> Sequence[tuple[CodeChunk, float]]:
    """Keyword search over ``code_chunks`` scoped strictly to repository and commit.

    Always uses PostgreSQL's ``'simple'`` text search configuration to match
    ``trg_code_chunks_search_vector`` and preserve code identifiers such as
    ``get_user_by_id`` and ``AttributeError``.
    """
    cleaned = query.strip()
    if not cleaned or limit <= 0:
        return ()

    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    if dialect_name == "postgresql":
        ts_query = func.plainto_tsquery("simple", cleaned)
        rank = func.ts_rank_cd(CodeChunk.search_vector, ts_query).label("rank")
        stmt = (
            select(CodeChunk, rank)
            .where(
                CodeChunk.repository_id == repository_id,
                CodeChunk.commit_hash == commit_hash,
                CodeChunk.search_vector.op("@@")(ts_query),
            )
            .order_by(rank.desc(), CodeChunk.chunk_id.asc())
            .limit(limit)
        )
        return [(row, float(score or 0.0)) for row, score in db.execute(stmt).all()]

    # Portable fallback for in-memory SQLite unit tests.
    terms = [term.lower() for term in cleaned.split() if term.strip()]
    rows = list(
        db.scalars(
            select(CodeChunk).where(
                CodeChunk.repository_id == repository_id,
                CodeChunk.commit_hash == commit_hash,
            )
        ).all()
    )
    scored: list[tuple[CodeChunk, float]] = []
    for row in rows:
        haystack = f"{row.path} {row.symbol_name or ''} {row.content}".lower()
        hits = sum(1 for term in terms if term in haystack)
        if hits > 0:
            scored.append((row, hits / len(terms)))
    scored.sort(key=lambda item: (-item[1], item[0].chunk_id))
    return scored[:limit]
