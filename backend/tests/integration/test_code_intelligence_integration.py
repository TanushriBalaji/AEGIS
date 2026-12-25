"""PostgreSQL integration tests for Milestone 3 indexing and 'simple' tsvector keyword search."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from app.code_intelligence.indexer import RepositoryIndexer, keyword_search_chunks
from app.code_intelligence.provider import LocalGitProvider
from app.detection.clock import FixedClock
from app.models.investigation import CodeChunk, Repository, RepositoryIndexRun, RepositoryIndexStatus

pytestmark = [pytest.mark.integration]


def test_fixture_repo_postgres_indexing_and_simple_tsvector_identifier_search(
    integration_session_factory: sessionmaker[Session],
) -> None:
    """Index /repos/demo-shop in aegis_test and verify 'simple' tsvector finds get_user_by_id."""
    repo_name = "demo-shop"
    provider = LocalGitProvider(repo_root="/repos")
    clock = FixedClock(datetime(2026, 12, 17, 10, 30, tzinfo=timezone.utc))
    indexer = RepositoryIndexer(provider, clock=clock)

    repo_id: int | None = None
    created_repo = False
    try:
        with integration_session_factory() as db:
            existing = db.scalar(select(Repository).where(Repository.name == repo_name))
            if existing is None:
                repo = Repository(name=repo_name, path_mappings={"/app": ""})
                db.add(repo)
                db.commit()
                db.refresh(repo)
                created_repo = True
            else:
                repo = existing
            repo_id = repo.id

            # First index (or incremental sync)
            res1 = indexer.index_repository(db, repo)
            db.commit()
            assert repo.index_status is RepositoryIndexStatus.READY
            assert len(res1.commit_hash) == 40

            # Second index on same commit must skip every file (idempotent)
            res2 = indexer.index_repository(db, repo)
            db.commit()
            assert res2.files_indexed == 0
            assert res2.files_skipped >= 7
            assert res2.chunks_upserted == 0

            # PostgreSQL 'simple' tsvector keyword search MUST find get_user_by_id
            hits = keyword_search_chunks(
                db,
                repository_id=repo.id,
                commit_hash=res1.commit_hash,
                query="get_user_by_id",
                limit=5,
            )
            assert len(hits) >= 1
            assert any(
                chunk.path == "app/pricing.py" and chunk.symbol_name == "get_user_by_id"
                for chunk, _ in hits
            )

            # Also verify AttributeError / create_order lookup
            order_hits = keyword_search_chunks(
                db,
                repository_id=repo.id,
                commit_hash=res1.commit_hash,
                query="create_order",
                limit=5,
            )
            assert any(
                chunk.path == "app/store.py" and chunk.symbol_name == "InMemoryStore.create_order"
                for chunk, _ in order_hits
            )
    finally:
        # Clean up test-created rows in aegis_test (exact-name guarded by integration_session_factory).
        if repo_id is not None:
            with integration_session_factory() as db:
                db.execute(delete(CodeChunk).where(CodeChunk.repository_id == repo_id))
                db.execute(delete(RepositoryIndexRun).where(RepositoryIndexRun.repository_id == repo_id))
                if created_repo:
                    db.execute(delete(Repository).where(Repository.id == repo_id))
                db.commit()
