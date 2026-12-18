"""Milestone 4 integration tests against live Compose Qdrant + Postgres aegis_test (no model download)."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from app.code_intelligence.indexer import RepositoryIndexer
from app.code_intelligence.provider import LocalGitProvider
from app.detection.clock import FixedClock
from app.models.investigation import (
    CodeChunk,
    CodeSymbolType,
    Repository,
    RepositoryIndexRun,
)
from app.rag.embeddings import DeterministicHashEmbedder
from app.rag.qdrant_store import QdrantVectorStore
from app.rag.retriever import HybridRetriever

pytestmark = [pytest.mark.integration]


class _CountingEmbedder(DeterministicHashEmbedder):
    """Wraps DeterministicHashEmbedder to count embedded document calls."""

    def __init__(self, *, dimension: int = 384) -> None:
        super().__init__(model_name="test-counting-hash-v1", dimension=dimension)
        self.embedded_doc_count = 0

    def embed_documents(self, texts):
        self.embedded_doc_count += len(texts)
        return super().embed_documents(texts)


def _git(repo_dir: Path, args: list[str]) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "test@aegis.local",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "test@aegis.local",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        shell=False,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def _create_git_repo(root: Path, name: str, files: dict[str, str]) -> Path:
    repo = root / name
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, ["init", "-b", "main"])
    _git(repo, ["config", "user.name", "Test Bot"])
    _git(repo, ["config", "user.email", "test@aegis.local"])
    for rel_path, content in files.items():
        fpath = repo / rel_path
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
    _git(repo, ["add", "."])
    _git(repo, ["commit", "-m", "initial commit"])
    return repo


def test_rag_vector_keyword_hybrid_and_repo_commit_isolation(
    integration_session_factory: sessionmaker[Session],
    tmp_path: Path,
) -> None:
    """Prove vector/keyword/hybrid retrieval, strict repo isolation, and commit isolation on live Qdrant."""
    run_id = uuid4().hex[:8]
    embedder = DeterministicHashEmbedder(model_name=f"test-hash-{run_id}", dimension=384)
    store = QdrantVectorStore(
        model_name=embedder.model_name,
        dimension=embedder.dimension,
        collection_prefix=f"test_rag_{run_id}",
    )
    retriever = HybridRetriever(
        embedder=embedder,
        vector_store=store,
        similarity_threshold=0.25,
    )

    repo_a_name = f"test-rag-a-{run_id}"
    repo_b_name = f"test-rag-b-{run_id}"
    repo_ids: list[int] = []

    try:
        _create_git_repo(
            tmp_path,
            repo_a_name,
            {
                "app/pricing.py": (
                    "def calculate_order_discount(subtotal, customer):\n"
                    "    return (subtotal * customer.discount_bps) // 10000\n\n"
                    "def get_user_by_id(users, user_id):\n"
                    "    return users.get(user_id)\n"
                ),
                "app/shared_identical.py": (
                    "def shared_identical_helper(order_id):\n"
                    '    return f"identical_payload_body_{order_id}"\n'
                ),
                "README.md": "# Repo A\n\nPricing service documentation.\n",
            },
        )
        _create_git_repo(
            tmp_path,
            repo_b_name,
            {
                "app/exclusive_match.py": (
                    "def ZIRCONIUM_EXCLUSIVE_MARKER_999():\n"
                    '    return "ZIRCONIUM_EXCLUSIVE_MARKER_999"\n'
                ),
                "app/shared_identical.py": (
                    "def shared_identical_helper(order_id):\n"
                    '    return f"identical_payload_body_{order_id}"\n'
                ),
            },
        )

        provider = LocalGitProvider(repo_root=tmp_path)
        clock = FixedClock(datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))
        indexer = RepositoryIndexer(provider, clock=clock, embedder=embedder, vector_store=store)

        with integration_session_factory() as db:
            repo_a = Repository(name=repo_a_name)
            repo_b = Repository(name=repo_b_name)
            db.add_all([repo_a, repo_b])
            db.commit()
            db.refresh(repo_a)
            db.refresh(repo_b)
            repo_ids = [repo_a.id, repo_b.id]

            res_a = indexer.index_repository(db, repo_a)
            res_b = indexer.index_repository(db, repo_b)
            db.commit()

            assert store.count_points(repository_id=repo_a.id, commit_hash=res_a.commit_hash) == res_a.chunks_upserted
            assert store.count_points(repository_id=repo_b.id, commit_hash=res_b.commit_hash) == res_b.chunks_upserted

            # 1. Vector, keyword ('simple'), and hybrid retrieval on repo_a
            for mode in ("vector", "keyword", "hybrid"):
                result = retriever.retrieve(
                    db,
                    repository_id=repo_a.id,
                    commit_hash=res_a.commit_hash,
                    query="get_user_by_id",
                    mode=mode,  # type: ignore[arg-type]
                    top_k=5,
                )
                assert len(result.chunks) >= 1, f"Expected hit in {mode} mode"
                assert any(c.symbol_name == "get_user_by_id" for c in result.chunks)
                # Chunk IDs must match Postgres code_chunks exactly.
                db_ids = set(
                    db.scalars(
                        select(CodeChunk.chunk_id).where(CodeChunk.repository_id == repo_a.id)
                    ).all()
                )
                assert all(c.chunk_id in db_ids for c in result.chunks)

            # 2. Repository isolation: exact-match query for repo_b's unique symbol against repo_a returns 0 hits!
            for mode in ("vector", "keyword", "hybrid"):
                leak_check = retriever.retrieve(
                    db,
                    repository_id=repo_a.id,
                    commit_hash=res_a.commit_hash,
                    query="ZIRCONIUM_EXCLUSIVE_MARKER_999",
                    mode=mode,  # type: ignore[arg-type]
                    top_k=5,
                )
                assert all(c.repository_id == repo_a.id for c in leak_check.chunks)
                assert not any(
                    "ZIRCONIUM_EXCLUSIVE_MARKER_999" in c.content for c in leak_check.chunks
                )
                assert len(leak_check.chunks) == 0

            # Confirm repo_b DOES find its own exact match.
            repo_b_hit = retriever.retrieve(
                db,
                repository_id=repo_b.id,
                commit_hash=res_b.commit_hash,
                query="ZIRCONIUM_EXCLUSIVE_MARKER_999",
                mode="hybrid",
                top_k=5,
            )
            assert len(repo_b_hit.chunks) == 1
            assert repo_b_hit.chunks[0].repository_id == repo_b.id

            # 2b. Identical chunk text in BOTH repos: querying repo_a returns ONLY repo_a chunks (0 from repo_b).
            for mode in ("vector", "keyword", "hybrid"):
                shared_res = retriever.retrieve(
                    db,
                    repository_id=repo_a.id,
                    commit_hash=res_a.commit_hash,
                    query="shared_identical_helper identical_payload_body",
                    mode=mode,  # type: ignore[arg-type]
                    top_k=10,
                )
                assert len(shared_res.chunks) >= 1, f"Expected repo_a hit in {mode} mode"
                assert all(c.repository_id == repo_a.id for c in shared_res.chunks)
                assert not any(c.repository_id == repo_b.id for c in shared_res.chunks)

            # 3. Commit isolation: querying repo_a with a different commit hash returns 0 hits.
            wrong_commit = "0" * 40
            for mode in ("vector", "keyword", "hybrid"):
                commit_check = retriever.retrieve(
                    db,
                    repository_id=repo_a.id,
                    commit_hash=wrong_commit,
                    query="get_user_by_id",
                    mode=mode,  # type: ignore[arg-type]
                    top_k=5,
                )
                assert len(commit_check.chunks) == 0
    finally:
        store.delete_collection()
        store.close()
        if repo_ids:
            with integration_session_factory() as db:
                db.execute(delete(CodeChunk).where(CodeChunk.repository_id.in_(repo_ids)))
                db.execute(delete(RepositoryIndexRun).where(RepositoryIndexRun.repository_id.in_(repo_ids)))
                db.execute(delete(Repository).where(Repository.id.in_(repo_ids)))
                db.commit()


def test_rag_incremental_updates_and_deletions_propagate_to_qdrant(
    integration_session_factory: sessionmaker[Session],
    tmp_path: Path,
) -> None:
    """Prove incremental re-indexing updates/deletes Qdrant points without re-embedding unchanged files."""
    run_id = uuid4().hex[:8]
    embedder = _CountingEmbedder(dimension=384)
    store = QdrantVectorStore(
        model_name=embedder.model_name,
        dimension=embedder.dimension,
        collection_prefix=f"test_rag_inc_{run_id}",
    )
    retriever = HybridRetriever(embedder=embedder, vector_store=store, similarity_threshold=0.25)
    repo_name = f"test-rag-inc-{run_id}"
    repo_id: int | None = None

    try:
        repo_dir = _create_git_repo(
            tmp_path,
            repo_name,
            {
                "app/stable.py": "def stable_keep_fn():\n    return 'stable_unchanged_marker'\n",
                "app/changing.py": "def changing_fn():\n    return 'old_version_alpha'\n",
                "app/removable.py": "def doomed_fn():\n    return 'removable_marker_zzz'\n",
            },
        )
        provider = LocalGitProvider(repo_root=tmp_path)
        clock = FixedClock(datetime(2026, 12, 17, 12, 10, tzinfo=timezone.utc))
        indexer = RepositoryIndexer(provider, clock=clock, embedder=embedder, vector_store=store)

        with integration_session_factory() as db:
            repo = Repository(name=repo_name)
            db.add(repo)
            db.commit()
            db.refresh(repo)
            repo_id = repo.id

            # Initial index: 3 files, 3 chunks embedded
            res1 = indexer.index_repository(db, repo)
            db.commit()
            assert res1.chunks_upserted == 3
            assert embedder.embedded_doc_count == 3
            assert store.count_points(repository_id=repo.id, commit_hash=res1.commit_hash) == 3

            # Modify 1 file, delete 1 file, leave stable.py untouched
            (repo_dir / "app" / "changing.py").write_text(
                "def changing_fn():\n    return 'new_version_omega'\n",
                encoding="utf-8",
            )
            (repo_dir / "app" / "removable.py").unlink()
            _git(repo_dir, ["add", "-A"])
            _git(repo_dir, ["commit", "-m", "modify changing.py and remove removable.py"])

            res2 = indexer.index_repository(db, repo)
            db.commit()
            assert res2.files_indexed == 1
            assert res2.files_skipped == 1
            assert res2.files_deleted == 1
            assert res2.chunks_upserted == 1
            assert res2.chunks_deleted == 2
            # Only the 1 modified chunk was embedded (unchanged stable.py was NOT re-embedded!)
            assert embedder.embedded_doc_count == 4
            assert store.count_points(repository_id=repo.id) == 2
            assert store.count_points(repository_id=repo.id, commit_hash=res2.commit_hash) == 2

            # Unchanged stable_keep_fn is still retrievable at the new commit hash!
            stable_res = retriever.retrieve(
                db,
                repository_id=repo.id,
                commit_hash=res2.commit_hash,
                query="stable_keep_fn",
                mode="vector",
                top_k=5,
            )
            assert any(c.symbol_name == "stable_keep_fn" for c in stable_res.chunks)

            # Modified chunk returns new content; deleted chunk is gone from Qdrant & Postgres.
            mod_res = retriever.retrieve(
                db,
                repository_id=repo.id,
                commit_hash=res2.commit_hash,
                query="new_version_omega",
                mode="hybrid",
                top_k=5,
            )
            assert any("new_version_omega" in c.content for c in mod_res.chunks)

            del_res = retriever.retrieve(
                db,
                repository_id=repo.id,
                commit_hash=res2.commit_hash,
                query="removable_marker_zzz",
                mode="hybrid",
                top_k=5,
            )
            assert not any(c.path == "app/removable.py" for c in del_res.chunks)
            assert len(del_res.chunks) == 0
    finally:
        store.delete_collection()
        store.close()
        if repo_id is not None:
            with integration_session_factory() as db:
                db.execute(delete(CodeChunk).where(CodeChunk.repository_id == repo_id))
                db.execute(delete(RepositoryIndexRun).where(RepositoryIndexRun.repository_id == repo_id))
                db.execute(delete(Repository).where(Repository.id == repo_id))
                db.commit()
