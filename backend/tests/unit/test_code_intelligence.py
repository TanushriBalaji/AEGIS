"""Milestone 3 unit tests: allowlisted repo manager, security filters, Tree-sitter chunker, incremental indexer."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess

import pytest
from sqlalchemy import select

from app.code_intelligence.indexer import RepositoryIndexer, keyword_search_chunks
from app.code_intelligence.parser import chunk_file, compute_chunk_id, parse_python_source
from app.code_intelligence.provider import (
    GitHubAppProvider,
    LocalGitProvider,
    RepositorySecurityError,
    validate_repo_name,
)
from app.detection.clock import FixedClock
from app.models.investigation import (
    CodeChunk,
    CodeSymbolType,
    Repository,
    RepositoryIndexStatus,
)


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


def _init_temp_git_repo(root: Path, name: str = "sample-repo") -> Path:
    repo = root / name
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, ["init", "-b", "main"])
    _git(repo, ["config", "user.name", "Test Bot"])
    _git(repo, ["config", "user.email", "test@aegis.local"])
    (repo / "app").mkdir(exist_ok=True)
    (repo / "app" / "users.py").write_text(
        '"""User lookup module."""\n\n'
        "import os\n"
        "from typing import Optional\n\n"
        "class UserService:\n"
        '    """Handles user retrieval."""\n\n'
        "    def get_user_by_id(self, user_id: int) -> Optional[dict]:\n"
        '        """Fetch user record."""\n'
        "        return None\n\n"
        "def helper_fn(x: int) -> int:\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    (repo / "app" / "constants.py").write_text("MAX_ITEMS = 100\nDEFAULT_ENV = 'prod'\n", encoding="utf-8")
    (repo / "README.md").write_text("# Sample Repo\n\nOverview text.\n\n## Usage\n\nRun it.\n", encoding="utf-8")
    _git(repo, ["add", "."])
    _git(repo, ["commit", "-m", "initial commit"])
    return repo


def test_repo_name_validation_rejects_traversal_and_bad_chars() -> None:
    assert validate_repo_name("demo-shop") == "demo-shop"
    for bad in ("", " ", "../secret", "..", "a/b", "a\\b", ".hidden", "/etc/passwd", "repo\x00name"):
        with pytest.raises(RepositorySecurityError):
            validate_repo_name(bad)


def test_local_git_provider_blocks_symlink_escape_and_non_git(tmp_path: Path) -> None:
    allow_root = tmp_path / "allowlist"
    allow_root.mkdir()
    outside = tmp_path / "outside-secret-repo"
    _init_temp_git_repo(tmp_path, "outside-secret-repo")

    # Symlink repo inside allowlist pointing outside must be rejected.
    escape_link = allow_root / "escaped-repo"
    if os.name != "nt":
        os.symlink(outside, escape_link, target_is_directory=True)
    else:
        try:
            os.symlink(outside, escape_link, target_is_directory=True)
        except OSError:
            pytest.skip("Symlink creation requires privileges on this Windows host")

    provider = LocalGitProvider(repo_root=allow_root)
    with pytest.raises(RepositorySecurityError, match="escapes"):
        provider.resolve_repo_path("escaped-repo")

    # Non-git directory inside allowlist must be rejected.
    plain_dir = allow_root / "not-a-repo"
    plain_dir.mkdir()
    with pytest.raises(RepositorySecurityError, match="not a git repository"):
        provider.resolve_repo_path("not-a-repo")


def test_local_git_provider_excludes_binary_oversized_venv_secret_and_symlinks(tmp_path: Path) -> None:
    allow_root = tmp_path / "repos"
    repo = _init_temp_git_repo(allow_root, "sec-repo")

    # Add files that MUST all be excluded:
    (repo / ".env").write_text("DB_PASS=supersecret\n", encoding="utf-8")
    (repo / ".env.local").write_text("API_KEY=12345\n", encoding="utf-8")
    (repo / "server.pem").write_text("not really a key", encoding="utf-8")
    (repo / "certs.key").write_text("key content", encoding="utf-8")
    (repo / "ca.crt").write_text("cert content", encoding="utf-8")
    (repo / "app" / "binary.py").write_bytes(b"def x():\x00\x01\x02\xff")
    (repo / "app" / "huge.py").write_text("x = 1\n" * 2000, encoding="utf-8")
    fake_openai_key = "sk-" + "proj-FakeLeakedSecretKey1234567890abcd"
    (repo / "app" / "config_leaked.py").write_text(
        f'OPENAI_KEY = "{fake_openai_key}"\n',
        encoding="utf-8",
    )
    (repo / "app" / "my_credentials.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "venv" / "lib").mkdir(parents=True)
    (repo / "venv" / "lib" / "pkg.py").write_text("def ignored(): pass\n", encoding="utf-8")
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "index.py").write_text("def ignored(): pass\n", encoding="utf-8")
    (repo / "build" / "lib").mkdir(parents=True)
    (repo / "build" / "lib" / "generated.py").write_text("def ignored(): pass\n", encoding="utf-8")

    # Internal file symlink pointing outside repo
    outside_file = tmp_path / "host_secret.py"
    outside_file.write_text("SECRET_HOST_DATA = 1\n", encoding="utf-8")
    symlink_created = False
    try:
        os.symlink(outside_file, repo / "app" / "linked_outside.py")
        symlink_created = True
    except OSError:
        pass

    provider = LocalGitProvider(repo_root=allow_root, max_file_bytes=2048)
    scan = provider.scan_files("sec-repo")
    rel_paths = {f.rel_path for f in scan.files}

    assert rel_paths == {"README.md", "app/constants.py", "app/users.py"}
    assert ".env" not in rel_paths
    assert ".env.local" not in rel_paths
    assert "server.pem" not in rel_paths
    assert "certs.key" not in rel_paths
    assert "ca.crt" not in rel_paths
    assert "app/binary.py" not in rel_paths
    assert "app/huge.py" not in rel_paths
    assert "app/config_leaked.py" not in rel_paths
    assert "app/my_credentials.py" not in rel_paths
    assert "venv/lib/pkg.py" not in rel_paths
    assert "node_modules/pkg/index.py" not in rel_paths
    assert "build/lib/generated.py" not in rel_paths
    assert not any(p.startswith(".git/") for p in rel_paths)
    if os.name != "nt":
        assert symlink_created is True
    if symlink_created:
        assert "app/linked_outside.py" not in rel_paths
        assert scan.skipped_counts.get("symlink", 0) >= 1
    assert scan.skipped_counts.get("detected_secret", 0) >= 1
    assert scan.skipped_counts.get("binary_file", 0) >= 1
    assert scan.skipped_counts.get("oversized_file", 0) >= 1


def test_local_git_provider_rejects_oversized_repo(tmp_path: Path) -> None:
    allow_root = tmp_path / "repos"
    repo = _init_temp_git_repo(allow_root, "big-repo")
    # Write three 400KB files (> 1MB total) while each file stays under 512KB per-file cap.
    payload = "# filler line\n" * 30_000  # ~420 KB
    for idx in range(3):
        (repo / "app" / f"large_{idx}.py").write_text(payload, encoding="utf-8")

    provider = LocalGitProvider(repo_root=allow_root, max_repo_size_mb=1, max_file_bytes=524_288)
    with pytest.raises(RepositorySecurityError, match="maximum size"):
        provider.scan_files("big-repo")


def test_github_app_provider_stub_raises_not_implemented() -> None:
    stub = GitHubAppProvider()
    with pytest.raises(NotImplementedError):
        stub.resolve_repo_path("demo-shop")
    with pytest.raises(NotImplementedError):
        stub.get_head_commit("demo-shop")
    with pytest.raises(NotImplementedError):
        stub.scan_files("demo-shop")


def test_tree_sitter_symbol_extraction_and_semantic_chunking() -> None:
    source = (
        "import math\n"
        "from dataclasses import dataclass\n\n"
        "@dataclass\n"
        "class Order:\n"
        '    """Order entity."""\n\n'
        "    def total_price(self) -> int:\n"
        '        """Compute total."""\n'
        "        return 42\n\n"
        "def get_user_by_id(uid: int) -> None:\n"
        '    """Lookup user."""\n'
        "    return None\n"
    )
    parsed = parse_python_source("app/orders.py", source)
    assert parsed.imports == ("import math", "from dataclasses import dataclass")
    sym_map = {s.symbol_name: s for s in parsed.symbols}
    assert set(sym_map) == {"Order", "Order.total_price", "get_user_by_id"}
    assert sym_map["Order"].symbol_type is CodeSymbolType.CLASS
    assert sym_map["Order"].start_line == 4
    assert sym_map["Order"].docstring == "Order entity."
    assert sym_map["Order.total_price"].symbol_type is CodeSymbolType.METHOD
    assert sym_map["Order.total_price"].start_line == 8
    assert sym_map["Order.total_price"].end_line == 10
    assert sym_map["get_user_by_id"].symbol_type is CodeSymbolType.FUNCTION
    assert sym_map["get_user_by_id"].start_line == 12
    assert sym_map["get_user_by_id"].end_line == 14

    chunks = chunk_file(
        repo_name="demo-shop",
        commit_hash="a" * 40,
        path="app/orders.py",
        language="python",
        content=source,
    )
    assert len(chunks) == 3
    assert all(len(c.chunk_id) == 64 for c in chunks)
    # Deterministic chunk IDs
    c0 = chunks[0]
    assert c0.chunk_id == compute_chunk_id(
        repo_name="demo-shop",
        commit_hash="a" * 40,
        path="app/orders.py",
        symbol_name=c0.symbol_name,
        symbol_type=c0.symbol_type,
        content_hash=c0.content_hash,
    )

    # Module-level fallback when Python file has no classes or functions
    fallback = chunk_file(
        repo_name="demo-shop",
        commit_hash="a" * 40,
        path="app/constants.py",
        language="python",
        content="X = 1\nY = 2\n",
    )
    assert len(fallback) == 1
    assert fallback[0].symbol_type is CodeSymbolType.MODULE
    assert fallback[0].start_line == 1
    assert fallback[0].end_line == 2


def test_incremental_indexing_skips_unchanged_and_removes_deleted(db_session, tmp_path: Path) -> None:
    allow_root = tmp_path / "repos"
    repo_dir = _init_temp_git_repo(allow_root, "inc-repo")

    repo_row = Repository(name="inc-repo")
    db_session.add(repo_row)
    db_session.commit()

    t1 = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 17, 10, 5, tzinfo=timezone.utc)
    t3 = datetime(2026, 12, 17, 10, 10, tzinfo=timezone.utc)
    provider = LocalGitProvider(repo_root=allow_root)

    # 1. Initial index at t1
    res1 = RepositoryIndexer(provider, clock=FixedClock(t1)).index_repository(db_session, repo_row)
    db_session.commit()
    assert res1.files_indexed == 3
    assert res1.files_skipped == 0
    assert res1.files_deleted == 0
    assert res1.chunks_upserted >= 5
    assert repo_row.index_status is RepositoryIndexStatus.READY

    users_chunks_before = {
        c.chunk_id: c.indexed_at
        for c in db_session.scalars(
            select(CodeChunk).where(
                CodeChunk.repository_id == repo_row.id,
                CodeChunk.path == "app/users.py",
            )
        ).all()
    }
    assert len(users_chunks_before) == 3

    # 2. Re-index with no changes at t2 -> 0 files indexed, all skipped
    res2 = RepositoryIndexer(provider, clock=FixedClock(t2)).index_repository(db_session, repo_row)
    db_session.commit()
    assert res2.files_indexed == 0
    assert res2.files_skipped == 3
    assert res2.chunks_upserted == 0
    assert res2.chunks_deleted == 0

    # 3. Modify 1 file and delete 1 file in a new commit at t3
    (repo_dir / "app" / "constants.py").write_text("MAX_ITEMS = 250\n", encoding="utf-8")
    (repo_dir / "README.md").unlink()
    _git(repo_dir, ["add", "-A"])
    _git(repo_dir, ["commit", "-m", "update constants and remove README"])

    res3 = RepositoryIndexer(provider, clock=FixedClock(t3)).index_repository(db_session, repo_row)
    db_session.commit()
    assert res3.files_indexed == 1
    assert res3.files_skipped == 1  # app/users.py unchanged
    assert res3.files_deleted == 1  # README.md deleted
    assert res3.chunks_upserted == 1
    assert res3.chunks_deleted >= 2  # old constants.py + old README.md chunks

    # Prove unchanged app/users.py chunks kept their original chunk_ids and t1 indexed_at
    users_chunks_after = {
        c.chunk_id: c.indexed_at
        for c in db_session.scalars(
            select(CodeChunk).where(
                CodeChunk.repository_id == repo_row.id,
                CodeChunk.path == "app/users.py",
            )
        ).all()
    }
    assert users_chunks_after == users_chunks_before

    # Prove modified app/constants.py was re-indexed at t3
    const_chunk = db_session.scalar(
        select(CodeChunk).where(
            CodeChunk.repository_id == repo_row.id,
            CodeChunk.path == "app/constants.py",
        )
    )
    assert const_chunk is not None
    assert const_chunk.indexed_at.replace(tzinfo=timezone.utc) == t3

    remaining_paths = {
        row.path
        for row in db_session.scalars(
            select(CodeChunk).where(CodeChunk.repository_id == repo_row.id)
        ).all()
    }
    assert remaining_paths == {"app/constants.py", "app/users.py"}

    # Keyword search finds get_user_by_id
    matches = keyword_search_chunks(
        db_session,
        repository_id=repo_row.id,
        commit_hash=res3.commit_hash,
        query="get_user_by_id",
    )
    assert any(chunk.symbol_name == "UserService.get_user_by_id" for chunk, _ in matches)
