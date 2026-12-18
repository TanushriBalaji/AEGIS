"""Milestone 5 unit tests: stack-trace parser/mapper, D5 restricted Git runner, commit ranking, hook safety."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from app.code_intelligence.provider import LocalGitProvider
from app.investigation.git_analyzer import CommitInfo, GitAnalyzer, rank_suspicious_commits
from app.investigation.git_runner import (
    ALLOWLISTED_SUBCOMMANDS,
    GitRunnerError,
    GitSecurityError,
    RestrictedGitRunner,
    validate_commit_hash,
    validate_repo_relative_path,
)
from app.investigation.stack_trace import (
    map_stack_trace_to_chunks,
    parse_stack_trace,
)


def _sample_chunks() -> list[SimpleNamespace]:
    return [
        SimpleNamespace(
            chunk_id="1" * 64,
            path="app/store.py",
            symbol_name="InMemoryStore.create_order",
            start_line=44,
            end_line=57,
        ),
        SimpleNamespace(
            chunk_id="2" * 64,
            path="app/pricing.py",
            symbol_name="calculate_order_discount",
            start_line=27,
            end_line=35,
        ),
    ]


def test_parse_and_map_stack_trace_separates_exception_and_causal_locations() -> None:
    raw = (
        "Traceback (most recent call last):\n"
        '  File "/usr/local/lib/python3.12/site-packages/fastapi/routing.py", line 212, in app\n'
        "    raw_response = await run_endpoint_function()\n"
        '  File "/usr/local/lib/python3.12/site-packages/starlette/middleware/base.py", line 98, in call_next\n'
        "    return await self.app(scope, receive, send)\n"
        '  File "/usr/local/lib/python3.12/asyncio/tasks.py", line 110, in __step\n'
        "    result = coro.send(None)\n"
        '  File "/app/app/store.py", line 51, in create_order\n'
        "    discount = calculate_order_discount(subtotal_cents=100, customer=None)\n"
        '  File "/app/app/pricing.py", line 35, in calculate_order_discount\n'
        "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
        "AttributeError: 'NoneType' object has no attribute 'discount_bps'\n"
    )
    parsed = parse_stack_trace(raw)
    assert parsed.exception_type == "AttributeError"
    assert parsed.exception_message == "'NoneType' object has no attribute 'discount_bps'"
    assert parsed.is_partial is False
    kinds = [f.frame_kind for f in parsed.frames]
    assert kinds == ["framework", "framework", "stdlib", "application", "application"]

    analysis = map_stack_trace_to_chunks(
        parsed,
        _sample_chunks(),
        path_mappings={"/app": ""},
    )
    assert analysis.overall_confidence == "EXACT"
    assert analysis.exception_location is not None
    assert analysis.exception_location.repo_path == "app/pricing.py"
    assert analysis.exception_location.symbol_name == "calculate_order_discount"
    assert analysis.exception_location.mapping_confidence == "EXACT"

    # Probable causal location is kept explicitly separate from the exception raise site.
    assert analysis.probable_causal_location is not None
    assert analysis.probable_causal_location.repo_path == "app/store.py"
    assert analysis.probable_causal_location.symbol_name == "InMemoryStore.create_order"
    assert analysis.probable_causal_location != analysis.exception_location
    assert len(analysis.caller_chain) == 2


def test_stack_trace_partial_shifted_lines_and_suffix_matching() -> None:
    # Truncated trace with shifted line number (line 42 vs indexed 27-35) and no prefix mapping.
    partial_raw = (
        "Traceback (most recent call last):\n"
        '  File "/opt/deploy/release-99/app/pricing.py", line 42, in calculate_order_discount\n'
        "    return (subtotal_cents * customer.discount_bps) // 10_000\n"
        "... [truncated]\n"
    )
    parsed = parse_stack_trace(partial_raw)
    assert parsed.is_partial is True
    assert parsed.exception_type is None

    analysis = map_stack_trace_to_chunks(parsed, _sample_chunks(), path_mappings={})
    assert analysis.exception_location is not None
    assert analysis.exception_location.repo_path == "app/pricing.py"
    assert analysis.exception_location.symbol_name == "calculate_order_discount"
    assert analysis.exception_location.mapping_confidence == "MEDIUM"
    assert analysis.probable_causal_location is None
    assert any("shifted" in lim.lower() for lim in analysis.limitations)
    assert any("only one application frame" in lim.lower() for lim in analysis.limitations)


def test_restricted_git_runner_rejects_write_subcommands_bad_hashes_traversal_and_oversized() -> None:
    # No write subcommands exist in the allowlist.
    for forbidden_cmd in (
        "commit",
        "checkout",
        "push",
        "fetch",
        "pull",
        "reset",
        "clean",
        "config",
        "branch",
        "tag",
        "merge",
        "rebase",
        "init",
        "clone",
        "gc",
    ):
        assert forbidden_cmd not in ALLOWLISTED_SUBCOMMANDS

    for bad_hash in ("", "abc", "z" * 40, "HEAD; rm -rf /", "../etc/passwd", "a" * 41):
        with pytest.raises(GitSecurityError):
            validate_commit_hash(bad_hash)

    runner = RestrictedGitRunner(provider=LocalGitProvider(repo_root="/repos"))
    with pytest.raises(GitSecurityError, match="allowlist"):
        runner.run("demo-shop", "checkout", ["HEAD"])
    with pytest.raises(GitSecurityError, match="forbidden"):
        runner.run("demo-shop", "diff", ["--ext-diff", "HEAD"])
    with pytest.raises(GitSecurityError, match="forbidden"):
        runner.run("demo-shop", "log", ["-c", "core.pager=cat"])
    with pytest.raises(GitSecurityError, match="forbidden"):
        runner.run("demo-shop", "log", ["https://example.com/repo.git"])

    repo_root = Path("/repos/demo-shop")
    if repo_root.exists():
        for bad_path in ("../secret.py", "/etc/passwd", "-flag", "app/../../etc/passwd"):
            with pytest.raises(GitSecurityError):
                validate_repo_relative_path(repo_root, bad_path)

        # Oversized output cap enforcement
        capped_runner = RestrictedGitRunner(
            provider=LocalGitProvider(repo_root="/repos"),
            max_output_bytes=64,
        )
        truncated_res = capped_runner.run("demo-shop", "log", ["-n4"])
        assert truncated_res.truncated is True
        assert truncated_res.output_bytes == 64
        with pytest.raises(GitRunnerError, match="byte cap"):
            capped_runner.run("demo-shop", "log", ["-n4"], reject_oversized=True)


def test_git_runner_never_executes_hooks_on_temp_repo(tmp_path: Path) -> None:
    repo = tmp_path / "hook-repo"
    repo.mkdir()
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "test@aegis.local",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "test@aegis.local",
    }
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], env=env, check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test Bot"], env=env, check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@aegis.local"], env=env, check=True, capture_output=True)
    (repo / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], env=env, check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], env=env, check=True, capture_output=True)

    # Plant executable hooks that would create .hook_marker if ever triggered.
    marker = repo / ".hook_marker"
    hooks_dir = repo / ".git" / "hooks"
    for hook in ("post-checkout", "pre-commit", "fsmonitor-watchman"):
        hpath = hooks_dir / hook
        hpath.write_text("#!/bin/sh\necho RAN > .hook_marker\nexit 0\n", encoding="utf-8")
        try:
            hpath.chmod(0o755)
        except OSError:
            pass

    runner = RestrictedGitRunner(provider=LocalGitProvider(repo_root=tmp_path))
    analyzer = GitAnalyzer(runner=runner)
    result = analyzer.analyze(
        "hook-repo",
        incident_first_seen_at=datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc),
        mapped_files=["app.py"],
        mapped_symbols=["run"],
    )
    assert result.commits_analyzed == 1
    assert not marker.exists()


def test_fixture_repo_commit_ranking_ranks_bug_above_misleading_latest_commit() -> None:
    """Against /repos/demo-shop (or .fixtures/demo-shop), b764118 must outrank misleading latest e0ba96c."""
    repo_root = Path("/repos") if Path("/repos/demo-shop/.git").exists() else Path(__file__).resolve().parents[3] / ".fixtures"
    if not (repo_root / "demo-shop" / ".git").exists():
        pytest.skip("demo-shop fixture repo not present")

    runner = RestrictedGitRunner(provider=LocalGitProvider(repo_root=repo_root))
    analyzer = GitAnalyzer(runner=runner)
    result = analyzer.analyze(
        "demo-shop",
        incident_first_seen_at=datetime(2026, 12, 13, 0, 0, tzinfo=timezone.utc),
        mapped_files=["app/pricing.py", "app/store.py"],
        mapped_symbols=["calculate_order_discount", "InMemoryStore.create_order"],
        last_known_healthy_at=datetime(2026, 12, 6, 0, 0, tzinfo=timezone.utc),
    )

    assert result.commits_analyzed == 4
    assert result.head_commit.startswith("e0ba96c")
    assert result.last_known_healthy_commit is not None
    assert result.last_known_healthy_commit.startswith("f7efeb8")
    assert "app/pricing.py" in result.healthy_diff_files
    assert "app/store.py" in result.healthy_diff_files

    # Bug-introducing commit (b764118) MUST rank #1, strictly above misleading latest commit (e0ba96c)
    # and by a clear margin (>= 0.25) above the initial/root baseline commit (c731959).
    top = result.ranked_commits[0]
    assert top.commit.short_hash == "b764118"
    assert top.suspicion_score >= 0.80
    assert set(top.file_overlap) == {"app/pricing.py", "app/store.py"}
    assert "calculate_order_discount" in top.symbol_overlap
    assert top.is_causal_assertion is False

    baseline = next(rc for rc in result.ranked_commits if rc.commit.short_hash == "c731959")
    assert baseline.commit.is_root_commit is True
    assert (top.suspicion_score - baseline.suspicion_score) >= 0.25

    misleading = next(rc for rc in result.ranked_commits if rc.commit.short_hash == "e0ba96c")
    assert misleading.suspicion_score < top.suspicion_score
    assert misleading.suspicion_score <= 0.15
    assert misleading.file_overlap == ()
    assert misleading.symbol_overlap == ()
    assert not (repo_root / "demo-shop" / ".hook_marker").exists()


def test_rank_suspicious_commits_penalizes_commits_after_incident_start() -> None:
    t_incident = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
    after_commit = CommitInfo(
        commit_hash="a" * 40,
        short_hash="aaaaaaa",
        author_date=datetime(2026, 12, 12, 13, 0, tzinfo=timezone.utc),
        subject="hotfix after incident",
        changed_files=("app/pricing.py",),
        changed_symbols=("calculate_order_discount",),
    )
    before_commit = CommitInfo(
        commit_hash="b" * 40,
        short_hash="bbbbbbb",
        author_date=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
        subject="change before incident",
        changed_files=("app/pricing.py",),
        changed_symbols=("calculate_order_discount",),
    )
    ranked = rank_suspicious_commits(
        [after_commit, before_commit],
        mapped_files=["app/pricing.py"],
        mapped_symbols=["calculate_order_discount"],
        incident_first_seen_at=t_incident,
    )
    assert ranked[0].commit.short_hash == "bbbbbbb"
    assert ranked[1].temporal_relation == "after_incident_start"
    assert ranked[0].suspicion_score > ranked[1].suspicion_score


def test_rank_suspicious_commits_penalizes_root_and_add_only_commits() -> None:
    t_incident = datetime(2026, 12, 13, 0, 0, tzinfo=timezone.utc)
    root_commit = CommitInfo(
        commit_hash="c" * 40,
        short_hash="ccccccc",
        author_date=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
        subject="feat: initial baseline",
        changed_files=("app/pricing.py", "app/store.py"),
        changed_symbols=("calculate_order_discount", "create_order"),
        is_root_commit=True,
        added_files=("app/pricing.py", "app/store.py"),
    )
    targeted_commit = CommitInfo(
        commit_hash="d" * 40,
        short_hash="ddddddd",
        author_date=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
        subject="perf: modify discount calculation",
        changed_files=("app/pricing.py", "app/store.py"),
        changed_symbols=("calculate_order_discount",),
        is_root_commit=False,
        added_files=(),
    )

    ranked = rank_suspicious_commits(
        [root_commit, targeted_commit],
        mapped_files=["app/pricing.py", "app/store.py"],
        mapped_symbols=["calculate_order_discount", "create_order"],
        incident_first_seen_at=t_incident,
    )

    assert ranked[0].commit.short_hash == "ddddddd"
    assert ranked[1].commit.short_hash == "ccccccc"
    assert (ranked[0].suspicion_score - ranked[1].suspicion_score) >= 0.25
    assert any("Initial/root commit" in r for r in ranked[1].reasons)
    assert any("Only adds overlapping file(s)" in r for r in ranked[1].reasons)
