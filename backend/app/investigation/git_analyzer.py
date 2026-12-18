"""Read-only Git history analyzer and deterministic suspicious-commit ranker (Milestone 5)."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
import re

from app.investigation.git_runner import (
    RestrictedGitRunner,
    validate_commit_hash,
    validate_commit_range,
)

_HUNK_SYMBOL_RE = re.compile(r"^@@ .* @@\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)")
_DIFF_DEF_RE = re.compile(r"^[+-]\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)")
_DOC_EXTENSIONS = (".md", ".rst", ".txt")


@dataclass(frozen=True)
class CommitInfo:
    commit_hash: str
    short_hash: str
    author_date: datetime
    subject: str
    changed_files: tuple[str, ...]
    changed_symbols: tuple[str, ...]
    diff_excerpt: str = ""
    diff_truncated: bool = False
    is_root_commit: bool = False
    added_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class RankedCommit:
    commit: CommitInfo
    suspicion_score: float
    reasons: tuple[str, ...]
    file_overlap: tuple[str, ...]
    symbol_overlap: tuple[str, ...]
    temporal_relation: str
    is_causal_assertion: bool = False


@dataclass(frozen=True)
class GitAnalysisResult:
    head_commit: str
    commits_analyzed: int
    ranked_commits: tuple[RankedCommit, ...]
    last_known_healthy_commit: str | None = None
    healthy_diff_files: tuple[str, ...] = ()
    limitations: tuple[str, ...] = field(default_factory=tuple)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _extract_symbols_from_diff(diff_text: str) -> tuple[str, ...]:
    symbols: list[str] = []
    for line in diff_text.splitlines():
        m1 = _HUNK_SYMBOL_RE.match(line)
        if m1:
            symbols.append(m1.group(1))
            continue
        m2 = _DIFF_DEF_RE.match(line)
        if m2:
            symbols.append(m2.group(1))
    return tuple(dict.fromkeys(symbols))


def _normalize_symbol_tokens(symbols: Collection[str]) -> set[str]:
    tokens: set[str] = set()
    for sym in symbols:
        cleaned = sym.strip()
        if not cleaned:
            continue
        tokens.add(cleaned)
        if "." in cleaned:
            tokens.add(cleaned.rsplit(".", 1)[-1])
    return tokens


def rank_suspicious_commits(
    commits: Sequence[CommitInfo],
    *,
    mapped_files: Collection[str],
    mapped_symbols: Collection[str],
    incident_first_seen_at: datetime,
) -> tuple[RankedCommit, ...]:
    """Deterministically rank commits by file/symbol overlap and temporal relation.

    Explicitly does NOT assume the latest commit is the cause: file/symbol overlap
    with mapped stack frames dominates recency, and commits made after incident
    first-seen are penalized.
    """
    ref_time = _utc(incident_first_seen_at)
    target_files = {f.strip().replace("\\", "/").lstrip("/") for f in mapped_files if f and f.strip()}
    target_symbols = _normalize_symbol_tokens(mapped_symbols)

    ranked: list[RankedCommit] = []
    for commit in commits:
        commit_files = [f.strip().replace("\\", "/").lstrip("/") for f in commit.changed_files]
        commit_sym_tokens = _normalize_symbol_tokens(commit.changed_symbols)

        file_overlap = tuple(sorted(f for f in commit_files if f in target_files))
        symbol_overlap = tuple(sorted(s for s in commit_sym_tokens if s in target_symbols))

        score = 0.0
        reasons: list[str] = []

        # 1. File overlap with mapped stack-trace / evidence files (strongest signal: up to +0.50).
        if file_overlap:
            ratio = len(file_overlap) / max(1, len(target_files))
            file_points = min(0.50, 0.30 + 0.20 * ratio)
            score += file_points
            reasons.append(f"Touches {len(file_overlap)} mapped file(s): {', '.join(file_overlap[:5])}")

        # 2. Symbol overlap with mapped stack-trace functions/methods (up to +0.35).
        if symbol_overlap:
            sym_points = min(0.35, 0.25 + 0.10 * min(1.0, len(symbol_overlap) / 2.0))
            score += sym_points
            reasons.append(f"Modifies mapped symbol(s): {', '.join(symbol_overlap[:5])}")

        # 3. Temporal relation relative to incident_first_seen_at (modest weight; never dominates overlap).
        delta_seconds = (ref_time - _utc(commit.author_date)).total_seconds()
        if delta_seconds < 0:
            temporal_relation = "after_incident_start"
            score -= 0.30
            reasons.append("Committed after incident first_seen_at (cannot be initial trigger)")
        elif delta_seconds <= 86_400:
            temporal_relation = "within_24h_before_incident"
            score += 0.12
            reasons.append("Committed within 24 hours before incident first_seen_at")
        elif delta_seconds <= 7 * 86_400:
            temporal_relation = "within_7d_before_incident"
            score += 0.08
            reasons.append("Committed within 7 days before incident first_seen_at")
        else:
            temporal_relation = "older_than_7d_before_incident"
            score += 0.02
            reasons.append("Committed more than 7 days before incident first_seen_at")

        # 4. Docs-only commits are deprioritized unless a doc file was explicitly targeted.
        if commit_files and all(f.lower().endswith(_DOC_EXTENSIONS) for f in commit_files) and not file_overlap:
            score -= 0.10
            reasons.append("Documentation-only change with no code overlap")

        # 5. Penalize initial/root commits and commits that only add (rather than modify) overlapping files.
        added_set = {f.strip().replace("\\", "/").lstrip("/") for f in commit.added_files}
        if commit.is_root_commit:
            score -= 0.20
            reasons.append("Initial/root commit (establishes repository baseline rather than a targeted modification)")
        if file_overlap and added_set and all(f in added_set for f in file_overlap):
            score -= 0.15
            reasons.append("Only adds overlapping file(s) rather than modifying existing code")

        bounded_score = round(max(0.0, min(1.0, score)), 4)
        ranked.append(
            RankedCommit(
                commit=commit,
                suspicion_score=bounded_score,
                reasons=tuple(reasons),
                file_overlap=file_overlap,
                symbol_overlap=symbol_overlap,
                temporal_relation=temporal_relation,
                is_causal_assertion=False,
            )
        )

    ranked.sort(
        key=lambda item: (
            -item.suspicion_score,
            -len(item.file_overlap),
            -len(item.symbol_overlap),
            item.commit.commit_hash,
        )
    )
    return tuple(ranked)


class GitAnalyzer:
    """Read-only Git history analyzer backed by RestrictedGitRunner (D5)."""

    def __init__(self, runner: RestrictedGitRunner | None = None) -> None:
        self._runner = runner or RestrictedGitRunner()

    def analyze(
        self,
        repo_name: str,
        *,
        incident_first_seen_at: datetime,
        mapped_files: Collection[str] = (),
        mapped_symbols: Collection[str] = (),
        last_known_healthy_at: datetime | None = None,
        max_commits: int = 20,
        max_diff_excerpt_chars: int = 2000,
    ) -> GitAnalysisResult:
        head_commit = self._runner.rev_parse_head(repo_name)
        limitations: list[str] = []

        log_res = self._runner.run(
            repo_name,
            "log",
            [
                f"-n{max(1, min(max_commits, 50))}",
                "--format=%H%x1f%aI%x1f%P%x1f%s",
            ],
        )

        commits: list[CommitInfo] = []
        for line in log_res.stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split("\x1f", 3)
            if len(parts) != 4:
                continue
            raw_sha, raw_date, raw_parents, subject = parts
            sha = validate_commit_hash(raw_sha)
            author_dt = _utc(datetime.fromisoformat(raw_date.strip()))
            is_root_commit = not raw_parents.strip()

            files_res = self._runner.run(
                repo_name,
                "show",
                ["--pretty=format:", "--name-status", sha],
            )
            changed_files_list: list[str] = []
            added_files_list: list[str] = []
            for raw_entry in files_res.stdout.splitlines():
                entry = raw_entry.strip()
                if not entry:
                    continue
                cols = entry.split("\t")
                if len(cols) >= 2:
                    status_code = cols[0].strip().upper()
                    # For renames/copies (R100/C100), cols[-1] is the destination path.
                    path_str = cols[-1].strip()
                    if path_str:
                        changed_files_list.append(path_str)
                        if status_code.startswith("A"):
                            added_files_list.append(path_str)
                else:
                    changed_files_list.append(entry)
            changed_files = tuple(changed_files_list)
            added_files = tuple(added_files_list)

            diff_res = self._runner.run(
                repo_name,
                "show",
                ["--pretty=format:", "--unified=2", sha],
            )
            changed_symbols = _extract_symbols_from_diff(diff_res.stdout)
            excerpt = diff_res.stdout[:max_diff_excerpt_chars]
            diff_truncated = diff_res.truncated or len(diff_res.stdout) > max_diff_excerpt_chars

            commits.append(
                CommitInfo(
                    commit_hash=sha,
                    short_hash=sha[:7],
                    author_date=author_dt,
                    subject=subject.strip()[:240],
                    changed_files=changed_files,
                    changed_symbols=changed_symbols,
                    diff_excerpt=excerpt,
                    diff_truncated=diff_truncated,
                    is_root_commit=is_root_commit,
                    added_files=added_files,
                )
            )

        last_known_healthy_commit: str | None = None
        healthy_diff_files: tuple[str, ...] = ()
        if last_known_healthy_at is not None:
            healthy_ref = _utc(last_known_healthy_at)
            older = [c for c in commits if _utc(c.author_date) <= healthy_ref]
            if older:
                last_known_healthy_commit = older[0].commit_hash
                if last_known_healthy_commit != head_commit:
                    commit_range = validate_commit_range(f"{last_known_healthy_commit}..{head_commit}")
                    diff_names = self._runner.run(
                        repo_name,
                        "diff",
                        ["--name-only", commit_range],
                    )
                    healthy_diff_files = tuple(
                        f.strip() for f in diff_names.stdout.splitlines() if f.strip()
                    )
            else:
                limitations.append("No commit found at or before last_known_healthy_at within scanned history")

        if not mapped_files and not mapped_symbols:
            limitations.append(
                "No mapped stack-trace files or symbols provided; commit ranking relies on temporal relation only"
            )

        ranked = rank_suspicious_commits(
            commits,
            mapped_files=mapped_files,
            mapped_symbols=mapped_symbols,
            incident_first_seen_at=incident_first_seen_at,
        )
        return GitAnalysisResult(
            head_commit=head_commit,
            commits_analyzed=len(commits),
            ranked_commits=ranked,
            last_known_healthy_commit=last_known_healthy_commit,
            healthy_diff_files=healthy_diff_files,
            limitations=tuple(limitations),
        )
