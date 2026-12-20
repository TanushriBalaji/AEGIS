"""Deterministic in-memory edit applier, unified diff builder, and diff re-parser (D1, D2).

Never touches the working tree or registered repositories on disk.
``old_snippet`` must match **exactly once** in the base-commit file; zero or
multiple matches are rejected.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import difflib
import hashlib
import re

from app.remediation.schemas import FileEditDraft

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class PatchApplyError(ValueError):
    """Raised when a structured edit cannot be deterministically applied to base content."""


class DiffParseError(ValueError):
    """Raised when a unified diff cannot be parsed or cleanly re-applied in memory."""


@dataclass(frozen=True)
class AppliedPatch:
    """Result of deterministically applying structured edits to base-commit files in memory."""

    patched_files: dict[str, str]
    file_operations: dict[str, str]  # path -> "modify" | "add"
    unified_diff: str
    diff_sha256: str
    changed_files: tuple[str, ...]
    changed_lines_count: int
    patch_bytes: int


@dataclass(frozen=True)
class ParsedHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: tuple[str, ...]  # Each line begins with ' ', '-', or '+'


@dataclass(frozen=True)
class ParsedFileDiff:
    old_path: str  # "/dev/null" for added files, else repo-relative POSIX path
    new_path: str
    hunks: tuple[ParsedHunk, ...]


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def apply_structured_edits(
    base_files: Mapping[str, str],
    edits: Sequence[FileEditDraft],
) -> AppliedPatch:
    """Apply structured edits in memory and deterministically build a unified diff."""
    if not edits:
        raise PatchApplyError("At least one structured edit is required")

    working: dict[str, str] = {k: _normalize_newlines(v) for k, v in base_files.items()}
    operations: dict[str, str] = {}
    touched_order: list[str] = []

    for idx, edit in enumerate(edits):
        path = edit.path.replace("\\", "/")
        if edit.operation == "modify":
            if path not in working:
                raise PatchApplyError(
                    f"Edit #{idx + 1}: target file '{path}' does not exist in base commit"
                )
            current = working[path]
            old_snip = _normalize_newlines(edit.old_snippet or "")
            new_snip = _normalize_newlines(edit.new_snippet or "")
            if not old_snip:
                raise PatchApplyError(f"Edit #{idx + 1}: old_snippet must not be empty")
            matches = current.count(old_snip)
            if matches == 0:
                raise PatchApplyError(
                    f"Edit #{idx + 1}: old_snippet not found in '{path}'"
                )
            if matches > 1:
                raise PatchApplyError(
                    f"Edit #{idx + 1}: old_snippet matched {matches} times in '{path}' (must match exactly once)"
                )
            working[path] = current.replace(old_snip, new_snip, 1)
            operations.setdefault(path, "modify")
            if path not in touched_order:
                touched_order.append(path)
        elif edit.operation == "add":
            if path in working:
                raise PatchApplyError(
                    f"Edit #{idx + 1}: cannot add '{path}' because it already exists"
                )
            new_body = _normalize_newlines(edit.new_content or "")
            if new_body and not new_body.endswith("\n"):
                new_body += "\n"
            working[path] = new_body
            operations[path] = "add"
            if path not in touched_order:
                touched_order.append(path)
        else:
            raise PatchApplyError(f"Edit #{idx + 1}: unsupported operation '{edit.operation}'")

    diff_chunks: list[str] = []
    changed_files: list[str] = []
    changed_lines = 0

    for path in touched_order:
        op = operations[path]
        old_text = "" if op == "add" else _normalize_newlines(base_files[path])
        new_text = working[path]
        if op == "modify" and old_text == new_text:
            continue

        old_lines = old_text.splitlines(keepends=True)
        new_lines = new_text.splitlines(keepends=True)
        fromfile = "/dev/null" if op == "add" else f"a/{path}"
        tofile = f"b/{path}"
        file_diff_lines = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=fromfile,
                tofile=tofile,
                n=3,
            )
        )
        if not file_diff_lines:
            continue
        formatted_lines: list[str] = []
        for line in file_diff_lines:
            is_body = (
                line.startswith((" ", "-", "+"))
                and not line.startswith(("--- ", "+++ "))
            )
            if (line.startswith("+") and not line.startswith("+++")) or (
                line.startswith("-") and not line.startswith("---")
            ):
                changed_lines += 1
            if is_body and not line.endswith("\n"):
                formatted_lines.append(line + "\n\\ No newline at end of file\n")
            else:
                formatted_lines.append(line)
        diff_chunks.append("".join(formatted_lines))
        changed_files.append(path)

    unified_diff = "".join(diff_chunks)
    diff_bytes = unified_diff.encode("utf-8")
    patched_subset = {path: working[path] for path in changed_files}

    return AppliedPatch(
        patched_files=patched_subset,
        file_operations={path: operations[path] for path in changed_files},
        unified_diff=unified_diff,
        diff_sha256=hashlib.sha256(diff_bytes).hexdigest(),
        changed_files=tuple(changed_files),
        changed_lines_count=changed_lines,
        patch_bytes=len(diff_bytes),
    )


def _strip_diff_prefix(raw_header_path: str, prefix: str) -> str:
    cleaned = raw_header_path.strip()
    if cleaned == "/dev/null":
        return "/dev/null"
    if cleaned.startswith(prefix):
        return cleaned[len(prefix) :]
    return cleaned


def parse_unified_diff(unified_diff: str) -> list[ParsedFileDiff]:
    """Parse a standard unified diff into structured file/hunk objects."""
    if not unified_diff.strip():
        return []

    lines = _normalize_newlines(unified_diff).splitlines(keepends=True)
    idx = 0
    total = len(lines)
    file_diffs: list[ParsedFileDiff] = []

    while idx < total:
        line = lines[idx]
        if not line.startswith("--- "):
            raise DiffParseError(f"Expected '--- ' file header at line {idx + 1}")
        old_path = _strip_diff_prefix(line[4:], "a/")
        idx += 1
        if idx >= total or not lines[idx].startswith("+++ "):
            raise DiffParseError(f"Expected '+++ ' file header after '--- {old_path}'")
        new_path = _strip_diff_prefix(lines[idx][4:], "b/")
        idx += 1

        hunks: list[ParsedHunk] = []
        while idx < total and lines[idx].startswith("@@ "):
            header_match = _HUNK_HEADER_RE.match(lines[idx])
            if not header_match:
                raise DiffParseError(f"Malformed hunk header at line {idx + 1}: {lines[idx].strip()}")
            old_start = int(header_match.group(1))
            old_count = int(header_match.group(2)) if header_match.group(2) is not None else 1
            new_start = int(header_match.group(3))
            new_count = int(header_match.group(4)) if header_match.group(4) is not None else 1
            idx += 1

            hunk_lines: list[str] = []
            seen_old = 0
            seen_new = 0
            while idx < total and (
                seen_old < old_count
                or seen_new < new_count
                or lines[idx].startswith("\\ No newline at end of file")
            ):
                hline = lines[idx]
                if hline.startswith("\\ No newline at end of file"):
                    if not hunk_lines:
                        raise DiffParseError(
                            f"Unexpected '\\ No newline at end of file' at start of hunk in '{new_path}'"
                        )
                    if hunk_lines[-1].endswith("\n"):
                        hunk_lines[-1] = hunk_lines[-1][:-1]
                    idx += 1
                    continue
                if hline.startswith(" "):
                    seen_old += 1
                    seen_new += 1
                    hunk_lines.append(hline)
                elif hline.startswith("-"):
                    seen_old += 1
                    hunk_lines.append(hline)
                elif hline.startswith("+"):
                    seen_new += 1
                    hunk_lines.append(hline)
                else:
                    raise DiffParseError(
                        f"Unexpected line inside hunk for '{new_path}' at line {idx + 1}"
                    )
                idx += 1

            if seen_old != old_count or seen_new != new_count:
                raise DiffParseError(
                    f"Hunk line count mismatch in '{new_path}': "
                    f"expected (-{old_count}, +{new_count}), got (-{seen_old}, +{seen_new})"
                )

            hunks.append(
                ParsedHunk(
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                    lines=tuple(hunk_lines),
                )
            )

        if not hunks:
            raise DiffParseError(f"File diff for '{new_path}' contains no hunks")
        file_diffs.append(ParsedFileDiff(old_path=old_path, new_path=new_path, hunks=tuple(hunks)))

    return file_diffs


def reapply_parsed_diff(
    base_files: Mapping[str, str],
    parsed_diffs: Sequence[ParsedFileDiff],
) -> dict[str, str]:
    """Re-apply parsed unified diffs strictly in memory against base_files for round-trip verification."""
    reconstructed: dict[str, str] = {}

    for fdiff in parsed_diffs:
        if fdiff.old_path == "/dev/null":
            old_lines: list[str] = []
        else:
            if fdiff.old_path not in base_files:
                raise DiffParseError(f"Base file '{fdiff.old_path}' missing for diff re-application")
            old_lines = _normalize_newlines(base_files[fdiff.old_path]).splitlines(keepends=True)

        out_lines: list[str] = []
        cursor = 0  # 0-based index into old_lines

        for hunk in fdiff.hunks:
            target_idx = 0 if hunk.old_start == 0 else hunk.old_start - 1
            if target_idx < cursor or target_idx > len(old_lines):
                raise DiffParseError(
                    f"Hunk start line {hunk.old_start} out of bounds for '{fdiff.new_path}'"
                )
            out_lines.extend(old_lines[cursor:target_idx])
            cursor = target_idx

            for hline in hunk.lines:
                tag = hline[0]
                body = hline[1:]
                if tag == " ":
                    if cursor >= len(old_lines) or old_lines[cursor] != body:
                        raise DiffParseError(
                            f"Context line mismatch at line {cursor + 1} in '{fdiff.new_path}'"
                        )
                    out_lines.append(body)
                    cursor += 1
                elif tag == "-":
                    if cursor >= len(old_lines) or old_lines[cursor] != body:
                        raise DiffParseError(
                            f"Removed line mismatch at line {cursor + 1} in '{fdiff.new_path}'"
                        )
                    cursor += 1
                elif tag == "+":
                    out_lines.append(body)

        out_lines.extend(old_lines[cursor:])
        reconstructed[fdiff.new_path] = "".join(out_lines)

    return reconstructed
