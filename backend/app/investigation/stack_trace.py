"""Pure Python stack-trace parser and indexed-symbol mapper (Milestone 5)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import re
from typing import Any, Literal

FrameKind = Literal["application", "framework", "dependency", "stdlib"]
MappingConfidence = Literal["EXACT", "HIGH", "MEDIUM", "LOW", "UNMAPPED"]

_PY_FRAME_RE = re.compile(
    r'^\s*File "(?P<path>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>[^\r\n]+))?\s*$'
)
_EXC_LINE_RE = re.compile(r"^(?P<exc>[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Warning|Exit|Interrupt)?)(?::\s*(?P<msg>.*))?$")

_FRAMEWORK_MARKERS = (
    "/fastapi/",
    "/starlette/",
    "/uvicorn/",
    "/sqlalchemy/",
    "/pydantic/",
    "/pydantic_core/",
    "/anyio/",
    "/httpx/",
    "/pytest/",
    "/_pytest/",
    "/pluggy/",
    "/aio_pika/",
    "/aiormq/",
)

_DEPENDENCY_MARKERS = (
    "/site-packages/",
    "/dist-packages/",
    "/.venv/",
    "/venv/",
)

_STDLIB_MARKERS = (
    "/usr/lib/python",
    "/usr/local/lib/python",
    "/lib/python3",
    "<frozen ",
    "<string>",
)


@dataclass(frozen=True)
class StackFrame:
    raw_path: str
    normalized_path: str
    line_number: int
    function_name: str | None
    code_line: str | None
    frame_kind: FrameKind


@dataclass(frozen=True)
class ParsedStackTrace:
    exception_type: str | None
    exception_message: str | None
    frames: tuple[StackFrame, ...]
    is_partial: bool
    parse_limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class MappedFrame:
    frame: StackFrame
    matched_chunk_id: str | None
    repo_path: str | None
    symbol_name: str | None
    start_line: int | None
    end_line: int | None
    mapping_confidence: MappingConfidence
    match_method: str
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class StackTraceAnalysis:
    parsed: ParsedStackTrace
    mapped_frames: tuple[MappedFrame, ...]
    exception_location: MappedFrame | None
    probable_causal_location: MappedFrame | None
    caller_chain: tuple[MappedFrame, ...]
    overall_confidence: MappingConfidence
    limitations: tuple[str, ...] = field(default_factory=tuple)


def normalize_frame_path(raw_path: str) -> str:
    return raw_path.strip().replace("\\", "/")


def classify_frame_kind(normalized_path: str) -> FrameKind:
    lower = normalized_path.lower()
    if any(marker in lower for marker in _FRAMEWORK_MARKERS):
        return "framework"
    if any(marker in lower for marker in _DEPENDENCY_MARKERS):
        return "dependency"
    if any(marker in lower for marker in _STDLIB_MARKERS) or lower.startswith("<"):
        return "stdlib"
    return "application"


def parse_stack_trace(raw_trace: str | None) -> ParsedStackTrace:
    """Parse a sanitized Python stack trace into typed frames with explicit partiality detection."""
    if not raw_trace or not raw_trace.strip():
        return ParsedStackTrace(
            exception_type=None,
            exception_message=None,
            frames=(),
            is_partial=True,
            parse_limitations=("Stack trace was empty or absent",),
        )

    lines = raw_trace.splitlines()
    frames: list[StackFrame] = []
    limitations: list[str] = []
    is_partial = False

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if "... [truncated" in line.lower() or "[truncated]" in line.lower():
            is_partial = True
            limitations.append("Stack trace contains truncation marker")
        match = _PY_FRAME_RE.match(line)
        if match:
            raw_path = match.group("path").strip()
            line_num = int(match.group("line"))
            func_name = match.group("func").strip() if match.group("func") else None
            code_line: str | None = None
            if idx + 1 < len(lines):
                nxt = lines[idx + 1]
                if nxt.startswith("    ") and not _PY_FRAME_RE.match(nxt):
                    code_line = nxt.strip()[:300]
                    idx += 1
            norm_path = normalize_frame_path(raw_path)
            frames.append(
                StackFrame(
                    raw_path=raw_path,
                    normalized_path=norm_path,
                    line_number=line_num,
                    function_name=func_name,
                    code_line=code_line,
                    frame_kind=classify_frame_kind(norm_path),
                )
            )
        idx += 1

    # Extract final exception line (last non-empty non-frame, non-indented line).
    exception_type: str | None = None
    exception_message: str | None = None
    for candidate in reversed(lines):
        stripped = candidate.strip()
        if not stripped:
            continue
        if stripped.startswith("Traceback (most recent call last)"):
            continue
        if _PY_FRAME_RE.match(candidate) or candidate.startswith("    "):
            continue
        if stripped.startswith("During handling of") or stripped.startswith("The above exception"):
            continue
        m_exc = _EXC_LINE_RE.match(stripped)
        if m_exc and (":" in stripped or m_exc.group("exc").endswith(("Error", "Exception", "Warning"))):
            exception_type = m_exc.group("exc")
            exception_message = (m_exc.group("msg") or "").strip()[:500] or None
            break

    if not frames:
        is_partial = True
        limitations.append("No Python stack frames could be parsed from stack trace")
    if exception_type is None:
        is_partial = True
        limitations.append("Exception type line missing or truncated")

    return ParsedStackTrace(
        exception_type=exception_type,
        exception_message=exception_message,
        frames=tuple(frames),
        is_partial=is_partial,
        parse_limitations=tuple(dict.fromkeys(limitations)),
    )


def apply_path_mappings(normalized_path: str, path_mappings: Mapping[str, str] | None) -> str:
    """Rewrite container/venv path prefixes (e.g. '/app' -> '') into repository-relative paths."""
    if not path_mappings:
        return normalized_path.lstrip("/")
    # Longest prefix first for deterministic specificity.
    for raw_prefix in sorted(path_mappings, key=len, reverse=True):
        prefix = normalize_frame_path(raw_prefix).rstrip("/")
        target = normalize_frame_path(path_mappings[raw_prefix]).strip("/")
        if not prefix:
            continue
        if normalized_path == prefix:
            return target
        if normalized_path.startswith(prefix + "/"):
            remainder = normalized_path[len(prefix) + 1 :]
            return f"{target}/{remainder}".lstrip("/") if target else remainder
    return normalized_path.lstrip("/")


def _symbol_matches_function(symbol_name: str | None, func_name: str | None) -> bool:
    if not symbol_name or not func_name:
        return False
    if symbol_name == func_name:
        return True
    if symbol_name.endswith(f".{func_name}"):
        return True
    return False


def _chunk_field(chunk: Any, name: str) -> Any:
    return chunk[name] if isinstance(chunk, Mapping) else getattr(chunk, name, None)


def _rank_confidence(conf: MappingConfidence) -> int:
    return {"EXACT": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNMAPPED": 0}[conf]


def map_stack_trace_to_chunks(
    parsed: ParsedStackTrace,
    indexed_chunks: Sequence[Any],
    *,
    path_mappings: Mapping[str, str] | None = None,
) -> StackTraceAnalysis:
    """Map parsed application stack frames to indexed code chunks with explicit confidence."""
    limitations: list[str] = list(parsed.parse_limitations)
    by_path: dict[str, list[Any]] = {}
    for chunk in indexed_chunks:
        c_path = str(_chunk_field(chunk, "path") or "").replace("\\", "/")
        if c_path:
            by_path.setdefault(c_path, []).append(chunk)

    mapped_frames: list[MappedFrame] = []
    app_mapped: list[MappedFrame] = []

    for frame in parsed.frames:
        if frame.frame_kind != "application":
            mapped_frames.append(
                MappedFrame(
                    frame=frame,
                    matched_chunk_id=None,
                    repo_path=None,
                    symbol_name=None,
                    start_line=None,
                    end_line=None,
                    mapping_confidence="UNMAPPED",
                    match_method=f"skipped_{frame.frame_kind}",
                    limitations=(),
                )
            )
            continue

        candidate_rel = apply_path_mappings(frame.normalized_path, path_mappings)
        matched_path: str | None = None
        path_match_kind = "none"

        if candidate_rel in by_path:
            matched_path = candidate_rel
            path_match_kind = "exact"
        else:
            # Suffix matching for container/build paths without explicit prefix mapping.
            suffix_matches = [
                repo_path
                for repo_path in sorted(by_path)
                if frame.normalized_path.endswith("/" + repo_path)
                or frame.normalized_path == repo_path
                or candidate_rel.endswith("/" + repo_path)
                or repo_path.endswith("/" + candidate_rel)
            ]
            if len(suffix_matches) == 1:
                matched_path = suffix_matches[0]
                path_match_kind = "suffix"
            elif len(suffix_matches) > 1:
                # Prefer longest suffix match, but note ambiguity.
                suffix_matches.sort(key=len, reverse=True)
                matched_path = suffix_matches[0]
                path_match_kind = "suffix_ambiguous"

        if matched_path is None:
            mf = MappedFrame(
                frame=frame,
                matched_chunk_id=None,
                repo_path=None,
                symbol_name=None,
                start_line=None,
                end_line=None,
                mapping_confidence="UNMAPPED",
                match_method="unmapped",
                limitations=(f"No indexed file matched frame path '{frame.normalized_path}'",),
            )
            mapped_frames.append(mf)
            app_mapped.append(mf)
            continue

        file_chunks = by_path[matched_path]
        # Prefer narrowest span (method/function over enclosing class) when line matches.
        containing = [
            c
            for c in file_chunks
            if int(_chunk_field(c, "start_line")) <= frame.line_number <= int(_chunk_field(c, "end_line"))
        ]
        containing.sort(key=lambda c: int(_chunk_field(c, "end_line")) - int(_chunk_field(c, "start_line")))

        frame_limits: list[str] = []
        if path_match_kind == "suffix":
            frame_limits.append("Mapped via path suffix matching (no explicit prefix mapping matched)")
        elif path_match_kind == "suffix_ambiguous":
            frame_limits.append("Multiple suffix matches found; selected longest matching repository path")

        chosen: Any | None = None
        confidence: MappingConfidence = "UNMAPPED"
        method = "unmapped"

        # 1. Exact/high: line inside chunk span + function matches symbol.
        for c in containing:
            if _symbol_matches_function(_chunk_field(c, "symbol_name"), frame.function_name):
                chosen = c
                confidence = "EXACT" if path_match_kind == "exact" else "HIGH"
                method = f"{path_match_kind}_path_line_and_symbol"
                break

        # 2. Line inside chunk span even if function name differs/missing (e.g. <module> or nested closure).
        if chosen is None and containing:
            chosen = containing[0]
            confidence = "HIGH" if path_match_kind == "exact" else "MEDIUM"
            method = f"{path_match_kind}_path_line_only"
            if frame.function_name and not _symbol_matches_function(
                _chunk_field(chosen, "symbol_name"), frame.function_name
            ):
                frame_limits.append(
                    f"Frame function '{frame.function_name}' differs from enclosing symbol '{_chunk_field(chosen, 'symbol_name')}'"
                )

        # 3. Shifted line numbers: symbol name matches in same file even though line is outside span.
        if chosen is None and frame.function_name:
            sym_matches = [
                c
                for c in file_chunks
                if _symbol_matches_function(_chunk_field(c, "symbol_name"), frame.function_name)
            ]
            if sym_matches:
                chosen = sym_matches[0]
                confidence = "MEDIUM"
                method = f"{path_match_kind}_path_symbol_line_shifted"
                frame_limits.append(
                    f"Line {frame.line_number} is outside indexed range "
                    f"{_chunk_field(chosen, 'start_line')}-{_chunk_field(chosen, 'end_line')} (code may have shifted)"
                )

        # 4. Nearest chunk within +/- 15 lines.
        if chosen is None and file_chunks:
            nearest = min(
                file_chunks,
                key=lambda c: min(
                    abs(frame.line_number - int(_chunk_field(c, "start_line"))),
                    abs(frame.line_number - int(_chunk_field(c, "end_line"))),
                ),
            )
            dist = min(
                abs(frame.line_number - int(_chunk_field(nearest, "start_line"))),
                abs(frame.line_number - int(_chunk_field(nearest, "end_line"))),
            )
            if dist <= 15:
                chosen = nearest
                confidence = "LOW"
                method = f"{path_match_kind}_path_nearest_line"
                frame_limits.append(
                    f"Mapped to nearest chunk within {dist} lines; exact line/symbol did not match"
                )

        if chosen is not None:
            mf = MappedFrame(
                frame=frame,
                matched_chunk_id=str(_chunk_field(chosen, "chunk_id")),
                repo_path=matched_path,
                symbol_name=_chunk_field(chosen, "symbol_name"),
                start_line=int(_chunk_field(chosen, "start_line")),
                end_line=int(_chunk_field(chosen, "end_line")),
                mapping_confidence=confidence,
                match_method=method,
                limitations=tuple(frame_limits),
            )
        else:
            mf = MappedFrame(
                frame=frame,
                matched_chunk_id=None,
                repo_path=matched_path,
                symbol_name=None,
                start_line=None,
                end_line=None,
                mapping_confidence="UNMAPPED",
                match_method="file_matched_no_chunk",
                limitations=tuple(frame_limits + ["Matched file path but no indexed symbol/line range matched"]),
            )
        mapped_frames.append(mf)
        app_mapped.append(mf)

    resolved_app = [m for m in app_mapped if m.mapping_confidence != "UNMAPPED"]

    # Keep exception_location (deepest mapped application frame where exception raised)
    # explicitly separate from probable_causal_location (immediate upstream application caller
    # when a multi-frame call chain exists, since helpers often fail on bad inputs from callers).
    exception_location = resolved_app[-1] if resolved_app else None
    probable_causal_location: MappedFrame | None = None
    if len(resolved_app) >= 2:
        probable_causal_location = resolved_app[-2]
    elif len(resolved_app) == 1:
        probable_causal_location = None
        limitations.append(
            "Only one application frame mapped; probable causal caller cannot be distinguished from exception location"
        )
    else:
        limitations.append("No application stack frames could be mapped to indexed repository symbols")

    overall_confidence: MappingConfidence = "UNMAPPED"
    if resolved_app:
        overall_confidence = max(
            (m.mapping_confidence for m in resolved_app),
            key=_rank_confidence,
        )
        if parsed.is_partial and overall_confidence == "EXACT":
            overall_confidence = "HIGH"

    for m in resolved_app:
        limitations.extend(m.limitations)

    return StackTraceAnalysis(
        parsed=parsed,
        mapped_frames=tuple(mapped_frames),
        exception_location=exception_location,
        probable_causal_location=probable_causal_location,
        caller_chain=tuple(app_mapped),
        overall_confidence=overall_confidence,
        limitations=tuple(dict.fromkeys(limitations)),
    )
