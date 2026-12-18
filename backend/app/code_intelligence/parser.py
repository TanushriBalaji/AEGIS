"""Tree-sitter Python symbol extractor and semantic chunker (D9)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

import tree_sitter
import tree_sitter_python

from app.models.investigation import CodeSymbolType, MAX_CHUNK_CONTENT_BYTES

_PY_LANGUAGE = tree_sitter.Language(tree_sitter_python.language())
_MD_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")


@dataclass(frozen=True)
class ParsedSymbol:
    symbol_name: str
    symbol_type: CodeSymbolType
    start_line: int
    end_line: int
    docstring: str | None
    content: str


@dataclass(frozen=True)
class ParsedFile:
    path: str
    language: str
    imports: tuple[str, ...]
    symbols: tuple[ParsedSymbol, ...]


@dataclass(frozen=True)
class CodeChunkData:
    chunk_id: str
    path: str
    symbol_name: str | None
    symbol_type: CodeSymbolType
    language: str
    start_line: int
    end_line: int
    content_hash: str
    content: str


def compute_chunk_id(
    *,
    repo_name: str,
    commit_hash: str,
    path: str,
    symbol_name: str | None,
    symbol_type: CodeSymbolType,
    content_hash: str,
) -> str:
    """Deterministic SHA-256 chunk ID (D9)."""
    raw = "\x1f".join(
        (
            repo_name,
            commit_hash,
            path,
            symbol_name or "",
            symbol_type.value,
            content_hash,
        )
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _node_text(source_bytes: bytes, node: tree_sitter.Node) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_docstring(source_bytes: bytes, def_node: tree_sitter.Node) -> str | None:
    body = def_node.child_by_field_name("body")
    if body is None or not body.named_children:
        return None
    first = body.named_children[0]
    if first.type == "expression_statement" and first.named_children:
        expr = first.named_children[0]
        if expr.type == "string":
            raw = _node_text(source_bytes, expr).strip()
            for quote in ('"""', "'''", '"', "'"):
                if raw.startswith(quote) and raw.endswith(quote) and len(raw) >= 2 * len(quote):
                    return raw[len(quote) : -len(quote)].strip()
            return raw
    return None


def _unwrap_decorated(node: tree_sitter.Node) -> tuple[tree_sitter.Node, tree_sitter.Node]:
    """Return (outer_span_node, inner_definition_node)."""
    if node.type == "decorated_definition":
        for child in node.named_children:
            if child.type in ("function_definition", "class_definition"):
                return node, child
    return node, node


def parse_python_source(path: str, content: str) -> ParsedFile:
    """Parse Python source with Tree-sitter and extract imports, classes, functions, and methods."""
    source_bytes = content.encode("utf-8")
    parser = tree_sitter.Parser(_PY_LANGUAGE)
    tree = parser.parse(source_bytes)
    root = tree.root_node

    imports: list[str] = []
    symbols: list[ParsedSymbol] = []

    for child in root.named_children:
        if child.type in ("import_statement", "import_from_statement"):
            imports.append(_node_text(source_bytes, child).strip())
            continue

        outer, inner = _unwrap_decorated(child)
        if inner.type == "function_definition":
            name_node = inner.child_by_field_name("name")
            if name_node is None:
                continue
            fn_name = _node_text(source_bytes, name_node)
            symbols.append(
                ParsedSymbol(
                    symbol_name=fn_name,
                    symbol_type=CodeSymbolType.FUNCTION,
                    start_line=outer.start_point.row + 1,
                    end_line=outer.end_point.row + 1,
                    docstring=_extract_docstring(source_bytes, inner),
                    content=_node_text(source_bytes, outer),
                )
            )
        elif inner.type == "class_definition":
            name_node = inner.child_by_field_name("name")
            if name_node is None:
                continue
            cls_name = _node_text(source_bytes, name_node)
            symbols.append(
                ParsedSymbol(
                    symbol_name=cls_name,
                    symbol_type=CodeSymbolType.CLASS,
                    start_line=outer.start_point.row + 1,
                    end_line=outer.end_point.row + 1,
                    docstring=_extract_docstring(source_bytes, inner),
                    content=_node_text(source_bytes, outer),
                )
            )
            body = inner.child_by_field_name("body")
            if body is not None:
                for member in body.named_children:
                    m_outer, m_inner = _unwrap_decorated(member)
                    if m_inner.type == "function_definition":
                        m_name_node = m_inner.child_by_field_name("name")
                        if m_name_node is None:
                            continue
                        m_name = _node_text(source_bytes, m_name_node)
                        symbols.append(
                            ParsedSymbol(
                                symbol_name=f"{cls_name}.{m_name}",
                                symbol_type=CodeSymbolType.METHOD,
                                start_line=m_outer.start_point.row + 1,
                                end_line=m_outer.end_point.row + 1,
                                docstring=_extract_docstring(source_bytes, m_inner),
                                content=_node_text(source_bytes, m_outer),
                            )
                        )

    return ParsedFile(
        path=path,
        language="python",
        imports=tuple(imports),
        symbols=tuple(symbols),
    )


def _bound_chunk_content(text: str) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= MAX_CHUNK_CONTENT_BYTES:
        return text
    # Truncate cleanly on UTF-8 byte boundary.
    return encoded[: MAX_CHUNK_CONTENT_BYTES - 16].decode("utf-8", errors="ignore").rstrip()


def _chunk_markdown(
    *,
    repo_name: str,
    commit_hash: str,
    path: str,
    language: str,
    content: str,
) -> list[CodeChunkData]:
    lines = content.splitlines()
    if not lines:
        return []
    sections: list[tuple[str | None, int, int, list[str]]] = []
    cur_heading: str | None = None
    cur_start = 1
    cur_lines: list[str] = []

    for idx, line in enumerate(lines, start=1):
        match = _MD_HEADING_RE.match(line)
        if match and cur_lines:
            sections.append((cur_heading, cur_start, idx - 1, cur_lines))
            cur_heading = match.group(2).strip()[:200]
            cur_start = idx
            cur_lines = [line]
        else:
            if match and cur_heading is None and not cur_lines:
                cur_heading = match.group(2).strip()[:200]
                cur_start = idx
            cur_lines.append(line)

    if cur_lines:
        sections.append((cur_heading, cur_start, len(lines), cur_lines))

    chunks: list[CodeChunkData] = []
    for heading, start_line, end_line, sec_lines in sections:
        body = _bound_chunk_content("\n".join(sec_lines).strip())
        if not body:
            continue
        c_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
        chunks.append(
            CodeChunkData(
                chunk_id=compute_chunk_id(
                    repo_name=repo_name,
                    commit_hash=commit_hash,
                    path=path,
                    symbol_name=heading,
                    symbol_type=CodeSymbolType.DOCUMENTATION,
                    content_hash=c_hash,
                ),
                path=path,
                symbol_name=heading,
                symbol_type=CodeSymbolType.DOCUMENTATION,
                language=language,
                start_line=start_line,
                end_line=max(start_line, end_line),
                content_hash=c_hash,
                content=body,
            )
        )
    return chunks


def chunk_file(
    *,
    repo_name: str,
    commit_hash: str,
    path: str,
    language: str,
    content: str,
) -> list[CodeChunkData]:
    """Produce semantic chunks for a source or documentation file (D9)."""
    if not content.strip():
        return []

    if language == "python":
        parsed = parse_python_source(path, content)
        if parsed.symbols:
            chunks: list[CodeChunkData] = []
            for sym in parsed.symbols:
                body = _bound_chunk_content(sym.content)
                c_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
                chunks.append(
                    CodeChunkData(
                        chunk_id=compute_chunk_id(
                            repo_name=repo_name,
                            commit_hash=commit_hash,
                            path=path,
                            symbol_name=sym.symbol_name,
                            symbol_type=sym.symbol_type,
                            content_hash=c_hash,
                        ),
                        path=path,
                        symbol_name=sym.symbol_name,
                        symbol_type=sym.symbol_type,
                        language=language,
                        start_line=sym.start_line,
                        end_line=max(sym.start_line, sym.end_line),
                        content_hash=c_hash,
                        content=body,
                    )
                )
            return chunks

        # Module-level fallback chunk when a Python file defines no classes/functions.
        lines = content.splitlines()
        body = _bound_chunk_content(content)
        c_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
        return [
            CodeChunkData(
                chunk_id=compute_chunk_id(
                    repo_name=repo_name,
                    commit_hash=commit_hash,
                    path=path,
                    symbol_name=None,
                    symbol_type=CodeSymbolType.MODULE,
                    content_hash=c_hash,
                ),
                path=path,
                symbol_name=None,
                symbol_type=CodeSymbolType.MODULE,
                language=language,
                start_line=1,
                end_line=max(1, len(lines)),
                content_hash=c_hash,
                content=body,
            )
        ]

    if language in ("markdown", "rst", "text"):
        return _chunk_markdown(
            repo_name=repo_name,
            commit_hash=commit_hash,
            path=path,
            language=language,
            content=content,
        )

    lines = content.splitlines()
    body = _bound_chunk_content(content)
    c_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return [
        CodeChunkData(
            chunk_id=compute_chunk_id(
                repo_name=repo_name,
                commit_hash=commit_hash,
                path=path,
                symbol_name=None,
                symbol_type=CodeSymbolType.OTHER,
                content_hash=c_hash,
            ),
            path=path,
            symbol_name=None,
            symbol_type=CodeSymbolType.OTHER,
            language=language,
            start_line=1,
            end_line=max(1, len(lines)),
            content_hash=c_hash,
            content=body,
        )
    ]
