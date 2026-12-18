"""Phase 4 Code Intelligence: allowlisted repo access, Tree-sitter parsing, incremental indexing."""

from app.code_intelligence.indexer import (
    IndexResult,
    RepositoryIndexer,
    keyword_search_chunks,
)
from app.code_intelligence.parser import (
    CodeChunkData,
    ParsedFile,
    ParsedSymbol,
    chunk_file,
    compute_chunk_id,
    parse_python_source,
)
from app.code_intelligence.provider import (
    LocalGitProvider,
    RepoFile,
    RepositoryProvider,
    RepositorySecurityError,
    ScanResult,
)

__all__ = [
    "CodeChunkData",
    "IndexResult",
    "LocalGitProvider",
    "ParsedFile",
    "ParsedSymbol",
    "RepoFile",
    "RepositoryIndexer",
    "RepositoryProvider",
    "RepositorySecurityError",
    "ScanResult",
    "chunk_file",
    "compute_chunk_id",
    "keyword_search_chunks",
    "parse_python_source",
]
