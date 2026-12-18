# AEGIS Phase 4: Hybrid RAG Architecture

## Storage & Vector Infrastructure (D8)

- **PostgreSQL (`code_chunks`):** Stores source-code chunks with repository ID, commit hash, relative path, symbol name/type (`MODULE`, `CLASS`, `FUNCTION`, `METHOD`, `DOCUMENTATION`, `OTHER`), start/end line numbers, SHA-256 content hash, chunk text, and a PostgreSQL `tsvector` column maintained by trigger `trg_code_chunks_search_vector` with a GIN index (`ix_code_chunks_search_vector_gin`).
- **Text Search Configuration (`'simple'`):** Both indexing (`to_tsvector('simple', ...)`) and keyword queries (`plainto_tsquery('simple', ...)`) use PostgreSQL's `'simple'` configuration so code identifiers such as `get_user_by_id` and `AttributeError` are preserved verbatim without English stemming.
- **Qdrant (`qdrant/qdrant:v1.20.3`):** Runs as an internal-only Docker Compose service (**no published host port**, reachable only on the Compose network at `http://qdrant:6333`), backed by named volume `aegis_qdrant_data` and a `/readyz` healthcheck.
- **Collection Isolation:** One Qdrant collection per embedding model and vector dimension (e.g., `aegis_code_baai_bge_small_en_v1_5_384`). Every Qdrant point ID deterministically maps to the Postgres `chunk_id` (`SHA-256(repo_id, commit, path, symbol, content_hash)`).

## Embeddings (D8)

- **Production Embedder (`FastEmbedService`):** Uses `BAAI/bge-small-en-v1.5` (384 dimensions) via `fastembed` (ONNX Runtime — no PyTorch dependency). The model is downloaded on first use (requires outbound internet access once) and persisted on the named volume `aegis_embedding_cache` mounted at `/var/cache/aegis/fastembed`. Measured first-start download + load time: `~25.7s`.
- **Test Embedder (`DeterministicHashEmbedder`):** Zero-network, deterministic signed trigram/token projection embedder used in unit and integration tests so standard test suites require no model download or network access.

## Incremental, Idempotent Indexing (D9)

- Tree-sitter (`tree-sitter-python`) parses Python ASTs into semantic function, class, and method chunks with docstrings and exact 1-based line ranges; files with no symbols fall back to a module-level chunk.
- `RepositoryIndexer` tracks per-file SHA-256 content hashes:
  - Unchanged files are skipped (not re-parsed or re-embedded); only their commit-hash metadata is updated in Postgres and Qdrant.
  - Modified files replace only their own chunks in Postgres and Qdrant.
  - Deleted files are removed from both Postgres (`code_chunks`) and Qdrant.

## Hybrid Retrieval & Isolation

- `HybridRetriever` executes:
  1. **Vector search** in Qdrant with mandatory payload filters (`repository_id`, `commit_hash`, plus optional `language` / `symbol_type`) and defensive post-filtering.
  2. **Keyword search** in Postgres (`ts_rank_cd` with `'simple'` config), strictly filtered by `repository_id` and `commit_hash`.
  3. **Reciprocal Rank Fusion (RRF):** Pure function `reciprocal_rank_fusion(..., k=60)` merges ranked lists, enforces `similarity_threshold` (default `0.25`), deduplicates by `chunk_id`, caps to `top_k`, and enforces a bounded character budget (`assemble_bounded_context`).
- **Proven Isolation:** Integration tests in [test_rag_integration.py](file:///c:/Users/LENOVO/OneDrive/Desktop/AEGIS/backend/tests/integration/test_rag_integration.py) create two repositories containing identical chunk text and prove that querying repository A returns `0` chunks from repository B across `vector`, `keyword`, and `hybrid` modes, and querying a different commit hash returns `0` chunks.
