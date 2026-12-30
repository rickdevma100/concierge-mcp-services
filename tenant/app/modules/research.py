"""Research Concierge MCP tools: SearXNG web search + fastembed (bge-small-en-v1.5, 384-dim) pgvector RAG."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine

SEARXNG_URL = os.getenv("SEARXNG_URL", "http://searxng.concierge-platform.svc.cluster.local:8080").rstrip("/")
EMBEDDING_MODEL_NAME = os.getenv("FASTEMBED_MODEL", "BAAI/bge-small-en-v1.5")
EMBEDDING_CACHE_DIR = os.getenv("FASTEMBED_CACHE_PATH", "/opt/fastembed_cache")

TOOLS_SCHEMA = [
    {
        "name": "web_search",
        "description": "Search the web via the private self-hosted SearXNG instance.",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {"query": {"type": "string"}, "max_results": {"type": "integer", "default": 5}},
        },
    },
    {
        "name": "knowledge_save_note",
        "description": "Chunk, embed (384-dim bge-small), and store a personal note or document summary in tenant Postgres pgvector.",
        "inputSchema": {
            "type": "object",
            "required": ["title", "content"],
            "properties": {
                "title": {"type": "string"},
                "content": {"type": "string"},
                "summary": {"type": "string", "default": ""},
            },
        },
    },
    {
        "name": "knowledge_search",
        "description": "Semantic pgvector + keyword search across the client's personal knowledge base and ingested documents.",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {"query": {"type": "string"}, "limit": {"type": "integer", "default": 5}},
        },
    },
]


def chunk_text(content: str, chunk_size: int = 600, overlap: int = 100) -> list[str]:
    """Split text into overlapping character chunks for dense vector retrieval."""
    cleaned = content.strip()
    if not cleaned:
        return []
    if len(cleaned) <= chunk_size:
        return [cleaned]
    chunks: list[str] = []
    start = 0
    step = max(1, chunk_size - overlap)
    while start < len(cleaned):
        piece = cleaned[start : start + chunk_size].strip()
        if piece:
            chunks.append(piece)
        if start + chunk_size >= len(cleaned):
            break
        start += step
    return chunks


@lru_cache(maxsize=1)
def _get_embedder():
    from fastembed import TextEmbedding

    return TextEmbedding(EMBEDDING_MODEL_NAME, cache_dir=EMBEDDING_CACHE_DIR, threads=1)


def _embed_texts(texts: list[str], batch_size: int = 16) -> list[list[float]] | None:
    if not texts:
        return []
    try:
        embedder = _get_embedder()
        return [vec.tolist() for vec in embedder.embed(texts, batch_size=batch_size)]
    except Exception:
        return None


def _vector_literal(vec: list[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in vec) + "]"


async def handle_research_tool(name: str, args: dict[str, Any], engine: Engine) -> dict[str, Any]:
    from sqlalchemy import text

    if name == "web_search":
        max_results = int(args.get("max_results", 5))
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(f"{SEARXNG_URL}/search", params={"q": args["query"], "format": "json"})
            resp.raise_for_status()
            data = resp.json()
        results = [
            {"title": r.get("title"), "url": r.get("url"), "snippet": r.get("content")}
            for r in data.get("results", [])[:max_results]
        ]
        return {"query": args["query"], "results": results}

    if name == "knowledge_save_note":
        chunks = chunk_text(args["content"])
        vectors = _embed_texts(chunks)
        with engine.begin() as conn:
            doc = conn.execute(
                text("""
                    INSERT INTO documents (title, source_type, summary)
                    VALUES (:title, 'note', :summary)
                    RETURNING id::text
                """),
                {"title": args["title"], "summary": args.get("summary", "")},
            ).mappings().one()
            for idx, chunk in enumerate(chunks):
                if vectors and idx < len(vectors):
                    conn.execute(
                        text("""
                            INSERT INTO document_chunks (document_id, chunk_index, content, embedding)
                            VALUES (CAST(:doc_id AS UUID), :idx, :content, CAST(:vec AS vector))
                        """),
                        {"doc_id": doc["id"], "idx": idx, "content": chunk, "vec": _vector_literal(vectors[idx])},
                    )
                else:
                    conn.execute(
                        text("""
                            INSERT INTO document_chunks (document_id, chunk_index, content)
                            VALUES (CAST(:doc_id AS UUID), :idx, :content)
                        """),
                        {"doc_id": doc["id"], "idx": idx, "content": chunk},
                    )
        return {
            "document_id": doc["id"],
            "title": args["title"],
            "chunks_indexed": len(chunks),
            "embedded": vectors is not None,
            "status": "SAVED",
        }

    if name == "knowledge_search":
        limit = min(int(args.get("limit", 5)), 15)
        query_vecs = _embed_texts([args["query"]])
        with engine.connect() as conn:
            if query_vecs:
                qvec = _vector_literal(query_vecs[0])
                rows = conn.execute(
                    text("""
                        SELECT d.id::text AS document_id,
                               d.title,
                               c.content,
                               ROUND((1 - (c.embedding <=> CAST(:qvec AS vector)))::numeric, 4) AS similarity
                        FROM document_chunks c
                        JOIN documents d ON d.id = c.document_id
                        WHERE c.embedding IS NOT NULL
                        ORDER BY c.embedding <=> CAST(:qvec AS vector) ASC
                        LIMIT :limit
                    """),
                    {"qvec": qvec, "limit": limit},
                ).mappings().all()
                if rows:
                    return {
                        "mode": "pgvector_semantic",
                        "matches": [
                            {
                                "document_id": r["document_id"],
                                "title": r["title"],
                                "content": r["content"],
                                "similarity": float(r["similarity"]),
                            }
                            for r in rows
                        ],
                    }

            pattern = f"%{args['query']}%"
            rows = conn.execute(
                text("""
                    SELECT d.id::text AS document_id, d.title, c.content
                    FROM document_chunks c
                    JOIN documents d ON d.id = c.document_id
                    WHERE c.content ILIKE :pattern OR d.title ILIKE :pattern
                    ORDER BY c.created_at DESC
                    LIMIT :limit
                """),
                {"pattern": pattern, "limit": limit},
            ).mappings().all()
        return {"mode": "keyword_fallback", "matches": [dict(r) for r in rows]}

    raise KeyError(f"Unknown research tool: {name}")
