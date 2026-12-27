"""Research Concierge MCP tools: SearXNG web search, MinIO document ingestion, and pgvector RAG search."""

from __future__ import annotations

import os
from typing import Any

import httpx
from sqlalchemy import text
from sqlalchemy.engine import Engine

SEARXNG_URL = os.getenv("SEARXNG_URL", "http://searxng.concierge-platform.svc.cluster.local:8080").rstrip("/")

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
        "description": "Save a personal knowledge note or document summary into the tenant's PostgreSQL knowledge base.",
        "inputSchema": {
            "type": "object",
            "required": ["title", "content"],
            "properties": {"title": {"type": "string"}, "content": {"type": "string"}, "summary": {"type": "string", "default": ""}},
        },
    },
    {
        "name": "knowledge_search",
        "description": "Search personal knowledge notes and ingested document chunks in the tenant's PostgreSQL database.",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {"query": {"type": "string"}, "limit": {"type": "integer", "default": 5}},
        },
    },
]


async def handle_research_tool(name: str, args: dict[str, Any], engine: Engine) -> dict[str, Any]:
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
        with engine.begin() as conn:
            doc = conn.execute(
                text("""
                    INSERT INTO documents (title, source_type, summary)
                    VALUES (:title, 'note', :summary)
                    RETURNING id::text
                """),
                {"title": args["title"], "summary": args.get("summary", "")},
            ).mappings().one()
            conn.execute(
                text("""
                    INSERT INTO document_chunks (document_id, chunk_index, content)
                    VALUES (CAST(:doc_id AS UUID), 0, :content)
                """),
                {"doc_id": doc["id"], "content": args["content"]},
            )
        return {"document_id": doc["id"], "title": args["title"], "status": "SAVED"}

    if name == "knowledge_search":
        limit = int(args.get("limit", 5))
        pattern = f"%{args['query']}%"
        with engine.connect() as conn:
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
        return {"matches": [dict(r) for r in rows]}

    raise KeyError(f"Unknown research tool: {name}")
