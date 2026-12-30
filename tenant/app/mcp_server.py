"""Tenant MCP Suite host: Streamable HTTP JSON-RPC MCP endpoints + Approval Gate + Google OAuth exchange."""

from __future__ import annotations

import asyncio
import hmac
import os
from typing import Any
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import text

from .approval_gate import ApprovalGate
from .crypto import build_signed_oauth_state, encrypt_secret
from .db import PostgresApprovalStore, create_db_engine
from .modules import browsing, dailylife, finance, productivity, research

TENANT_SLUG = os.getenv("TENANT_SLUG", "example")
MCP_INTERNAL_TOKEN = os.getenv("MCP_INTERNAL_TOKEN", "")
APPROVAL_HMAC_SECRET = os.getenv("APPROVAL_HMAC_SECRET", "dev-approval-secret")
OAUTH_DB_ENCRYPTION_KEY = os.getenv("OAUTH_DB_ENCRYPTION_KEY", "")
OAUTH_RELAY_URL = os.getenv("OAUTH_RELAY_URL", "https://auth.concierge.example.com/google/callback")
OAUTH_RELAY_HMAC_SECRET = os.getenv("OAUTH_RELAY_HMAC_SECRET", "")
GOOGLE_OAUTH_CLIENT_ID = os.getenv("GOOGLE_OAUTH_CLIENT_ID", "")
GOOGLE_OAUTH_CLIENT_SECRET = os.getenv("GOOGLE_OAUTH_CLIENT_SECRET", "")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_ALLOWED_USER_ID = os.getenv("TELEGRAM_ALLOWED_USER_ID", "")
ENABLE_BROWSING = os.getenv("ENABLE_BROWSING", "false").lower() in ("1", "true", "yes")
BROWSING_INGEST_TOKEN = os.getenv("BROWSING_INGEST_TOKEN", "")

# Least-privilege Google scopes: Gmail read + draft only (NO gmail.send, NO gmail.modify) + Calendar events
GOOGLE_SCOPES = " ".join([
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/calendar.events",
])

engine = create_db_engine()
approval_store = PostgresApprovalStore(engine)
approval_gate = ApprovalGate(
    store=approval_store,
    hmac_secret=APPROVAL_HMAC_SECRET,
    telegram_bot_token=TELEGRAM_BOT_TOKEN,
    telegram_allowed_user_id=TELEGRAM_ALLOWED_USER_ID,
)
productivity.register_productivity_executors(approval_gate, engine)
browsing.register_browsing_executors(approval_gate, engine)

app = FastAPI(title=f"Concierge MCP Suite ({TENANT_SLUG})")
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^chrome-extension://[a-z]{32}$",
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "ngrok-skip-browser-warning"],
)

DOMAIN_SCHEMAS = {
    "productivity": productivity.TOOLS_SCHEMA,
    "finance": finance.TOOLS_SCHEMA,
    "research": research.TOOLS_SCHEMA,
    "dailylife": dailylife.TOOLS_SCHEMA,
    "browsing": browsing.TOOLS_SCHEMA,
}


class BrowsingVisitIn(BaseModel):
    url: str = Field(..., max_length=4096)
    title: str = Field(default="", max_length=1000)
    visited_at: str | int | float
    transition_type: str = Field(default="link", max_length=64)
    device_label: str | None = Field(default=None, max_length=80)
    chrome_visit_id: str | None = Field(default=None, max_length=120)
    client_visit_key: str | None = Field(default=None, max_length=120)


class BrowsingBatchIn(BaseModel):
    device_label: str = Field(default="default", max_length=80)
    visits: list[BrowsingVisitIn] = Field(default_factory=list, max_length=browsing.MAX_BATCH_SIZE)


def _require_browsing_auth(authorization: str | None) -> None:
    if not ENABLE_BROWSING:
        raise HTTPException(status_code=404, detail="Browsing history module is not enabled for this tenant")
    if not BROWSING_INGEST_TOKEN:
        raise HTTPException(status_code=503, detail="BROWSING_INGEST_TOKEN is not configured on this silo")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing browsing ingest Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(token, BROWSING_INGEST_TOKEN):
        raise HTTPException(status_code=403, detail="Invalid browsing ingest token")


def _require_internal_auth(authorization: str | None) -> None:
    if not MCP_INTERNAL_TOKEN:
        return
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing internal MCP Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(token, MCP_INTERNAL_TOKEN):
        raise HTTPException(status_code=403, detail="Invalid internal MCP token")


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok", "tenant": TENANT_SLUG}


@app.post("/mcp/{domain}")
async def mcp_jsonrpc(
    domain: str,
    request: Request,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _require_internal_auth(authorization)
    if domain not in DOMAIN_SCHEMAS:
        raise HTTPException(status_code=404, detail=f"Unknown MCP domain: {domain}")

    body = await request.json()
    rpc_id = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": f"concierge-{domain}", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": DOMAIN_SCHEMAS[domain]}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            if domain == "productivity":
                result = await productivity.handle_productivity_tool(tool_name, args, engine, approval_gate)
            elif domain == "finance":
                result = await finance.handle_finance_tool(tool_name, args, engine)
            elif domain == "research":
                result = await research.handle_research_tool(tool_name, args, engine)
            elif domain == "browsing":
                if not ENABLE_BROWSING:
                    raise HTTPException(status_code=404, detail="Browsing history module is not enabled")
                result = await browsing.handle_browsing_tool(tool_name, args, engine, approval_gate)
            else:
                result = await dailylife.handle_dailylife_tool(tool_name, args, engine)
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"content": [{"type": "text", "text": str(result)}], "structuredContent": result},
            }
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": str(exc)}}

    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


@app.get("/api/browsing/health")
async def browsing_health(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    _require_browsing_auth(authorization)
    return {
        "status": "ok",
        "tenant": TENANT_SLUG,
        "retention_days": browsing.get_retention_days(),
        "max_batch_size": browsing.MAX_BATCH_SIZE,
    }


@app.post("/api/browsing/visits")
async def ingest_browsing_visits(
    payload: BrowsingBatchIn,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    _require_browsing_auth(authorization)
    visit_dicts = [v.model_dump() for v in payload.visits]
    try:
        return await asyncio.to_thread(
            browsing.ingest_visits_batch,
            engine,
            visit_dicts,
            default_device_label=payload.device_label,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/connect/google")
async def connect_google() -> RedirectResponse:
    if not GOOGLE_OAUTH_CLIENT_ID or not OAUTH_RELAY_HMAC_SECRET:
        raise HTTPException(status_code=503, detail="Google OAuth not configured on this silo")
    state, _nonce = build_signed_oauth_state(TENANT_SLUG, OAUTH_RELAY_HMAC_SECRET)
    params = {
        "client_id": GOOGLE_OAUTH_CLIENT_ID,
        "redirect_uri": OAUTH_RELAY_URL,
        "response_type": "code",
        "scope": GOOGLE_SCOPES,
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    return RedirectResponse(f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode(params)}")


@app.get("/oauth/google/complete")
async def google_oauth_complete(
    code: str = Query(...),
    state: str = Query(...),
) -> dict[str, str]:
    if not OAUTH_DB_ENCRYPTION_KEY:
        raise HTTPException(status_code=500, detail="OAUTH_DB_ENCRYPTION_KEY missing")
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_OAUTH_CLIENT_ID,
                "client_secret": GOOGLE_OAUTH_CLIENT_SECRET,
                "redirect_uri": OAUTH_RELAY_URL,
                "grant_type": "authorization_code",
            },
        )
        resp.raise_for_status()
        tokens = resp.json()

    enc_access = encrypt_secret(tokens["access_token"], OAUTH_DB_ENCRYPTION_KEY)
    enc_refresh = encrypt_secret(tokens.get("refresh_token", ""), OAUTH_DB_ENCRYPTION_KEY)
    expires_in = int(tokens.get("expires_in", 3500))
    with engine.begin() as conn:
        conn.execute(
            text("""
                INSERT INTO oauth_credentials (provider, scopes, encrypted_access_token, encrypted_refresh_token, expires_at)
                VALUES ('google', :scopes, :access, :refresh, NOW() + (:expires_in * INTERVAL '1 second'))
                ON CONFLICT (provider) DO UPDATE
                SET scopes = EXCLUDED.scopes,
                    encrypted_access_token = EXCLUDED.encrypted_access_token,
                    encrypted_refresh_token = CASE
                        WHEN EXCLUDED.encrypted_refresh_token <> '' THEN EXCLUDED.encrypted_refresh_token
                        ELSE oauth_credentials.encrypted_refresh_token
                    END,
                    expires_at = EXCLUDED.expires_at,
                    updated_at = NOW()
            """),
            {"scopes": GOOGLE_SCOPES, "access": enc_access, "refresh": enc_refresh, "expires_in": expires_in},
        )
    return {"status": "connected", "provider": "google", "tenant": TENANT_SLUG}


@app.post("/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: str,
    action: str = Query(...),
    sig: str = Query(...),
    actor_id: str = Query(default="web-user"),
) -> dict[str, Any]:
    try:
        return await approval_gate.decide(approval_id, action, sig, actor_id=actor_id, channel="web")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (KeyError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/telegram/webhook")
async def telegram_callback_webhook(request: Request) -> dict[str, Any]:
    """Handle Telegram inline button callbacks: 'ap:<approval_id>:<approve|reject>:<sig>'."""
    update = await request.json()
    callback = update.get("callback_query")
    if not callback:
        return {"ok": True}
    data = str(callback.get("data", ""))
    parts = data.split(":")
    if len(parts) != 4 or parts[0] != "ap":
        return {"ok": True}
    _, approval_id, action, sig = parts
    actor_id = str(callback.get("from", {}).get("id", ""))
    try:
        return await approval_gate.decide(approval_id, action, sig, actor_id=actor_id, channel="telegram")
    except Exception as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
