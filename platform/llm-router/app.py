"""Multi-tenant OpenAI-compatible LLM router for Hermes silos.

Supports:
1. Per-tenant HMAC token authentication (<slug>.<hmac_sha256>) so tenant pods never hold platform cloud keys.
2. Platform-level OpenAI upstream (UPSTREAM_PROVIDER=openai with OPENAI_API_KEY from OpenBao) with full SSE streaming.
3. Local llama-server upstream (UPSTREAM_PROVIDER=local) with two-lane priority semaphore & per-tenant concurrency caps.
4. Optional per-tenant cloud fallback headers.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
from collections import defaultdict
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

UPSTREAM_PROVIDER = os.getenv("UPSTREAM_PROVIDER", "local").lower()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
LOCAL_LLM_BASE_URL = os.getenv("LOCAL_LLM_BASE_URL", "http://192.168.2.1:9090/v1").rstrip("/")
LOCAL_EMBEDDING_BASE_URL = os.getenv("LOCAL_EMBEDDING_BASE_URL", LOCAL_LLM_BASE_URL).rstrip("/")
ROUTER_HMAC_SECRET = os.getenv("ROUTER_HMAC_SECRET", "")
MAX_LOCAL_CONCURRENCY = int(os.getenv("MAX_LOCAL_CONCURRENCY", "2"))
PER_TENANT_MAX_CONCURRENCY = int(os.getenv("PER_TENANT_MAX_CONCURRENCY", "1"))

CLOUD_PROVIDER_URLS = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "anthropic": "https://api.anthropic.com/v1",
}


class PriorityGate:
    """Two-lane async semaphore: priority=0 (high/interactive) wakes before priority=1 (low/cron)."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._active = 0
        self._high_waiters: list[asyncio.Future[None]] = []
        self._low_waiters: list[asyncio.Future[None]] = []

    async def acquire(self, priority: str = "high") -> None:
        if self._active < self._limit:
            self._active += 1
            return
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        if priority == "low":
            self._low_waiters.append(fut)
        else:
            self._high_waiters.append(fut)
        await fut

    def release(self) -> None:
        while self._high_waiters:
            fut = self._high_waiters.pop(0)
            if not fut.done():
                fut.set_result(None)
                return
        while self._low_waiters:
            fut = self._low_waiters.pop(0)
            if not fut.done():
                fut.set_result(None)
                return
        self._active = max(0, self._active - 1)


global_gate = PriorityGate(MAX_LOCAL_CONCURRENCY)
tenant_semaphores: dict[str, asyncio.Semaphore] = defaultdict(
    lambda: asyncio.Semaphore(PER_TENANT_MAX_CONCURRENCY)
)
http_client: httpx.AsyncClient | None = None


def verify_tenant_token(authorization: str | None, secret: str = ROUTER_HMAC_SECRET) -> str:
    """Verify 'Bearer <slug>.<hmac>' and return the authenticated tenant slug."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    raw = authorization.removeprefix("Bearer ").strip()
    if "." not in raw:
        raise HTTPException(status_code=401, detail="Malformed tenant token")
    slug, provided_sig = raw.split(".", 1)
    if not slug or not secret:
        raise HTTPException(status_code=401, detail="Invalid tenant token or router secret unset")
    expected_sig = hmac.new(secret.encode(), slug.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise HTTPException(status_code=403, detail="Invalid tenant signature")
    return slug


@asynccontextmanager
async def lifespan(_: FastAPI):
    global http_client
    http_client = httpx.AsyncClient(timeout=httpx.Timeout(180.0, connect=15.0))
    yield
    await http_client.aclose()


app = FastAPI(title="Concierge LLM Router", lifespan=lifespan)


@app.get("/healthz")
async def healthz() -> dict[str, object]:
    return {
        "status": "ok",
        "upstream_provider": UPSTREAM_PROVIDER,
        "openai_configured": bool(OPENAI_API_KEY),
        "local_llm_base_url": LOCAL_LLM_BASE_URL,
    }


async def _forward_request(
    upstream_url: str,
    payload: dict,
    headers: dict[str, str],
    is_stream: bool,
    on_done=None,
):
    assert http_client is not None
    if is_stream:
        req = http_client.build_request("POST", upstream_url, json=payload, headers=headers)
        upstream_resp = await http_client.send(req, stream=True)

        async def _stream():
            try:
                async for chunk in upstream_resp.aiter_bytes():
                    yield chunk
            finally:
                await upstream_resp.aclose()
                if on_done:
                    on_done()

        return StreamingResponse(
            _stream(),
            status_code=upstream_resp.status_code,
            media_type=upstream_resp.headers.get("content-type", "text/event-stream"),
        )

    try:
        resp = await http_client.post(upstream_url, json=payload, headers=headers)
        return JSONResponse(status_code=resp.status_code, content=resp.json())
    finally:
        if on_done:
            on_done()


async def _proxy_openai(
    path: str,
    request: Request,
    tenant_slug: str,
    priority: str,
    cloud_provider: str | None,
    cloud_api_key: str | None,
):
    payload = await request.json()
    is_stream = bool(payload.get("stream", False))

    # 1. Per-tenant explicit cloud override headers
    if cloud_provider and cloud_api_key and cloud_provider in CLOUD_PROVIDER_URLS:
        upstream_url = f"{CLOUD_PROVIDER_URLS[cloud_provider]}{path}"
        headers = {"Authorization": f"Bearer {cloud_api_key}", "Content-Type": "application/json"}
        return await _forward_request(upstream_url, payload, headers, is_stream)

    # 2. Platform-wide OpenAI upstream (default when UPSTREAM_PROVIDER=openai and OPENAI_API_KEY is set)
    if UPSTREAM_PROVIDER == "openai" and OPENAI_API_KEY:
        if path == "/chat/completions" and payload.get("tools") and "luna" in str(payload.get("model", "")).lower():
            payload["reasoning_effort"] = "none"
        upstream_url = f"{OPENAI_BASE_URL}{path}"
        headers = {"Authorization": f"Bearer {OPENAI_API_KEY}", "Content-Type": "application/json"}
        return await _forward_request(upstream_url, payload, headers, is_stream)

    # 3. Local llama-server fallback with priority queueing & per-tenant semaphore
    base_url = LOCAL_EMBEDDING_BASE_URL if path.startswith("/embeddings") else LOCAL_LLM_BASE_URL
    upstream_url = f"{base_url}{path}"
    tenant_sem = tenant_semaphores[tenant_slug]

    await tenant_sem.acquire()
    await global_gate.acquire(priority=priority)
    released = False

    def _release():
        nonlocal released
        if not released:
            released = True
            global_gate.release()
            tenant_sem.release()

    try:
        return await _forward_request(upstream_url, payload, {"Content-Type": "application/json"}, is_stream, on_done=_release)
    except Exception:
        _release()
        raise


@app.get("/v1/models")
async def list_models(authorization: str | None = Header(default=None)):
    verify_tenant_token(authorization)
    assert http_client is not None
    if UPSTREAM_PROVIDER == "openai" and OPENAI_API_KEY:
        resp = await http_client.get(
            f"{OPENAI_BASE_URL}/models",
            headers={"Authorization": f"Bearer {OPENAI_API_KEY}"},
        )
        return JSONResponse(status_code=resp.status_code, content=resp.json())
    resp = await http_client.get(f"{LOCAL_LLM_BASE_URL}/models")
    return JSONResponse(status_code=resp.status_code, content=resp.json())


@app.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    authorization: str | None = Header(default=None),
    x_concierge_priority: str = Header(default="high"),
    x_cloud_provider: str | None = Header(default=None),
    x_cloud_api_key: str | None = Header(default=None),
):
    slug = verify_tenant_token(authorization)
    return await _proxy_openai(
        "/chat/completions", request, slug, x_concierge_priority.lower(), x_cloud_provider, x_cloud_api_key
    )


@app.post("/v1/responses")
async def responses_api(
    request: Request,
    authorization: str | None = Header(default=None),
    x_concierge_priority: str = Header(default="high"),
    x_cloud_provider: str | None = Header(default=None),
    x_cloud_api_key: str | None = Header(default=None),
):
    slug = verify_tenant_token(authorization)
    return await _proxy_openai(
        "/responses", request, slug, x_concierge_priority.lower(), x_cloud_provider, x_cloud_api_key
    )


@app.post("/v1/embeddings")
async def embeddings(
    request: Request,
    authorization: str | None = Header(default=None),
    x_cloud_provider: str | None = Header(default=None),
    x_cloud_api_key: str | None = Header(default=None),
):
    slug = verify_tenant_token(authorization)
    return await _proxy_openai(
        "/embeddings", request, slug, "low", x_cloud_provider, x_cloud_api_key
    )
