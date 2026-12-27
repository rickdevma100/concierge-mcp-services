"""Stateless Google OAuth Callback Relay for wildcard tenant subdomains.

Google Cloud Console does not allow wildcard redirect URIs (https://*.concierge.example.com).
This tiny zero-token service sits at https://auth.<BASE_DOMAIN>/google/callback,
validates the HMAC-signed OAuth `state` parameter, prevents open redirects via strict
DNS-1123 tenant slug validation, and redirects the browser (302) directly to the tenant's
isolated silo where the authorization code is exchanged and encrypted in tenant Postgres.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import RedirectResponse

BASE_DOMAIN = os.getenv("BASE_DOMAIN", "concierge.example.com")
OAUTH_RELAY_HMAC_SECRET = os.getenv("OAUTH_RELAY_HMAC_SECRET", "")
SLUG_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$")

app = FastAPI(title="Concierge Stateless OAuth Relay")


def verify_and_decode_state(
    state: str,
    secret: str = OAUTH_RELAY_HMAC_SECRET,
    now: int | None = None,
) -> dict[str, object]:
    """Verify '<base64url(json)>.<hmac_sha256>' state token and return payload."""
    if "." not in state:
        raise HTTPException(status_code=400, detail="Malformed state parameter")
    encoded_payload, provided_sig = state.split(".", 1)
    if not secret:
        raise HTTPException(status_code=500, detail="Relay HMAC secret not configured")

    expected_sig = hmac.new(secret.encode(), encoded_payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise HTTPException(status_code=403, detail="Invalid state signature")

    padding = "=" * (-len(encoded_payload) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded_payload + padding).decode())
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Corrupt state payload") from exc

    tenant_slug = str(payload.get("tenant_slug", ""))
    if not SLUG_PATTERN.match(tenant_slug):
        raise HTTPException(status_code=400, detail="Invalid tenant slug in state")

    exp = int(payload.get("exp", 0))
    current_time = int(time.time()) if now is None else now
    if exp <= current_time:
        raise HTTPException(status_code=400, detail="OAuth state expired")

    return payload


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok", "base_domain": BASE_DOMAIN}


@app.get("/google/callback")
async def google_callback(
    state: str = Query(...),
    code: str | None = Query(default=None),
    error: str | None = Query(default=None),
) -> RedirectResponse:
    payload = verify_and_decode_state(state)
    tenant_slug = str(payload["tenant_slug"])
    params: dict[str, str] = {"state": state}
    if code:
        params["code"] = code
    if error:
        params["error"] = error
    target_url = f"https://{tenant_slug}.{BASE_DOMAIN}/oauth/google/complete?{urlencode(params)}"
    return RedirectResponse(url=target_url, status_code=302)
