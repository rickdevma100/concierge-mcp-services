"""Cryptographic primitives for per-tenant OAuth encryption, OAuth state signing, and Approval Gate integrity."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from cryptography.fernet import Fernet


def canonical_payload_hash(tool_name: str, payload: dict[str, Any]) -> str:
    """Deterministic SHA-256 digest binding tool_name and exact arguments so payload cannot be mutated post-approval."""
    canonical = json.dumps({"tool": tool_name, "payload": payload}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_approval_action(approval_id: str, action: str, secret: str) -> str:
    msg = f"{approval_id}:{action}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]


def verify_approval_action(approval_id: str, action: str, signature: str, secret: str) -> bool:
    expected = sign_approval_action(approval_id, action, secret)
    return hmac.compare_digest(expected, signature)


def build_signed_oauth_state(tenant_slug: str, secret: str, ttl_seconds: int = 600) -> tuple[str, str]:
    """Create '<base64url(json)>.<hmac_sha256>' state token for the stateless OAuth relay."""
    nonce = secrets.token_urlsafe(16)
    payload = {
        "tenant_slug": tenant_slug,
        "nonce": nonce,
        "exp": int(time.time()) + ttl_seconds,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), encoded.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{encoded}.{sig}", nonce


def encrypt_secret(plaintext: str, fernet_key: str) -> str:
    return Fernet(fernet_key.encode("utf-8")).encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str, fernet_key: str) -> str:
    return Fernet(fernet_key.encode("utf-8")).decrypt(ciphertext.encode("utf-8")).decode("utf-8")
