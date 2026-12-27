"""Unit tests for security-critical multi-tenant concierge logic (zero external cluster required)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tenant"))

from app.approval_gate import ApprovalGate, InMemoryApprovalStore  # noqa: E402
from app.crypto import build_signed_oauth_state, sign_approval_action  # noqa: E402
from app.modules.finance import evaluate_budget_status  # noqa: E402


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestConciergeSecurityAndCore(unittest.TestCase):
    def test_oauth_relay_state_roundtrip_and_tamper_rejection(self) -> None:
        oauth_relay = _load_module("oauth_relay_app", ROOT / "platform" / "oauth-relay" / "app.py")
        secret = "super-secret-relay-key"
        state, nonce = build_signed_oauth_state("alice", secret, ttl_seconds=300)

        decoded = oauth_relay.verify_and_decode_state(state, secret=secret)
        self.assertEqual(decoded["tenant_slug"], "alice")
        self.assertEqual(decoded["nonce"], nonce)

        # Tampered signature must fail
        tampered = state[:-4] + "0000"
        with self.assertRaises(Exception):
            oauth_relay.verify_and_decode_state(tampered, secret=secret)

        # Open-redirect slug attack (e.g., evil.com#alice) must fail even if validly signed
        evil_state, _ = build_signed_oauth_state("evil.com/phish", secret, ttl_seconds=300)
        with self.assertRaises(Exception):
            oauth_relay.verify_and_decode_state(evil_state, secret=secret)

    def test_llm_router_hmac_token_validation(self) -> None:
        llm_router = _load_module("llm_router_app", ROOT / "platform" / "llm-router" / "app.py")
        secret = "router-hmac-secret"
        sig = hmac.new(secret.encode(), b"demo-alice", hashlib.sha256).hexdigest()

        slug = llm_router.verify_tenant_token(f"Bearer demo-alice.{sig}", secret=secret)
        self.assertEqual(slug, "demo-alice")

        with self.assertRaises(Exception):
            llm_router.verify_tenant_token(f"Bearer demo-bob.{sig}", secret=secret)

    def test_approval_gate_enforces_hash_user_and_single_use(self) -> None:
        async def run() -> None:
            store = InMemoryApprovalStore()
            gate = ApprovalGate(
                store=store,
                hmac_secret="tenant-hmac",
                telegram_allowed_user_id="123456789",
            )
            executed: list[dict] = []

            async def fake_send(payload: dict) -> dict:
                executed.append(payload)
                return {"sent": True}

            gate.register_executor("gmail_send_email", fake_send)

            pending = await gate.request_approval(
                "gmail_send_email",
                "Send email to Raj",
                {"to": "raj@example.com", "subject": "Call", "body": "Confirmed."},
            )
            self.assertEqual(pending["status"], "PENDING_APPROVAL")
            self.assertEqual(len(executed), 0)

            approval_id = pending["approval_id"]
            sig = sign_approval_action(approval_id, "approve", "tenant-hmac")

            # Unauthorized Telegram user must be blocked
            with self.assertRaises(PermissionError):
                await gate.decide(approval_id, "approve", sig, actor_id="999999999", channel="telegram")

            # Authorized user executes exact payload once
            res = await gate.decide(approval_id, "approve", sig, actor_id="123456789", channel="telegram")
            self.assertEqual(res["status"], "EXECUTED")
            self.assertEqual(len(executed), 1)
            self.assertEqual(executed[0]["to"], "raj@example.com")

            # Replay must be rejected
            with self.assertRaises(RuntimeError):
                await gate.decide(approval_id, "approve", sig, actor_id="123456789", channel="telegram")

            # Payload tamper detection test
            pending2 = await gate.request_approval("gmail_send_email", "Second", {"to": "safe@example.com"})
            rec2 = store.get(pending2["approval_id"])
            assert rec2 is not None
            rec2.payload["to"] = "attacker@evil.com"
            sig2 = sign_approval_action(pending2["approval_id"], "approve", "tenant-hmac")
            with self.assertRaises(PermissionError):
                await gate.decide(pending2["approval_id"], "approve", sig2, actor_id="123456789", channel="telegram")

        asyncio.run(run())

    def test_finance_budget_thresholds(self) -> None:
        ok = evaluate_budget_status(spent_minor=50000, limit_minor=100000, alert_threshold_pct=80)
        self.assertEqual(ok["status"], "OK")
        warn = evaluate_budget_status(spent_minor=85000, limit_minor=100000, alert_threshold_pct=80)
        self.assertEqual(warn["status"], "WARNING")
        exceeded = evaluate_budget_status(spent_minor=120000, limit_minor=100000, alert_threshold_pct=80)
        self.assertEqual(exceeded["status"], "EXCEEDED")


if __name__ == "__main__":
    unittest.main()
