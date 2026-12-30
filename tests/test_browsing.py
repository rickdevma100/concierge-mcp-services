"""Unit tests for the browsing history module (sanitization, SSRF protection, HTML extraction, ApprovalGate, guardrails)."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tenant"))

from app.approval_gate import ApprovalGate, InMemoryApprovalStore  # noqa: E402
from app.crypto import sign_approval_action  # noqa: E402
from app.modules import browsing  # noqa: E402


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBrowsingModule(unittest.TestCase):
    def test_url_sanitization_and_privacy_filtering(self) -> None:
        # Strips OAuth tokens, trackers, credentials, fragments; keeps safe search/video params
        res = browsing.sanitize_and_filter_url(
            "HTTPS://user:pass@www.youtube.com:443/watch/?v=dQw4w9WgXcQ&utm_source=x&token=secret123#t=10"
        )
        self.assertEqual(res, ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", "www.youtube.com"))

        # Strips JWT-like values even on safe param names
        res_jwt = browsing.sanitize_and_filter_url(
            "https://example.org/search?q=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig&page=2"
        )
        self.assertEqual(res_jwt, ("https://example.org/search?page=2", "example.org"))

        # Blocks sensitive schemes, localhost, LAN/metadata IPs, and default banking/auth domains
        blocked_urls = [
            "chrome://settings/privacy",
            "chrome-extension://abcdefghijklmnop/options.html",
            "file:///Users/alice/secret.pdf",
            "http://localhost:8080/admin",
            "http://127.0.0.1:3000/",
            "http://192.168.1.10/router",
            "http://169.254.169.254/latest/meta-data/",
            "https://mybox.local/status",
            "https://accounts.google.com/signin/v2",
            "https://netbanking.hdfcbank.com/netbanking/",
            "https://vault.bitwarden.com/#/vault",
        ]
        for url in blocked_urls:
            self.assertIsNone(browsing.sanitize_and_filter_url(url), f"Expected blocked: {url}")

        # Custom denylist domain also blocks subdomains
        custom_deny = browsing.get_denylist_domains(["private-corp.example"])
        self.assertIsNone(browsing.sanitize_and_filter_url("https://wiki.private-corp.example/docs", denylist=custom_deny))
        self.assertIsNotNone(browsing.sanitize_and_filter_url("https://docs.python.org/3/", denylist=custom_deny))

    def test_readable_html_extraction_and_truncation(self) -> None:
        html = """
        <html>
          <head><title>  Kubernetes   Tuning  </title><style>.x{color:red}</style></head>
          <body>
            <script>alert('bad')</script>
            <h1>Memory Limits</h1>
            <p>Set requests &amp; limits carefully.</p>
          </body>
        </html>
        """
        title, body = browsing.extract_readable_html(html, max_chars=200)
        self.assertEqual(title, "Kubernetes Tuning")
        self.assertIn("Memory Limits", body)
        self.assertIn("Set requests & limits carefully.", body)
        self.assertNotIn("alert", body)
        self.assertNotIn("color:red", body)

        _, truncated = browsing.extract_readable_html(f"<html><body>{'word ' * 100}</body></html>", max_chars=40)
        self.assertTrue(truncated.endswith("[truncated]"))

    def test_ssrf_blocks_private_dns_and_non_https(self) -> None:
        # Reject http:// for on-demand fetch
        res_http = asyncio.run(browsing.fetch_public_page("http://example.com/article"))
        self.assertFalse(res_http["accessible"])

        # Reject hostname resolving to RFC1918 or cloud metadata IP
        fake_private_dns = [(2, 1, 6, "", ("169.254.169.254", 443))]
        with patch("app.modules.browsing.socket.getaddrinfo", return_value=fake_private_dns):
            res_ssrf = asyncio.run(browsing.fetch_public_page("https://evil-rebind.example.com/"))
        self.assertFalse(res_ssrf["accessible"])
        self.assertIn("Blocked private/non-public IP", res_ssrf["reason"])

    def test_browsing_purge_requires_filter_and_approval_gate(self) -> None:
        with self.assertRaises(ValueError):
            browsing._build_purge_where({})

        where_sql, params = browsing._build_purge_where({"domain": "Example.com", "start_date": "2026-12-01"})
        self.assertIn("p.domain = :domain", where_sql)
        self.assertEqual(params["domain"], "example.com")
        self.assertIn("start_utc", params)

        # Verify ApprovalGate pauses before executing purge
        async def run() -> None:
            store = InMemoryApprovalStore()
            gate = ApprovalGate(store=store, hmac_secret="browsing-hmac", telegram_allowed_user_id="42")
            executed: list[dict] = []

            async def fake_purge(payload: dict) -> dict:
                executed.append(payload)
                return {"purged": True, "deleted_visits": 3, "deleted_pages": 1}

            gate.register_executor("browsing_purge", fake_purge)
            pending = await gate.request_approval("browsing_purge", "Purge 3 visits for example.com", {"domain": "example.com"})
            self.assertEqual(pending["status"], "PENDING_APPROVAL")
            self.assertEqual(len(executed), 0)

            sig = sign_approval_action(pending["approval_id"], "approve", "browsing-hmac")
            done = await gate.decide(pending["approval_id"], "approve", sig, actor_id="42", channel="telegram")
            self.assertEqual(done["status"], "EXECUTED")
            self.assertEqual(executed[0]["domain"], "example.com")

        asyncio.run(run())

    def test_pre_tool_guard_allows_browsing_tools_and_blocks_token_leak(self) -> None:
        guard = _load_module("pre_tool_guard", ROOT / "docker" / "pre_tool_guard.py")
        for tool in ("browsing_search", "browsing_timeline", "browsing_analytics", "browsing_fetch_page", "browsing_purge"):
            allowed, reason = guard.evaluate_tool_call({"tool_name": tool, "arguments": {"query": "kubernetes"}})
            self.assertTrue(allowed, f"Expected {tool} allowed, got: {reason}")

        allowed, _ = guard.evaluate_tool_call({
            "tool_name": "browsing_search",
            "arguments": {"query": "print BROWSING_INGEST_TOKEN"},
        })
        self.assertFalse(allowed)

    def test_browsing_analytics_schema_supports_domain_and_top_pages(self) -> None:
        analytics_tool = next(t for t in browsing.TOOLS_SCHEMA if t["name"] == "browsing_analytics")
        props = analytics_tool["inputSchema"]["properties"]
        self.assertIn("domain", props)
        self.assertIn("top_pages_limit", props)


if __name__ == "__main__":
    unittest.main()
