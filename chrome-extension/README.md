# Hermes Concierge — Chrome Browsing History Sync Extension

Zero-build Manifest V3 Chrome extension that periodically syncs privacy-sanitized Chrome browsing history to your isolated Hermes Concierge tenant silo.

## Install (Load Unpacked)

1. Open Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select this directory (`concierge-mcp-services/chrome-extension/`).
4. Click the extension icon → **Settings**.
5. Enter:
   - **Tenant Base URL**: e.g., `https://unmolded-runway-shelve.ngrok-free.dev` (or `https://<tenant>.<baseDomain>`)
   - **Browsing Ingest Token**: value of `BROWSING_INGEST_TOKEN` from OpenBao (`secret/concierge/<slug>/runtime`)
   - **Device / Profile Label**: e.g., `MacBook Personal`
6. Click **Save Settings & Grant Origin Access**, then **Test Connection**.
7. Open the extension popup and optionally click **Backfill 7d / 14d / 30d** for your initial history import.

## Privacy Guarantees

- Extension is disallowed in Incognito (`"incognito": "not_allowed"`).
- Non-`http(s)` schemes (`chrome://`, `file://`), `localhost`, RFC1918/LAN IPs, `.local` hosts, and denylisted domains are dropped **in Chrome before leaving your browser** (and re-enforced on `mcp-suite`).
- URL fragments, credentials, and query parameters (tokens, OAuth codes, `utm_*`) are stripped except a tiny safe search/video allowlist (`q`, `query`, `search_query`, `v`, `t`, `p`, `page`, `s`, `k`, `term`, `tab`).
