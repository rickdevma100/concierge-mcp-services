# Phase 2 Optional Concierge Modules (V2)

These modules are pre-wired into `concierge-silo/templates/v2-modules.yaml` and `hermes.yaml` behind feature flags (`modules.shopping.enabled` and `modules.homeAssistant.enabled`).

## 1. `mcp-shopping` (Zepto & Swiggy)
- Runs in a dedicated per-tenant `StatefulSet` (`mcp-shopping:8010`) with a persistent browser profile PVC (`/data/browser-profile`) for Playwright/Chromium session persistence.
- Read-only tools: `zepto_search_groceries`, `swiggy_discover_restaurants`, `compare_prices`, `prepare_shopping_cart` (saves cart into tenant Postgres `shopping_carts`).
- Mutating checkout tool: `place_order` — **MUST** delegate to `APPROVAL_GATE_URL` (`mcp-suite:8000`) so the client taps Approve in Telegram before checkout is clicked.

## 2. `mcp-homeassistant` (Home Concierge)
- Runs in a dedicated per-tenant `Deployment` (`mcp-homeassistant:8011`) connecting to the client's Home Assistant HTTPS endpoint (`HA_BASE_URL`) with their OpenBao-managed Long-Lived Access Token (`HA_ACCESS_TOKEN`).
- Enforces `HA_ALLOWED_ENTITIES` allowlist strictly in code (never trusts LLM arguments alone).
- Read tools (`ha_list_devices`, `ha_get_state`) execute directly; sensitive mutations (`lock`, `alarm_control_panel`, `cover`) delegate to `APPROVAL_GATE_URL`.
