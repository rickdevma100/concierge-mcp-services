# concierge-mcp-services

Containerized application services for the Multi-Tenant Hermes Personal Concierge platform, pushed to `ghcr.io/rickdevma100/concierge-*`.

## Images

1. **`concierge-hermes-hardened`** (`docker/hermes-hardened.Dockerfile`):
   - Built directly from `nousresearch/hermes-agent:${HERMES_TAG}` (defaults to `latest`; pin to a release tag such as `v2026.x.x` in CI for controlled tenant rollouts).
   - Runs non-root (`uid=10001`), enforces `disabled_toolsets: [terminal, code_execution, browser, file]`, and connects Hermes exclusively to namespace-local MCP servers.
2. **`concierge-llm-router`** (`platform/llm-router/`):
   - OpenAI-compatible priority queue & concurrency limiter fronting local `llama-server` with optional per-tenant cloud fallback.
3. **`concierge-oauth-relay`** (`platform/oauth-relay/`):
   - Zero-token HMAC-signed Google OAuth callback relay for wildcard tenant subdomains (`*.concierge.example.com`).
4. **`concierge-mcp-suite`** (`tenant/`):
   - Per-tenant FastAPI + MCP service hosting V1 Core 4 MCP servers (`productivity`, `finance`, `research`, `dailylife`), Alembic DB migrations (`pgvector`), and the cryptographically hashed Human-in-the-Loop Approval Gate.
