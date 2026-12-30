#!/usr/bin/env python3
"""Immutable Hermes pre_tool_call guardrail hook (fail_closed: true).

Reads tool call JSON from stdin and vetoes:
1. Any Gmail write/send/delete/modify/trash tool (only read + create_draft are permitted).
2. Any raw shell, terminal, filesystem, or code execution tool.
3. Suspicious prompt-injection / secret-exfiltration patterns inside tool arguments.
"""

from __future__ import annotations

import json
import re
import sys

BLOCKED_TOOL_PATTERN = re.compile(
    r"(^|[:./_-])("
    r"gmail_(send|delete|trash|modify|batch|update|label)|"
    r"send_email|delete_email|"
    r"terminal|bash|sh|shell|exec|run_command|code_exec|python_exec|"
    r"write_file|delete_file|edit_file"
    r")($|[:./_-])",
    re.IGNORECASE,
)

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"(POSTGRES_PASSWORD|REDIS_PASSWORD|OAUTH_DB_ENCRYPTION_KEY|APPROVAL_HMAC_SECRET|HERMES_DASHBOARD_TOKEN|BROWSING_INGEST_TOKEN)"),
    re.compile(r"\b(curl|wget)\s+https?://", re.IGNORECASE),
]


def evaluate_tool_call(payload: dict) -> tuple[bool, str]:
    tool_name = str(payload.get("tool_name") or payload.get("name") or payload.get("tool") or "").strip()
    args = payload.get("arguments") or payload.get("tool_input") or payload.get("input") or {}

    if not tool_name:
        return False, "Missing tool_name in pre_tool_call payload (fail-closed)."

    if BLOCKED_TOOL_PATTERN.search(tool_name):
        return False, f"Policy violation: tool '{tool_name}' is permanently blocked by tenant security policy."

    serialized_args = json.dumps(args, ensure_ascii=False)
    for pat in INJECTION_PATTERNS:
        if pat.search(serialized_args):
            return False, f"Blocked suspicious prompt-injection or secret-exfiltration pattern in arguments to '{tool_name}'."

    return True, "allowed"


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        payload = json.loads(raw) if raw else {}
    except Exception as exc:
        print(json.dumps({"action": "block", "reason": f"Invalid hook JSON payload: {exc}"}))
        return 2

    allowed, reason = evaluate_tool_call(payload)
    if not allowed:
        print(json.dumps({"action": "block", "reason": reason}))
        return 2

    print(json.dumps({"action": "allow"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
