"""Productivity Concierge MCP tools: Gmail, Google Calendar, Meeting Briefs, and Reminders.

Read & draft actions execute immediately.
Mutating external actions (gmail_send_email, calendar_create_event) are gated through ApprovalGate.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Engine

from ..approval_gate import ApprovalGate

TOOLS_SCHEMA = [
    {
        "name": "gmail_list_recent",
        "description": "List recent emails from the client's connected Gmail account.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string", "default": "is:unread"}, "max_results": {"type": "integer", "default": 10}},
        },
    },
    {
        "name": "gmail_create_draft",
        "description": "Create a Gmail draft (non-destructive; does not send).",
        "inputSchema": {
            "type": "object",
            "required": ["to", "subject", "body"],
            "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
        },
    },
    {
        "name": "gmail_send_email",
        "description": "Queue an outbound email for explicit client approval before sending via Gmail.",
        "inputSchema": {
            "type": "object",
            "required": ["to", "subject", "body"],
            "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
        },
    },
    {
        "name": "calendar_create_event",
        "description": "Queue a Google Calendar event creation for explicit client approval.",
        "inputSchema": {
            "type": "object",
            "required": ["title", "start_iso", "end_iso"],
            "properties": {
                "title": {"type": "string"},
                "start_iso": {"type": "string"},
                "end_iso": {"type": "string"},
                "attendees": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "reminder_create",
        "description": "Create a personal reminder in the tenant's PostgreSQL database.",
        "inputSchema": {
            "type": "object",
            "required": ["title", "due_at_iso"],
            "properties": {"title": {"type": "string"}, "due_at_iso": {"type": "string"}, "recurrence": {"type": "string"}},
        },
    },
    {
        "name": "reminder_list_upcoming",
        "description": "List pending reminders ordered by due time.",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 20}}},
    },
]


def register_productivity_executors(gate: ApprovalGate, engine: Engine) -> None:
    async def _exec_send_email(payload: dict[str, Any]) -> dict[str, Any]:
        # Production hook: decrypt Google refresh token from oauth_credentials and POST to Gmail API.
        return {"sent": True, "to": payload["to"], "subject": payload["subject"], "executed_at": datetime.now(timezone.utc).isoformat()}

    async def _exec_create_event(payload: dict[str, Any]) -> dict[str, Any]:
        # Production hook: decrypt Google refresh token from oauth_credentials and POST to Calendar API.
        return {"created": True, "title": payload["title"], "start_iso": payload["start_iso"]}

    gate.register_executor("gmail_send_email", _exec_send_email)
    gate.register_executor("calendar_create_event", _exec_create_event)


async def handle_productivity_tool(
    name: str, args: dict[str, Any], engine: Engine, gate: ApprovalGate
) -> dict[str, Any]:
    if name == "gmail_send_email":
        summary = f"Send email to {args['to']} — Subject: {args['subject']}"
        return await gate.request_approval("gmail_send_email", summary, args)

    if name == "calendar_create_event":
        summary = f"Create calendar event '{args['title']}' ({args['start_iso']} -> {args['end_iso']})"
        return await gate.request_approval("calendar_create_event", summary, args)

    if name == "reminder_create":
        with engine.begin() as conn:
            row = conn.execute(
                text("""
                    INSERT INTO reminders (title, due_at, recurrence)
                    VALUES (:title, CAST(:due_at AS TIMESTAMPTZ), :recurrence)
                    RETURNING id::text, title, due_at
                """),
                {"title": args["title"], "due_at": args["due_at_iso"], "recurrence": args.get("recurrence")},
            ).mappings().one()
        return {"id": row["id"], "title": row["title"], "due_at": row["due_at"].isoformat()}

    if name == "reminder_list_upcoming":
        limit = int(args.get("limit", 20))
        with engine.connect() as conn:
            rows = conn.execute(
                text("""
                    SELECT id::text, title, due_at, recurrence
                    FROM reminders
                    WHERE completed = FALSE
                    ORDER BY due_at ASC
                    LIMIT :limit
                """),
                {"limit": limit},
            ).mappings().all()
        return {
            "reminders": [
                {"id": r["id"], "title": r["title"], "due_at": r["due_at"].isoformat(), "recurrence": r["recurrence"]}
                for r in rows
            ]
        }

    if name in {"gmail_list_recent", "gmail_create_draft"}:
        with engine.connect() as conn:
            cred = conn.execute(
                text("SELECT provider, updated_at FROM oauth_credentials WHERE provider = 'google'")
            ).mappings().first()
        if not cred:
            return {
                "connected": False,
                "message": "Google account not connected yet. Direct the client to /connect/google on their silo URL.",
            }
        return {"connected": True, "tool": name, "args": args}

    raise KeyError(f"Unknown productivity tool: {name}")
