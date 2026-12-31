"""Productivity Concierge MCP tools: Gmail (read + direct draft only, NO send/delete) & Google Calendar (read + approval-gated writes).

Security contract:
- Gmail NEVER exposes send, delete, trash, or modify tools. Only read + create_draft exist.
- Google Calendar reads execute directly; create/update/delete strictly pause at ApprovalGate.
"""

from __future__ import annotations

import asyncio
import base64
import os
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import TYPE_CHECKING, Any

import httpx

from ..approval_gate import ApprovalGate
from ..crypto import decrypt_secret, encrypt_secret

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine

GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
CALENDAR_API_BASE = "https://www.googleapis.com/calendar/v3/calendars/primary"

TOOLS_SCHEMA = [
    {
        "name": "gmail_list_recent",
        "description": (
            "Read-only: list recent emails (id, from, subject, date, snippet, label_ids) from the client's "
            "connected Gmail account. Supports up to 200 messages per call plus page_token pagination."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": "is:unread"},
                "max_results": {
                    "type": "integer",
                    "default": 25,
                    "description": "Messages to return per call (1-200; use 100-200 for weekly reports)",
                },
                "page_token": {
                    "type": "string",
                    "description": "Optional next_page_token from a previous call to fetch additional pages",
                },
            },
        },
    },
    {
        "name": "gmail_get_message",
        "description": "Read-only: fetch the headers and plain-text body of a specific Gmail message by ID.",
        "inputSchema": {
            "type": "object",
            "required": ["message_id"],
            "properties": {"message_id": {"type": "string"}},
        },
    },
    {
        "name": "gmail_create_draft",
        "description": "Save a reply/new email directly into the client's Gmail Drafts folder (NEVER sends the email).",
        "inputSchema": {
            "type": "object",
            "required": ["to", "subject", "body"],
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "thread_id": {"type": "string", "description": "Optional Gmail threadId to attach draft as a reply"},
            },
        },
    },
    {
        "name": "calendar_list_events",
        "description": "Read-only: list upcoming Google Calendar events for meeting briefs and daily planning.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "days_ahead": {"type": "integer", "default": 7},
                "max_results": {"type": "integer", "default": 15},
            },
        },
    },
    {
        "name": "calendar_create_event",
        "description": "Queue a Google Calendar event creation for explicit client approval before writing.",
        "inputSchema": {
            "type": "object",
            "required": ["title", "start_iso", "end_iso"],
            "properties": {
                "title": {"type": "string"},
                "start_iso": {"type": "string", "description": "RFC3339 timestamp, e.g. 2026-12-28T15:00:00+05:30"},
                "end_iso": {"type": "string", "description": "RFC3339 timestamp, e.g. 2026-12-28T15:30:00+05:30"},
                "description": {"type": "string", "default": ""},
                "attendees": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "calendar_update_event",
        "description": "Queue a Google Calendar event update for explicit client approval.",
        "inputSchema": {
            "type": "object",
            "required": ["event_id"],
            "properties": {
                "event_id": {"type": "string"},
                "title": {"type": "string"},
                "start_iso": {"type": "string"},
                "end_iso": {"type": "string"},
                "description": {"type": "string"},
            },
        },
    },
    {
        "name": "calendar_delete_event",
        "description": "Queue a Google Calendar event deletion for explicit client approval.",
        "inputSchema": {
            "type": "object",
            "required": ["event_id"],
            "properties": {
                "event_id": {"type": "string"},
                "summary": {"type": "string", "default": ""},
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


async def _get_google_access_token(engine: Engine) -> str | None:
    """Load encrypted Google OAuth credentials from tenant Postgres, refreshing automatically if expired."""
    from sqlalchemy import text

    fernet_key = os.getenv("OAUTH_DB_ENCRYPTION_KEY", "")
    client_id = os.getenv("GOOGLE_OAUTH_CLIENT_ID", "")
    client_secret = os.getenv("GOOGLE_OAUTH_CLIENT_SECRET", "")

    with engine.connect() as conn:
        row = conn.execute(
            text("""
                SELECT encrypted_access_token, encrypted_refresh_token, expires_at
                FROM oauth_credentials
                WHERE provider = 'google'
            """)
        ).mappings().first()

    if not row or not fernet_key:
        return None

    access_token = decrypt_secret(row["encrypted_access_token"], fernet_key)
    refresh_token = decrypt_secret(row["encrypted_refresh_token"], fernet_key) if row["encrypted_refresh_token"] else ""
    expires_at = row["expires_at"]
    now = datetime.now(timezone.utc)

    needs_refresh = expires_at is None or (
        (expires_at.replace(tzinfo=timezone.utc) if expires_at.tzinfo is None else expires_at)
        <= now + timedelta(seconds=60)
    )
    if not needs_refresh:
        return access_token

    if not refresh_token or not client_id or not client_secret:
        return access_token

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            GOOGLE_TOKEN_URL,
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
        )
        resp.raise_for_status()
        refreshed = resp.json()

    new_access = refreshed["access_token"]
    new_expires = now + timedelta(seconds=int(refreshed.get("expires_in", 3500)))
    with engine.begin() as conn:
        conn.execute(
            text("""
                UPDATE oauth_credentials
                SET encrypted_access_token = :enc_access,
                    expires_at = :expires_at,
                    updated_at = NOW()
                WHERE provider = 'google'
            """),
            {"enc_access": encrypt_secret(new_access, fernet_key), "expires_at": new_expires},
        )
    return new_access


def _extract_plain_body(payload: dict[str, Any]) -> str:
    """Recursively extract text/plain body from a Gmail API message payload."""
    mime = payload.get("mimeType", "")
    body_data = (payload.get("body") or {}).get("data")
    if mime == "text/plain" and body_data:
        padded = body_data + "=" * (-len(body_data) % 4)
        return base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
    for part in payload.get("parts") or []:
        text_body = _extract_plain_body(part)
        if text_body:
            return text_body
    if body_data:
        padded = body_data + "=" * (-len(body_data) % 4)
        return base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
    return ""


def register_productivity_executors(gate: ApprovalGate, engine: Engine) -> None:
    async def _exec_create_event(payload: dict[str, Any]) -> dict[str, Any]:
        token = await _get_google_access_token(engine)
        if not token:
            raise RuntimeError("Google account not connected.")
        body: dict[str, Any] = {
            "summary": payload["title"],
            "description": payload.get("description", ""),
            "start": {"dateTime": payload["start_iso"]},
            "end": {"dateTime": payload["end_iso"]},
        }
        if payload.get("attendees"):
            body["attendees"] = [{"email": email} for email in payload["attendees"]]
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"{CALENDAR_API_BASE}/events",
                headers={"Authorization": f"Bearer {token}"},
                json=body,
            )
            resp.raise_for_status()
            created = resp.json()
        return {"created": True, "event_id": created.get("id"), "html_link": created.get("htmlLink")}

    async def _exec_update_event(payload: dict[str, Any]) -> dict[str, Any]:
        token = await _get_google_access_token(engine)
        if not token:
            raise RuntimeError("Google account not connected.")
        patch: dict[str, Any] = {}
        if payload.get("title"):
            patch["summary"] = payload["title"]
        if payload.get("description") is not None:
            patch["description"] = payload["description"]
        if payload.get("start_iso"):
            patch["start"] = {"dateTime": payload["start_iso"]}
        if payload.get("end_iso"):
            patch["end"] = {"dateTime": payload["end_iso"]}
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.patch(
                f"{CALENDAR_API_BASE}/events/{payload['event_id']}",
                headers={"Authorization": f"Bearer {token}"},
                json=patch,
            )
            resp.raise_for_status()
            updated = resp.json()
        return {"updated": True, "event_id": updated.get("id"), "html_link": updated.get("htmlLink")}

    async def _exec_delete_event(payload: dict[str, Any]) -> dict[str, Any]:
        token = await _get_google_access_token(engine)
        if not token:
            raise RuntimeError("Google account not connected.")
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.delete(
                f"{CALENDAR_API_BASE}/events/{payload['event_id']}",
                headers={"Authorization": f"Bearer {token}"},
            )
            resp.raise_for_status()
        return {"deleted": True, "event_id": payload["event_id"]}

    gate.register_executor("calendar_create_event", _exec_create_event)
    gate.register_executor("calendar_update_event", _exec_update_event)
    gate.register_executor("calendar_delete_event", _exec_delete_event)


async def handle_productivity_tool(
    name: str, args: dict[str, Any], engine: Engine, gate: ApprovalGate
) -> dict[str, Any]:
    from sqlalchemy import text

    # Calendar mutating actions strictly pause at ApprovalGate
    if name == "calendar_create_event":
        summary = f"Create calendar event '{args['title']}' ({args['start_iso']} -> {args['end_iso']})"
        return await gate.request_approval("calendar_create_event", summary, args)

    if name == "calendar_update_event":
        summary = f"Update calendar event {args['event_id']} ({args.get('title', 'details updated')})"
        return await gate.request_approval("calendar_update_event", summary, args)

    if name == "calendar_delete_event":
        summary = f"Delete calendar event {args['event_id']} {args.get('summary', '')}".strip()
        return await gate.request_approval("calendar_delete_event", summary, args)

    # Local reminders in tenant Postgres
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

    # Google API-backed tools (Gmail read + direct draft only; Calendar read)
    token = await _get_google_access_token(engine)
    if not token:
        return {
            "connected": False,
            "message": "Google account not connected yet. Direct the client to /connect/google on their silo URL.",
        }
    headers = {"Authorization": f"Bearer {token}"}

    if name == "gmail_list_recent":
        query = args.get("query", "is:unread")
        max_results = min(max(1, int(args.get("max_results", 25))), 200)
        page_token = (args.get("page_token") or "").strip()
        list_params: dict[str, Any] = {"q": query, "maxResults": max_results}
        if page_token:
            list_params["pageToken"] = page_token

        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(
                f"{GMAIL_API_BASE}/messages",
                headers=headers,
                params=list_params,
            )
            resp.raise_for_status()
            list_data = resp.json()
            msg_refs = list_data.get("messages") or []
            next_page_token = list_data.get("nextPageToken")
            result_size_estimate = int(list_data.get("resultSizeEstimate", len(msg_refs)))

            sem = asyncio.Semaphore(15)

            async def _fetch_meta(ref: dict[str, Any]) -> dict[str, Any]:
                async with sem:
                    m_resp = await client.get(
                        f"{GMAIL_API_BASE}/messages/{ref['id']}",
                        headers=headers,
                        params={"format": "metadata", "metadataHeaders": ["From", "Subject", "Date"]},
                    )
                    m_resp.raise_for_status()
                    m = m_resp.json()
                    hdrs = {h["name"]: h["value"] for h in (m.get("payload") or {}).get("headers") or []}
                    return {
                        "id": m["id"],
                        "thread_id": m.get("threadId"),
                        "from": hdrs.get("From", ""),
                        "subject": hdrs.get("Subject", ""),
                        "date": hdrs.get("Date", ""),
                        "snippet": m.get("snippet", ""),
                        "label_ids": m.get("labelIds") or [],
                    }

            messages = list(await asyncio.gather(*(_fetch_meta(ref) for ref in msg_refs)))
        return {
            "connected": True,
            "query": query,
            "count": len(messages),
            "result_size_estimate": result_size_estimate,
            "next_page_token": next_page_token,
            "messages": messages,
        }

    if name == "gmail_get_message":
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(
                f"{GMAIL_API_BASE}/messages/{args['message_id']}",
                headers=headers,
                params={"format": "full"},
            )
            resp.raise_for_status()
            m = resp.json()
        hdrs = {h["name"]: h["value"] for h in (m.get("payload") or {}).get("headers") or []}
        body = _extract_plain_body(m.get("payload") or {})[:4000]
        return {
            "id": m["id"],
            "thread_id": m.get("threadId"),
            "from": hdrs.get("From", ""),
            "to": hdrs.get("To", ""),
            "subject": hdrs.get("Subject", ""),
            "date": hdrs.get("Date", ""),
            "body": body,
        }

    if name == "gmail_create_draft":
        msg = EmailMessage()
        msg["To"] = args["to"]
        msg["Subject"] = args["subject"]
        msg.set_content(args["body"])
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("utf-8")
        draft_body: dict[str, Any] = {"message": {"raw": raw}}
        if args.get("thread_id"):
            draft_body["message"]["threadId"] = args["thread_id"]
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(f"{GMAIL_API_BASE}/drafts", headers=headers, json=draft_body)
            resp.raise_for_status()
            created = resp.json()
        return {
            "draft_id": created.get("id"),
            "to": args["to"],
            "subject": args["subject"],
            "status": "SAVED_IN_DRAFTS",
            "note": "Saved to Gmail Drafts only. Review and click Send manually in Gmail.",
        }

    if name == "calendar_list_events":
        days_ahead = min(int(args.get("days_ahead", 7)), 60)
        max_results = min(int(args.get("max_results", 15)), 50)
        now = datetime.now(timezone.utc)
        time_min = now.isoformat()
        time_max = (now + timedelta(days=days_ahead)).isoformat()
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(
                f"{CALENDAR_API_BASE}/events",
                headers=headers,
                params={
                    "timeMin": time_min,
                    "timeMax": time_max,
                    "singleEvents": "true",
                    "orderBy": "startTime",
                    "maxResults": max_results,
                },
            )
            resp.raise_for_status()
            items = resp.json().get("items") or []
        events = [
            {
                "event_id": ev.get("id"),
                "title": ev.get("summary", "(No title)"),
                "start": (ev.get("start") or {}).get("dateTime") or (ev.get("start") or {}).get("date"),
                "end": (ev.get("end") or {}).get("dateTime") or (ev.get("end") or {}).get("date"),
                "attendees": [a.get("email") for a in ev.get("attendees") or [] if a.get("email")],
                "location": ev.get("location", ""),
            }
            for ev in items
        ]
        return {"connected": True, "events": events}

    raise KeyError(f"Unknown productivity tool: {name}")
