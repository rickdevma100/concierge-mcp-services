"""Human-in-the-Loop Approval Gate for mutating external actions.

Mutating tools (gmail_send_email, calendar_create_event, calendar_delete_event, and V2
shopping_place_order / ha_call_sensitive_service) NEVER execute directly from an LLM tool call.
Instead they enqueue an immutable, SHA-256-hashed ApprovalRequest, push Telegram inline
[Approve] / [Reject] buttons to the authenticated tenant, and execute the exact stored payload
only upon verified user confirmation.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

import httpx

from .crypto import canonical_payload_hash, sign_approval_action, verify_approval_action

ExecutorFn = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass
class ApprovalRecord:
    id: str
    tool_name: str
    summary: str
    payload: dict[str, Any]
    payload_sha256: str
    status: str
    expires_at: datetime
    decided_at: datetime | None = None
    decided_by: str | None = None
    decided_via: str | None = None
    execution_result: dict[str, Any] | None = None


class ApprovalStore:
    """Abstract persistence interface (backed by tenant PostgreSQL in production, in-memory in unit tests)."""

    def create(self, record: ApprovalRecord) -> None:
        raise NotImplementedError

    def get(self, approval_id: str) -> ApprovalRecord | None:
        raise NotImplementedError

    def update(self, record: ApprovalRecord) -> None:
        raise NotImplementedError


class InMemoryApprovalStore(ApprovalStore):
    def __init__(self) -> None:
        self._records: dict[str, ApprovalRecord] = {}

    def create(self, record: ApprovalRecord) -> None:
        self._records[record.id] = record

    def get(self, approval_id: str) -> ApprovalRecord | None:
        return self._records.get(approval_id)

    def update(self, record: ApprovalRecord) -> None:
        self._records[record.id] = record


class ApprovalGate:
    def __init__(
        self,
        store: ApprovalStore,
        hmac_secret: str,
        telegram_bot_token: str = "",
        telegram_allowed_user_id: str = "",
        ttl_minutes: int = 15,
    ) -> None:
        self.store = store
        self.hmac_secret = hmac_secret
        self.telegram_bot_token = telegram_bot_token
        self.telegram_allowed_user_id = telegram_allowed_user_id
        self.ttl_minutes = ttl_minutes
        self._executors: dict[str, ExecutorFn] = {}

    def register_executor(self, tool_name: str, fn: ExecutorFn) -> None:
        self._executors[tool_name] = fn

    async def request_approval(
        self,
        tool_name: str,
        summary: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        approval_id = str(uuid.uuid4())
        digest = canonical_payload_hash(tool_name, payload)
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=self.ttl_minutes)
        record = ApprovalRecord(
            id=approval_id,
            tool_name=tool_name,
            summary=summary,
            payload=payload,
            payload_sha256=digest,
            status="PENDING",
            expires_at=expires_at,
        )
        self.store.create(record)

        approve_sig = sign_approval_action(approval_id, "approve", self.hmac_secret)
        reject_sig = sign_approval_action(approval_id, "reject", self.hmac_secret)
        await self._send_telegram_prompt(record, approve_sig, reject_sig)

        return {
            "status": "PENDING_APPROVAL",
            "approval_id": approval_id,
            "summary": summary,
            "expires_at": expires_at.isoformat(),
            "message": (
                "Action paused for client confirmation. An Approve/Reject button has been sent "
                "to the client's Telegram chat and Web UI."
            ),
        }

    async def _send_telegram_prompt(
        self, record: ApprovalRecord, approve_sig: str, reject_sig: str
    ) -> None:
        if not self.telegram_bot_token or not self.telegram_allowed_user_id:
            return
        url = f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
        body = {
            "chat_id": self.telegram_allowed_user_id,
            "text": (
                f"Approval Required\n\n"
                f"Action: {record.tool_name}\n"
                f"Summary: {record.summary}\n"
                f"ID: {record.id[:8]}"
            ),
            "reply_markup": {
                "inline_keyboard": [
                    [
                        {"text": "Approve", "callback_data": f"ap:{record.id}:approve:{approve_sig}"},
                        {"text": "Reject", "callback_data": f"ap:{record.id}:reject:{reject_sig}"},
                    ]
                ]
            },
        }
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                await client.post(url, json=body)
        except Exception:
            # Approval remains actionable in Web UI even if Telegram delivery is transiently unavailable.
            pass

    async def decide(
        self,
        approval_id: str,
        action: str,
        signature: str,
        actor_id: str,
        channel: str = "telegram",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if action not in {"approve", "reject"}:
            raise ValueError("Invalid approval action")
        if not verify_approval_action(approval_id, action, signature, self.hmac_secret):
            raise PermissionError("Invalid approval signature")
        if channel == "telegram" and self.telegram_allowed_user_id:
            if str(actor_id) != str(self.telegram_allowed_user_id):
                raise PermissionError("Unauthorized Telegram user")

        record = self.store.get(approval_id)
        if record is None:
            raise KeyError("Approval request not found")
        if record.status != "PENDING":
            raise RuntimeError(f"Approval already finalized with status={record.status}")

        current_time = datetime.now(timezone.utc) if now is None else now
        if current_time > record.expires_at:
            record.status = "EXPIRED"
            record.decided_at = current_time
            self.store.update(record)
            raise RuntimeError("Approval request has expired")

        # Verify stored payload integrity before execution
        recomputed = canonical_payload_hash(record.tool_name, record.payload)
        if recomputed != record.payload_sha256:
            record.status = "TAMPERED"
            self.store.update(record)
            raise PermissionError("Payload integrity check failed")

        record.decided_at = current_time
        record.decided_by = str(actor_id)
        record.decided_via = channel

        if action == "reject":
            record.status = "REJECTED"
            self.store.update(record)
            return {"approval_id": approval_id, "status": "REJECTED"}

        executor = self._executors.get(record.tool_name)
        if executor is None:
            raise RuntimeError(f"No executor registered for {record.tool_name}")

        result = await executor(record.payload)
        record.status = "EXECUTED"
        record.execution_result = result
        self.store.update(record)
        return {"approval_id": approval_id, "status": "EXECUTED", "result": result}
