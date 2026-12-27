"""PostgreSQL data access layer and Postgres-backed ApprovalStore."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from .approval_gate import ApprovalRecord, ApprovalStore


def get_database_url() -> str:
    if os.getenv("DATABASE_URL"):
        url = os.environ["DATABASE_URL"]
        return url.replace("postgresql://", "postgresql+psycopg://", 1) if url.startswith("postgresql://") else url
    host = os.getenv("POSTGRES_HOST", "localhost")
    port = os.getenv("POSTGRES_PORT", "5432")
    db = os.getenv("POSTGRES_DB", "concierge")
    user = os.getenv("POSTGRES_USER", "concierge")
    pw = os.getenv("POSTGRES_PASSWORD", "changeme")
    return f"postgresql+psycopg://{user}:{pw}@{host}:{port}/{db}"


def create_db_engine() -> Engine:
    return create_engine(get_database_url(), pool_pre_ping=True, pool_size=5, max_overflow=5)


class PostgresApprovalStore(ApprovalStore):
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def create(self, record: ApprovalRecord) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                text("""
                    INSERT INTO approval_requests
                        (id, tool_name, summary, payload_json, payload_sha256, status, expires_at)
                    VALUES
                        (:id, :tool_name, :summary, CAST(:payload_json AS JSONB), :payload_sha256, :status, :expires_at)
                """),
                {
                    "id": record.id,
                    "tool_name": record.tool_name,
                    "summary": record.summary,
                    "payload_json": json.dumps(record.payload),
                    "payload_sha256": record.payload_sha256,
                    "status": record.status,
                    "expires_at": record.expires_at,
                },
            )

    def get(self, approval_id: str) -> ApprovalRecord | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                text("""
                    SELECT id::text, tool_name, summary, payload_json, payload_sha256,
                           status, expires_at, decided_at, decided_by, decided_via, execution_result
                    FROM approval_requests
                    WHERE id = CAST(:id AS UUID)
                """),
                {"id": approval_id},
            ).mappings().first()
        if not row:
            return None
        expires_at = row["expires_at"]
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        return ApprovalRecord(
            id=row["id"],
            tool_name=row["tool_name"],
            summary=row["summary"],
            payload=dict(row["payload_json"]),
            payload_sha256=row["payload_sha256"],
            status=row["status"],
            expires_at=expires_at,
            decided_at=row["decided_at"],
            decided_by=row["decided_by"],
            decided_via=row["decided_via"],
            execution_result=row["execution_result"],
        )

    def update(self, record: ApprovalRecord) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                text("""
                    UPDATE approval_requests
                    SET status = :status,
                        decided_at = :decided_at,
                        decided_by = :decided_by,
                        decided_via = :decided_via,
                        execution_result = CAST(:execution_result AS JSONB)
                    WHERE id = CAST(:id AS UUID)
                """),
                {
                    "id": record.id,
                    "status": record.status,
                    "decided_at": record.decided_at or datetime.now(timezone.utc),
                    "decided_by": record.decided_by,
                    "decided_via": record.decided_via,
                    "execution_result": json.dumps(record.execution_result) if record.execution_result else None,
                },
            )
