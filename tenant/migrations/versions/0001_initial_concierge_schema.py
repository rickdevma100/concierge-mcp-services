"""Initial per-tenant concierge schema with pgvector support.

Revision ID: 0001_initial_concierge_schema
Revises:
Create Date: 2026-12-27
"""

from __future__ import annotations

from alembic import op

revision = "0001_initial_concierge_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector;")
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")

    # 1. Encrypted OAuth credentials (Gmail, Google Calendar, optional V2 providers)
    op.execute("""
        CREATE TABLE IF NOT EXISTS oauth_credentials (
            provider TEXT PRIMARY KEY,
            scopes TEXT NOT NULL,
            encrypted_access_token TEXT NOT NULL,
            encrypted_refresh_token TEXT NOT NULL,
            expires_at TIMESTAMPTZ,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
    """)

    # 2. Cryptographically hashed Human-in-the-Loop Approval Gate & Audit Log
    op.execute("""
        CREATE TABLE IF NOT EXISTS approval_requests (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            tool_name TEXT NOT NULL,
            summary TEXT NOT NULL,
            payload_json JSONB NOT NULL,
            payload_sha256 TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMPTZ NOT NULL,
            decided_at TIMESTAMPTZ,
            decided_by TEXT,
            decided_via TEXT,
            execution_result JSONB
        );
        CREATE INDEX IF NOT EXISTS idx_approval_requests_status ON approval_requests (status, expires_at);
    """)

    # 3. Finance Concierge: Expenses & Budgets
    op.execute("""
        CREATE TABLE IF NOT EXISTS expenses (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            amount_minor BIGINT NOT NULL,
            currency TEXT NOT NULL DEFAULT 'INR',
            merchant TEXT NOT NULL,
            category TEXT NOT NULL,
            notes TEXT DEFAULT '',
            source TEXT NOT NULL DEFAULT 'manual',
            receipt_minio_key TEXT,
            occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_expenses_occurred ON expenses (occurred_at DESC);
        CREATE INDEX IF NOT EXISTS idx_expenses_category ON expenses (category);
    """)

    op.execute("""
        CREATE TABLE IF NOT EXISTS budgets (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            category TEXT UNIQUE NOT NULL,
            limit_minor BIGINT NOT NULL,
            currency TEXT NOT NULL DEFAULT 'INR',
            period TEXT NOT NULL DEFAULT 'monthly',
            alert_threshold_pct INT NOT NULL DEFAULT 80,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
    """)

    # 4. Research Concierge: Documents + pgvector RAG Chunks
    op.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            title TEXT NOT NULL,
            source_type TEXT NOT NULL DEFAULT 'upload',
            minio_key TEXT,
            summary TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
    """)

    op.execute("""
        CREATE TABLE IF NOT EXISTS document_chunks (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            chunk_index INT NOT NULL,
            content TEXT NOT NULL,
            embedding vector(384),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_document_chunks_hnsw
            ON document_chunks USING hnsw (embedding vector_cosine_ops);
    """)

    # 5. Productivity & Daily Life: Reminders & Daily Plans
    op.execute("""
        CREATE TABLE IF NOT EXISTS reminders (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            title TEXT NOT NULL,
            due_at TIMESTAMPTZ NOT NULL,
            recurrence TEXT,
            completed BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_reminders_due ON reminders (completed, due_at);
    """)

    op.execute("""
        CREATE TABLE IF NOT EXISTS daily_plans (
            plan_date DATE PRIMARY KEY,
            briefing_markdown TEXT NOT NULL,
            tasks_json JSONB NOT NULL DEFAULT '[]'::jsonb,
            generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
    """)

    # 6. Phase 2 Ready: Shopping Carts (Zepto / Swiggy)
    op.execute("""
        CREATE TABLE IF NOT EXISTS shopping_carts (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            vendor TEXT NOT NULL,
            items_json JSONB NOT NULL,
            total_minor BIGINT NOT NULL,
            currency TEXT NOT NULL DEFAULT 'INR',
            approval_request_id UUID REFERENCES approval_requests(id),
            status TEXT NOT NULL DEFAULT 'DRAFT',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
    """)


def downgrade() -> None:
    for table in [
        "shopping_carts",
        "daily_plans",
        "reminders",
        "document_chunks",
        "documents",
        "budgets",
        "expenses",
        "approval_requests",
        "oauth_credentials",
    ]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE;")
