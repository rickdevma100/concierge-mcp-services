"""Add browsing history tables with pgvector semantic embeddings.

Revision ID: 0002_browsing_history
Revises: 0001_initial_concierge_schema
Create Date: 2026-12-30
"""

from __future__ import annotations

from alembic import op

revision = "0002_browsing_history"
down_revision = "0001_initial_concierge_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS browsing_pages (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            normalized_url TEXT UNIQUE NOT NULL,
            domain TEXT NOT NULL,
            latest_title TEXT NOT NULL DEFAULT '',
            first_visited_at TIMESTAMPTZ NOT NULL,
            last_visited_at TIMESTAMPTZ NOT NULL,
            visit_count INT NOT NULL DEFAULT 1,
            embedded_text TEXT NOT NULL DEFAULT '',
            embedding vector(384),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_browsing_pages_domain ON browsing_pages (domain);
        CREATE INDEX IF NOT EXISTS idx_browsing_pages_last_visited ON browsing_pages (last_visited_at DESC);
        CREATE INDEX IF NOT EXISTS idx_browsing_pages_hnsw
            ON browsing_pages USING hnsw (embedding vector_cosine_ops);
    """)

    op.execute("""
        CREATE TABLE IF NOT EXISTS browsing_visits (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            page_id UUID NOT NULL REFERENCES browsing_pages(id) ON DELETE CASCADE,
            visited_at TIMESTAMPTZ NOT NULL,
            title TEXT NOT NULL DEFAULT '',
            transition_type TEXT NOT NULL DEFAULT 'link',
            device_label TEXT NOT NULL DEFAULT 'default',
            client_visit_key TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            CONSTRAINT uq_browsing_visits_device_key UNIQUE (device_label, client_visit_key)
        );
        CREATE INDEX IF NOT EXISTS idx_browsing_visits_visited_at ON browsing_visits (visited_at DESC);
        CREATE INDEX IF NOT EXISTS idx_browsing_visits_page_visited ON browsing_visits (page_id, visited_at DESC);
    """)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS browsing_visits CASCADE;")
    op.execute("DROP TABLE IF EXISTS browsing_pages CASCADE;")
