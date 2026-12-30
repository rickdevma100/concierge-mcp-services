from __future__ import annotations

import logging
import os
from urllib.parse import quote_plus

from alembic import context
from sqlalchemy import create_engine, pool

logging.basicConfig(level=logging.INFO)
config = context.config


def _resolve_db_url() -> str:
    db_url = os.getenv("DATABASE_URL")
    if db_url:
        if db_url.startswith("postgresql://"):
            return db_url.replace("postgresql://", "postgresql+psycopg://", 1)
        return db_url
    if os.getenv("POSTGRES_HOST"):
        host = os.getenv("POSTGRES_HOST", "localhost")
        port = os.getenv("POSTGRES_PORT", "5432")
        db = os.getenv("POSTGRES_DB", "concierge")
        user = quote_plus(os.getenv("POSTGRES_USER", "concierge"))
        pw = quote_plus(os.getenv("POSTGRES_PASSWORD", "changeme"))
        return f"postgresql+psycopg://{user}:{pw}@{host}:{port}/{db}"
    return config.get_main_option("sqlalchemy.url")


def run_migrations_online() -> None:
    connectable = create_engine(_resolve_db_url(), poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()
