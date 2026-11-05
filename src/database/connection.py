"""SQLite schema creation."""

from __future__ import annotations

import aiosqlite

from src.config import get_config


async def init_db(db_path: str | None = None) -> None:
    """Create missing tables at gateway startup.

    @param db_path: Path to the SQLite file. Defaults to the configured value.
    """

    path = db_path if db_path is not None else get_config()["DB_PATH"]
    async with aiosqlite.connect(path) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS keys (
                key TEXT PRIMARY KEY,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                tokens_limits INTEGER NOT NULL DEFAULT -1,
                models_allow TEXT NOT NULL DEFAULT '[]',
                secret_used TEXT NOT NULL DEFAULT '[]',
                revoke INTEGER NOT NULL DEFAULT 0
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS secrets (
                secret TEXT PRIMARY KEY,
                disguise TEXT NOT NULL,
                last_used TEXT,
                count_use INTEGER NOT NULL DEFAULT 0,
                last_used_by TEXT
            )
        """)
        # One record stores all masking rules.
        await db.execute("""
            CREATE TABLE IF NOT EXISTS secret_rules (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                patterns TEXT NOT NULL
            )
        """)
        await db.commit()