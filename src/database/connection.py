"""SQLite schema creation."""

from __future__ import annotations

from pathlib import Path

import aiosqlite

from src.config import get_config
from .gateways import init_gateways
from .key_storage import prepare_keys
from .settings_crypto import seal


async def init_db(db_path: str | None = None) -> None:
    """Prepare the SQLite schema and migrate legacy client keys atomically.

    :raises aiosqlite.DatabaseError: Unknown schema or inaccessible database.
    :param db_path: Path to the SQLite file. Defaults to the configured value.
    :returns: None.

    The masking rules table stores all shared rules in one row.
    """

    path = db_path if db_path is not None else get_config()["DB_PATH"]
    if Path(path).is_dir():
        raise aiosqlite.OperationalError(
            "DB_PATH must point to a database file"
        )
    async with aiosqlite.connect(path) as db:
        await db.execute("PRAGMA secure_delete=ON")
        await db.execute("BEGIN IMMEDIATE")
        await prepare_keys(db)
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS secrets (
                secret TEXT PRIMARY KEY,
                disguise TEXT NOT NULL,
                last_used TEXT,
                count_use INTEGER NOT NULL DEFAULT 0,
                last_used_by TEXT
            )
        """
        )
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS secret_rules (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                patterns BLOB NOT NULL
            )
        """
        )
        for rule_id, patterns in await db.execute_fetchall(
            "SELECT id, patterns FROM secret_rules "
            "WHERE typeof(patterns)='text'"
        ):
            await db.execute(
                "UPDATE secret_rules SET patterns=? WHERE id=?",
                (seal(patterns, "secret_rules"), rule_id),
            )
        await init_gateways(db)
        await db.commit()
