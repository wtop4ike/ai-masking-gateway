"""Alias storage, statistics and secret detection rules."""

from datetime import datetime, timezone
from typing import Any

import aiosqlite

from src.config import get_required_env

from .settings_crypto import seal, unseal


def _db_path() -> str:
    """Read the path to SQLite.

    :returns: Value of DB_PATH.
    """
    return get_required_env("DB_PATH")


async def use_secret(secret: str, user: str) -> None:
    """Update statistics for an existing secret.

    :param secret: Secret table row ID.
    :param user: Client ID.
    :returns: None.
    """
    now = datetime.now(timezone.utc).isoformat()

    async with aiosqlite.connect(_db_path()) as db:
        await db.execute(
            """
            UPDATE secrets
            SET last_used = ?,
                count_use = count_use + 1,
                last_used_by = ?
            WHERE secret = ?
            """,
            (now, user, secret),
        )
        await db.commit()


async def register_secret(digest: str, disguise: str, user: str | None) -> str:
    """Record secret usage and return its alias.

    :param digest: HMAC hash of the original value.
    :param disguise: Alias for a new entry.
    :param user: Client ID if known.
    :returns: New or previously saved alias.
    """
    now = datetime.now(timezone.utc).isoformat()
    async with aiosqlite.connect(_db_path()) as db:
        # Repeated use retains the existing alias.
        async with db.execute(
            """
            INSERT INTO secrets
                (secret, disguise, last_used, count_use, last_used_by)
            VALUES (?, ?, ?, 1, ?)
            ON CONFLICT(secret) DO UPDATE SET
                last_used = excluded.last_used,
                count_use = secrets.count_use + 1,
                last_used_by = excluded.last_used_by
            RETURNING disguise
            """,
            (digest, disguise, now, user),
        ) as cursor:
            row = await cursor.fetchone()
        await db.commit()
    return row[0]


async def get_all_secrets() -> dict[str, dict[str, Any]]:
    """Read secret records for the dashboard.

    :returns: Database rows indexed by secret ID.
    """
    async with aiosqlite.connect(_db_path()) as db:
        db.row_factory = aiosqlite.Row

        async with db.execute("SELECT * FROM secrets") as cursor:
            rows = await cursor.fetchall()

    return {row["secret"]: dict(row) for row in rows}


async def get_secret_rules() -> str | None:
    """Read saved secret detection rules.

    :returns: Rule text or ``None``, if no rules have been saved.
    """
    async with aiosqlite.connect(_db_path()) as db:
        async with db.execute(
            "SELECT patterns FROM secret_rules WHERE id=1"
        ) as cursor:
            row = await cursor.fetchone()
    return unseal(row[0], "secret_rules") if row is not None else None


async def save_secret_rules(patterns: str) -> None:
    """Save all rules in one operation.

    :param patterns: Text containing one regular expression per line.
    :returns: None.
    """
    async with aiosqlite.connect(_db_path()) as db:
        await db.execute(
            "INSERT INTO secret_rules (id, patterns) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET patterns=excluded.patterns",
            (seal(patterns, "secret_rules"),),
        )
        await db.commit()
