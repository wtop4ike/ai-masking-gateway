from datetime import datetime, timezone
from typing import Any

import aiosqlite

from src.config import get_required_env


def _db_path() -> str:
    return get_required_env("DB_PATH")


async def use_secret(secret: str, user: str) -> None:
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


async def get_all_secrets() -> dict[str, dict[str, Any]]:
    async with aiosqlite.connect(_db_path()) as db:
        db.row_factory = aiosqlite.Row

        async with db.execute("SELECT * FROM secrets") as cursor:
            rows = await cursor.fetchall()

    return {row["secret"]: dict(row) for row in rows}