"""Tests for src/database/connection.py. Run: pytest -q"""

import asyncio

import aiosqlite
import pytest

from src.database import connection


def _tables(path):
    async def _run():
        async with aiosqlite.connect(path) as db:
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ) as cur:
                return {r[0] for r in await cur.fetchall()}

    return asyncio.run(_run())


def test_init_db_creates_tables(db_path):
    assert {"keys", "secrets"} <= _tables(db_path)


def test_init_db_idempotent(tmp_path):
    path = str(tmp_path / "x.db")
    asyncio.run(connection.init_db(path))
    asyncio.run(connection.init_db(path))
    assert {"keys", "secrets"} <= _tables(path)


def test_init_db_rejects_directory(tmp_path):
    with pytest.raises(aiosqlite.OperationalError):
        asyncio.run(connection.init_db(str(tmp_path)))
