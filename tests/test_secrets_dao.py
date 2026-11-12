"""Tests for src/database/secrets.py. Run: pytest -q"""

import asyncio

import aiosqlite

from src.database import secrets_dao as secrets


def _insert(path, secret, disguise="x"):
    async def _run():
        async with aiosqlite.connect(path) as db:
            await db.execute(
                "INSERT INTO secrets (secret, disguise) VALUES (?, ?)",
                (secret, disguise),
            )
            await db.commit()

    asyncio.run(_run())


def test_use_secret_sets_fields(db_path):
    _insert(db_path, "s1")

    async def _run():
        await secrets.use_secret("s1", "user-1")
        return await secrets.get_all_secrets()

    s = asyncio.run(_run())["s1"]
    assert s["count_use"] == 1
    assert s["last_used_by"] == "user-1"
    assert s["last_used"] is not None


def test_use_secret_twice(db_path):
    _insert(db_path, "s1")

    async def _run():
        await secrets.use_secret("s1", "u1")
        await secrets.use_secret("s1", "u2")
        return await secrets.get_all_secrets()

    s = asyncio.run(_run())["s1"]
    assert s["count_use"] == 2
    assert s["last_used_by"] == "u2"


def test_get_all_secrets_multiple(db_path):
    _insert(db_path, "s1", "a")
    _insert(db_path, "s2", "b")
    all_s = asyncio.run(secrets.get_all_secrets())
    assert set(all_s) == {"s1", "s2"}
    assert all_s["s1"]["disguise"] == "a"
