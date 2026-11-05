"""DAO for table keys."""
from __future__ import annotations

import json
from typing import Any

import aiosqlite

from src.config import get_required_env


async def _run(sql: str, params: tuple = ()) -> list[aiosqlite.Row]:
    async with aiosqlite.connect(get_required_env("DB_PATH")) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, params) as cur:
            rows = await cur.fetchall()
        await db.commit()
        return rows


async def create_key(key: str, *, tokens_limits: int = -1,
                     models_allow: list[str] | None = None,
                     secret_used: list[str] | None = None) -> None:
    await _run("INSERT INTO keys (key, tokens_limits, models_allow, secret_used) VALUES (?,?,?,?)",
               (key, tokens_limits, json.dumps(models_allow or []), json.dumps(secret_used or [])))


async def get_models_allow(key: str) -> list[str]:
    r = await _run("SELECT models_allow FROM keys WHERE key=?", (key,))
    return json.loads(r[0][0]) if r else []


async def set_models_allow(key: str, models: list[str]) -> None:
    await _run("UPDATE keys SET models_allow=? WHERE key=?", (json.dumps(models), key))


async def get_secret_used(key: str) -> list[str]:
    r = await _run("SELECT secret_used FROM keys WHERE key=?", (key,))
    return json.loads(r[0][0]) if r else []


async def set_secret_used(key: str, secrets: list[str]) -> None:
    await _run("UPDATE keys SET secret_used=? WHERE key=?", (json.dumps(secrets), key))


async def set_tokens_limit(key: str, limit: int) -> None:
    await _run("UPDATE keys SET tokens_limits=? WHERE key=?", (limit, key))


async def revoke_key(key: str) -> None:
    await _run("UPDATE keys SET revoke=1 WHERE key=?", (key,))


async def get_all_keys() -> dict[str, dict[str, Any]]:
    out = {}
    for row in await _run("SELECT * FROM keys"):
        d = dict(row)
        d["models_allow"] = json.loads(d["models_allow"])
        d["secret_used"] = json.loads(d["secret_used"])
        d["revoke"] = bool(d["revoke"])
        out[d["key"]] = d
    return out