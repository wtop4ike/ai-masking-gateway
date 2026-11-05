"""DAO for table keys."""
from __future__ import annotations

import json
from typing import Any

import aiosqlite

from src.config import get_required_env


async def _run(sql: str, params: tuple = ()) -> list[aiosqlite.Row]:
    """Execute a SQL query and commit changes.

    @param sql: SQL query with placeholders.
    @param params: Parameter values.
    @return: Result rows or an empty list.
    """
    async with aiosqlite.connect(get_required_env("DB_PATH")) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, params) as cur:
            rows = await cur.fetchall()
        await db.commit()
        return rows


async def create_key(key: str, *, tokens_limits: int = -1,
                     models_allow: list[str] | None = None,
                     secret_used: list[str] | None = None) -> None:
    """Add a client key.

    @param key: Key value.
    @param tokens_limits: Total quota. C{-1} means unlimited.
    @param models_allow: Allowed models.
    @param secret_used: Linked secret IDs.
    """
    await _run("INSERT INTO keys (key, tokens_limits, models_allow, secret_used) VALUES (?,?,?,?)",
               (key, tokens_limits, json.dumps(models_allow or []), json.dumps(secret_used or [])))


async def get_models_allow(key: str) -> list[str]:
    """Read allowed models for a key.

    @param key: Client key.
    @return: Model list or an empty list.
    """
    r = await _run("SELECT models_allow FROM keys WHERE key=?", (key,))
    return json.loads(r[0][0]) if r else []


async def set_models_allow(key: str, models: list[str]) -> None:
    """Update allowed models.

    @param key: Client key.
    @param models: New model list.
    """
    await _run("UPDATE keys SET models_allow=? WHERE key=?", (json.dumps(models), key))


async def get_secret_used(key: str) -> list[str]:
    """Read secret bindings.

    @param key: Client key.
    @return: Secret IDs or an empty list.
    """
    r = await _run("SELECT secret_used FROM keys WHERE key=?", (key,))
    return json.loads(r[0][0]) if r else []


async def set_secret_used(key: str, secrets: list[str]) -> None:
    """Update secret bindings.

    @param key: Client key.
    @param secrets: New list of secret IDs.
    """
    await _run("UPDATE keys SET secret_used=? WHERE key=?", (json.dumps(secrets), key))


async def set_tokens_limit(key: str, limit: int) -> None:
    """Change token quota.

    @param key: Client key.
    @param limit: Total quota. C{-1} means unlimited.
    """
    await _run("UPDATE keys SET tokens_limits=? WHERE key=?", (limit, key))


async def revoke_key(key: str) -> None:
    """Mark a key as revoked and retain its record.

    @param key: Client key.
    """
    await _run("UPDATE keys SET revoke=1 WHERE key=?", (key,))


async def get_all_keys() -> dict[str, dict[str, Any]]:
    """Read active and revoked keys for the dashboard.

    @return: Database rows indexed by client key value.
    """
    out = {}
    for row in await _run("SELECT * FROM keys"):
        d = dict(row)
        d["models_allow"] = json.loads(d["models_allow"])
        d["secret_used"] = json.loads(d["secret_used"])
        d["revoke"] = bool(d["revoke"])
        out[d["key"]] = d
    return out

async def update_key(
    key: str, limit: int, models: list[str], secrets: list[str]
) -> None:
    """Save key settings in one query.

    @param key: Client key.
    @param limit: Total quota. C{-1} means unlimited.
    @param models: Allowed models.
    @param secrets: Linked secret IDs.
    """
    await _run(
        "UPDATE keys SET tokens_limits=?, models_allow=?, secret_used=? "
        "WHERE key=?",
        (limit, json.dumps(models), json.dumps(secrets), key),
    )


async def get_active_key(key: str) -> dict[str, Any] | None:
    """Read active key settings for authorization.

    @param key: Client key from the header Authorization.
    @return: Quota, usage and models or C{None}.
    """
    rows = await _run(
        "SELECT tokens_used, tokens_limits, models_allow FROM keys "
        "WHERE key=? AND revoke=0",
        (key,),
    )
    if not rows:
        return None
    data = dict(rows[0])
    data["models_allow"] = json.loads(data["models_allow"])
    return data


async def add_tokens_used(key: str, tokens: int) -> None:
    """Increment token usage directly in SQLite.

    @param key: Client key.
    @param tokens: Usage reported by the provider.
    """
    await _run(
        "UPDATE keys SET tokens_used=tokens_used+? WHERE key=?",
        (tokens, key),
    )
