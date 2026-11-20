"""DAO for table keys."""

from __future__ import annotations

import json
from typing import Any

import aiosqlite

from src.config import get_required_env
from .key_storage import fingerprint


def _read_list(value: str) -> list[str]:
    """Read a list of strings from SQLite.

    :param value: JSON in key settings.
    :returns: Validated list of strings.
    """
    try:
        items = json.loads(value)
    except (ValueError, TypeError, RecursionError) as exc:
        raise aiosqlite.DatabaseError("Corrupt key settings") from exc
    if not isinstance(items, list) or not all(
        isinstance(item, str) for item in items
    ):
        raise aiosqlite.DatabaseError("Expected a list of strings")
    return items


async def _run(sql: str, params: tuple = ()) -> list[aiosqlite.Row]:
    """Execute a SQL query and commit changes.

    :param sql: SQL query with placeholders.
    :param params: Parameter values.
    :returns: Result rows or an empty list.
    """
    async with aiosqlite.connect(get_required_env("DB_PATH")) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, params) as cur:
            rows = await cur.fetchall()
        await db.commit()
        return rows


async def create_key(
    key: str,
    *,
    tokens_limits: int = -1,
    models_allow: list[str] | None = None,
    secret_used: list[str] | None = None,
) -> None:
    """Add a client key.

    :param key: Key value.
    :param tokens_limits: Total quota. ``-1`` means unlimited.
    :param models_allow: Allowed models.
    :param secret_used: Linked secret IDs.
    :returns: None.
    """
    await _run(
        "INSERT INTO keys (key_id, tokens_limits, models_allow, secret_used) "
        "VALUES (?,?,?,?)",
        (
            fingerprint(key),
            tokens_limits,
            json.dumps(models_allow or []),
            json.dumps(secret_used or []),
        ),
    )


async def get_models_allow(key: str) -> list[str]:
    """Read allowed models for a key.

    :param key: Client key.
    :returns: Model list or an empty list.
    """
    r = await _run(
        "SELECT models_allow FROM keys WHERE key_id=?", (fingerprint(key),)
    )
<<<<<<< Updated upstream
    return json.loads(r[0][0]) if r else []
=======
    return _read_list(r[0][0]) if r else []
>>>>>>> Stashed changes


async def set_models_allow(key: str, models: list[str]) -> None:
    """Update allowed models.

    :param key: Client key.
    :param models: New model list.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET models_allow=? WHERE key_id=?",
        (json.dumps(models), fingerprint(key)),
    )


async def get_secret_used(key: str) -> list[str]:
    """Read secret bindings.

    :param key: Client key.
    :returns: Secret IDs or an empty list.
    """
    r = await _run(
        "SELECT secret_used FROM keys WHERE key_id=?", (fingerprint(key),)
    )
<<<<<<< Updated upstream
    return json.loads(r[0][0]) if r else []
=======
    return _read_list(r[0][0]) if r else []
>>>>>>> Stashed changes


async def set_secret_used(key: str, secrets: list[str]) -> None:
    """Update secret bindings.

    :param key: Client key.
    :param secrets: New list of secret IDs.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET secret_used=? WHERE key_id=?",
        (json.dumps(secrets), fingerprint(key)),
    )


async def set_tokens_limit(key: str, limit: int) -> None:
    """Change token quota.

    :param key: Client key.
    :param limit: Total quota. ``-1`` means unlimited.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET tokens_limits=? WHERE key_id=?",
        (limit, fingerprint(key)),
    )


async def revoke_key(key: str) -> None:
    """Mark a key as revoked and retain its record.

    :param key: Client key.
    :returns: None.
    """
    await revoke_key_by_id(fingerprint(key))


async def get_all_keys() -> dict[str, dict[str, Any]]:
    """Read active and revoked keys for the dashboard.

    :returns: Database rows indexed by SHA-256 fingerprint.
    """
    out = {}
    for row in await _run("SELECT * FROM keys"):
        d = dict(row)
        d["models_allow"] = _read_list(d["models_allow"])
        d["secret_used"] = _read_list(d["secret_used"])
        d["revoke"] = bool(d["revoke"])
        out[d["key_id"]] = d
    return out


async def update_key(
    key: str, limit: int, models: list[str], secrets: list[str]
) -> None:
    """Save key settings in one query.

    :param key: Client key.
    :param limit: Total quota. ``-1`` means unlimited.
    :param models: Allowed models.
    :param secrets: Linked secret IDs.
    :returns: None.
    """
    await update_key_by_id(fingerprint(key), limit, models, secrets)


async def revoke_key_by_id(key_id: str) -> None:
    """Revoke a key from the dashboard.

    :param key_id: Public key fingerprint.
    :returns: None.
    """
    await _run("UPDATE keys SET revoke=1 WHERE key_id=?", (key_id,))


async def update_key_by_id(
    key_id: str, limit: int, models: list[str], secrets: list[str]
) -> None:
    """Save key settings by administrative ID.

    :param key_id: Key fingerprint from the dashboard.
    :param limit: Token quota or -1 for unlimited access.
    :param models: Allowed model names.
    :param secrets: List of linked secret IDs.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET tokens_limits=?, models_allow=?, secret_used=? "
        "WHERE key_id=?",
        (limit, json.dumps(models), json.dumps(secrets), key_id),
    )


async def get_active_key(key: str) -> dict[str, Any] | None:
    """Read active key settings for authorization.

    :param key: Client key from the header Authorization.
    :returns: Quota, usage and models or ``None``.
    """
    rows = await _run(
        "SELECT tokens_used, tokens_limits, models_allow FROM keys "
        "WHERE key_id=? AND revoke=0",
        (fingerprint(key),),
    )
    if not rows:
        return None
    data = dict(rows[0])
    for field, minimum in (("tokens_used", 0), ("tokens_limits", -1)):
        if not isinstance(data[field], int) or data[field] < minimum:
            raise aiosqlite.DatabaseError("Corrupt key quota")
    data["models_allow"] = _read_list(data["models_allow"])
    return data


async def add_tokens_used(key: str, tokens: int) -> None:
    """Increment token usage directly in SQLite.

    :param key: Client key.
    :param tokens: Usage reported by the provider.
    :returns: None.
    """
    await _run(
        "UPDATE keys SET tokens_used=tokens_used+? WHERE key_id=?",
        (tokens, fingerprint(key)),
    )
