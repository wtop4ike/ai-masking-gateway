"""Provider settings and public model routes."""

import hmac
from pathlib import Path

import aiosqlite
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from os import urandom

from src.config import get_required_env


def _cipher() -> AESGCM:
    """Create a provider key cipher using a separately derived key."""
    master = Path(get_required_env("MASTER_KEY_PATH")).read_bytes()
<<<<<<< Updated upstream
=======
    if len(master) != 32:
        raise ValueError("The master key must contain 32 bytes")
>>>>>>> Stashed changes
    return AESGCM(
        hmac.digest(master, b"gateway-provider-credentials-v1", "sha256")
    )


async def init_gateways(db: aiosqlite.Connection) -> None:
    """Create tables in the initialization transaction.

    :param db: Open SQLite connection.
    """
    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS upstream_gateways (
            name TEXT PRIMARY KEY NOT NULL,
            url TEXT NOT NULL,
            credential BLOB NOT NULL,
            enabled INTEGER NOT NULL
        )
    """
    )
    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS upstream_models (
            alias TEXT PRIMARY KEY NOT NULL,
            gateway TEXT NOT NULL REFERENCES upstream_gateways(name),
            model TEXT NOT NULL
        )
    """
    )


async def save_gateway(
    name: str, url: str, api_key: str, enabled: bool, models: dict[str, str]
) -> None:
    """Save a connection and replace its model bindings atomically.

    :param name: Stable connection name.
    :param url: Base URL of the OpenAI-compatible API.
    :param api_key: New key or an empty string to keep the current key.
    :param enabled: Whether the connection is available for routing.
    :param models: Public names and corresponding provider IDs.
    :raises ValueError: New connections require a key.
    :raises aiosqlite.IntegrityError: Public name already in use.

    When changing the URL resubmit the API key.
    """
    async with aiosqlite.connect(get_required_env("DB_PATH")) as db:
        await db.execute("BEGIN IMMEDIATE")
        if api_key:
            nonce = urandom(12)
            credential = nonce + _cipher().encrypt(
                nonce, api_key.encode(), name.encode()
            )
        else:
            rows = await db.execute_fetchall(
                "SELECT url, credential FROM upstream_gateways WHERE name=?",
                (name,),
            )
            if not rows or rows[0][0] != url:
                raise ValueError(
                    "Provide an API key for a new connection or URL"
                )
            credential = rows[0][1]
        await db.execute(
            "INSERT INTO upstream_gateways VALUES (?, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET url=excluded.url, "
            "credential=excluded.credential, enabled=excluded.enabled",
            (name, url, credential, enabled),
        )
        await db.execute(
            "DELETE FROM upstream_models WHERE gateway=?", (name,)
        )
        await db.executemany(
            "INSERT INTO upstream_models VALUES (?, ?, ?)",
            [(alias, name, model) for alias, model in models.items()],
        )
        await db.commit()


async def list_gateways() -> dict:
    """Read connections and model bindings for the dashboard.

    :returns: URL, status and models indexed by connection name.
    """
    async with aiosqlite.connect(get_required_env("DB_PATH")) as db:
        rows = await db.execute_fetchall(
            """
            SELECT g.name, g.url, g.enabled, m.alias, m.model
            FROM upstream_gateways g LEFT JOIN upstream_models m
            ON m.gateway=g.name ORDER BY g.name, m.alias
        """
        )
    result = {}
    for name, url, enabled, alias, model in rows:
        gateway = result.setdefault(
            name, dict(url=url, enabled=enabled, models={})
        )
        if alias is not None:
            gateway["models"][alias] = model
    return result


async def resolve_model(alias: str) -> tuple[str, str, str] | None:
    """Return URL, decrypted key and ID of the model on the active connection.

    :param alias: Requested public model name.
    :returns: Route settings or None for an unavailable model.

    :raises OSError: Master key file unavailable.
    :raises cryptography.exceptions.InvalidTag: Cannot decrypt provider key.
    """
    async with aiosqlite.connect(get_required_env("DB_PATH")) as db:
        rows = await db.execute_fetchall(
            """
            SELECT g.name, g.url, g.credential, m.model
            FROM upstream_models m JOIN upstream_gateways g
            ON g.name=m.gateway WHERE m.alias=? AND g.enabled=1
        """,
            (alias,),
        )
    if not rows:
        return None
    name, url, credential, model = rows[0]
<<<<<<< Updated upstream
=======
    if not isinstance(credential, bytes) or len(credential) < 28:
        raise ValueError("Corrupt provider key")
>>>>>>> Stashed changes
    key = _cipher().decrypt(credential[:12], credential[12:], name.encode())
    return url, key.decode(), model
