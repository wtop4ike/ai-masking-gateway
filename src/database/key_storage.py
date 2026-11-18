"""Client token identifiers and legacy SQLite schema migration."""

from hashlib import sha256

import aiosqlite


def fingerprint(token: str) -> str:
    """Compute the ID of a random gateway-issued token.

    :param token: Full value of the Bearer token.
    :returns: SHA-256 of the UTF-8 bytes as 64 hexadecimal digits.
    """
    return sha256(token.encode("utf-8")).hexdigest()


async def prepare_keys(db: aiosqlite.Connection) -> None:
    """Create the keys table or migrate legacy rows.

    Called within a write-locked transaction. The column name
    determines the schema version so IDs survive restarts.

    :param db: Connection on which the caller started BEGIN IMMEDIATE.
    :returns: None.
    :raises aiosqlite.DatabaseError: Unknown schema or failed migration.
    """
    columns = {
        row[1] for row in await db.execute_fetchall("PRAGMA table_info(keys)")
    }
    metadata = {
        "tokens_used",
        "tokens_limits",
        "models_allow",
        "secret_used",
        "revoke",
    }
    if columns == metadata | {"key_id"}:
        return
    if columns:
        if columns != metadata | {"key"}:
            raise aiosqlite.DatabaseError("Unknown table schema keys")
        await db.execute("ALTER TABLE keys RENAME TO keys_legacy")

    await db.execute(
        """
        CREATE TABLE keys (
            key_id TEXT PRIMARY KEY NOT NULL,
            tokens_used INTEGER NOT NULL DEFAULT 0,
            tokens_limits INTEGER NOT NULL DEFAULT -1,
            models_allow TEXT NOT NULL DEFAULT '[]',
            secret_used TEXT NOT NULL DEFAULT '[]',
            revoke INTEGER NOT NULL DEFAULT 0
        )
    """
    )
    if columns:
        await db.create_function("key_fingerprint", 1, fingerprint)
        await db.execute(
            """
            INSERT INTO keys
                (key_id, tokens_used, tokens_limits, models_allow,
                 secret_used, revoke)
            SELECT key_fingerprint(key), tokens_used, tokens_limits,
                   models_allow, secret_used, revoke FROM keys_legacy
        """
        )
        await db.execute("DROP TABLE keys_legacy")
