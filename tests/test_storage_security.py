"""Test key storage and encrypted settings SQLite."""

import asyncio
import sqlite3

import pytest
from cryptography.exceptions import InvalidTag

from src.database import gateways, secrets_dao
from src.database.connection import init_db
from src.master_key import read_master_key


def test_master_key_permissions_and_type(tmp_path):
    """Read a private file and reject permissive modes and symlinks."""
    key_file = tmp_path / "master.key"
    key_file.write_bytes(b"k" * 32)
    assert read_master_key(key_file) == b"k" * 32
    key_file.chmod(0o644)
    with pytest.raises(ValueError, match="only to its owner"):
        read_master_key(key_file)
    key_file.chmod(0o600)
    key_file.write_bytes(b"short")
    with pytest.raises(ValueError, match="32 bytes"):
        read_master_key(key_file)
    link = tmp_path / "other.key"
    link.symlink_to(key_file)
    with pytest.raises(OSError):
        read_master_key(link)


def test_gateway_and_rule_settings_migrate_and_detect_tampering(
    db_path, monkeypatch, tmp_path
):
    """Migrate legacy settings and test reads and tampering."""
    key = tmp_path / "master.key"
    key.write_bytes(b"k" * 32)
    monkeypatch.setenv("MASTER_KEY_PATH", str(key))
    url, model, provider_key = (
        "https://provider.test/v1",
        "private-model",
        "key",
    )

    async def check():
        await gateways.save_gateway(
            "demo", url, provider_key, True, {"public": model}
        )
        with sqlite3.connect(db_path) as db:
            db.execute("UPDATE upstream_gateways SET url=?", (url,))
            db.execute("UPDATE upstream_models SET model=?", (model,))
            db.execute("INSERT INTO secret_rules VALUES (1, 'sample-rule')")
        await init_db(db_path)
        await init_db(db_path)
        assert await gateways.resolve_model("public") == (
            url,
            provider_key,
            model,
        )
        assert await gateways.resolve_model("missing") is None
        assert (await gateways.list_gateways())["demo"]["url"] == url
        assert await secrets_dao.get_secret_rules() == "sample-rule"
        await gateways.save_gateway("demo", url, "", True, {"public": model})
        with pytest.raises(ValueError, match="API key"):
            await gateways.save_gateway("demo", url + "/new", "", True, {})

        with sqlite3.connect(db_path) as db:
            for table, field, plain in (
                ("upstream_gateways", "url", url),
                ("upstream_models", "model", model),
                ("secret_rules", "patterns", "sample-rule"),
                ("upstream_gateways", "credential", provider_key),
            ):
                stored = db.execute(f"SELECT {field} FROM {table}").fetchone()
                assert isinstance(stored[0], bytes)
                assert plain.encode() != stored[0]
            db.execute("UPDATE upstream_gateways SET url=zeroblob(32)")
        with pytest.raises(InvalidTag):
            await gateways.resolve_model("public")

    asyncio.run(check())
