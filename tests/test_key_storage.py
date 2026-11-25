"""Migration tests for SQLite and client key lifecycle."""

import asyncio
import json
import re
import sqlite3
from contextlib import closing

import bcrypt
import pytest
from fastapi.testclient import TestClient

from src.audit.hmac_chain import HMACChainManager
from src.database.connection import init_db
from src.database.key_storage import fingerprint
from src.database import keys_dao
from src.web.main import app


def create_legacy(path, records):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """
            CREATE TABLE keys (
                key TEXT PRIMARY KEY, tokens_used INTEGER,
                tokens_limits INTEGER,
                models_allow TEXT, secret_used TEXT, revoke INTEGER
            )
        """
        )
        db.executemany("INSERT INTO keys VALUES (?, ?, ?, ?, ?, ?)", records)


def test_migration_preserves_access_and_metadata(tmp_path, monkeypatch):
    path = tmp_path / "old.sqlite"
    monkeypatch.setenv("DB_PATH", str(path))
    create_legacy(
        path,
        [
            ("client", 7, 42, '["demo"]', '["s1"]', 0),
            ("disabled", 3, 10, "[]", "[]", 1),
        ],
    )

    async def check():
        await asyncio.gather(init_db(str(path)), init_db(str(path)))
        await keys_dao.add_tokens_used("client", 2)
        assert await keys_dao.get_active_key("client") == {
            "tokens_used": 9,
            "tokens_limits": 42,
            "models_allow": ["demo"],
        }
        assert await keys_dao.get_active_key("disabled") is None
        assert await keys_dao.get_secret_used("client") == ["s1"]

    asyncio.run(check())
    with closing(sqlite3.connect(path)) as db, db:
        assert set(db.execute("SELECT key_id FROM keys")) == {
            (fingerprint("client"),),
            (fingerprint("disabled"),),
        }


def test_failed_migration_rolls_back(tmp_path):
    path = tmp_path / "invalid.sqlite"
    create_legacy(path, [(None, 0, -1, "[]", "[]", 0)])
    with pytest.raises(sqlite3.DatabaseError):
        asyncio.run(init_db(str(path)))
    with closing(sqlite3.connect(path)) as db, db:
        assert db.execute("SELECT key FROM keys").fetchall() == [(None,)]
        assert (
            db.execute(
                "SELECT name FROM sqlite_master WHERE name='keys_legacy'"
            ).fetchone()
            is None
        )


def test_http_key_lifecycle(db_path, monkeypatch, tmp_path):
    """Test the key lifecycle and separate event logs."""
    log_dir = tmp_path / "logs"
    master_key = tmp_path / "master.key"
    master_key.write_bytes(b"k" * 32)
    monkeypatch.setenv("MASTER_KEY_PATH", str(master_key))
    monkeypatch.setenv("LOG_DIR", str(log_dir))
    monkeypatch.setenv("ADMIN_LOGIN", "admin")
    password_hash = bcrypt.hashpw(b"test-pass", bcrypt.gensalt(rounds=4))
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", password_hash.decode())
    with TestClient(app) as client:
        client.post("/", data={"login": "admin", "password": "test-pass"})
        issued = client.post("/admin/keys")
        assert issued.status_code == 200
        assert issued.headers["cache-control"] == "no-store"
        token = re.search(r"<code>(4ke-[\w-]+)</code>", issued.text)[1]
        key_id = fingerprint(token)
        listing = client.get("/admin/keys").text
        assert token not in listing
        assert f"/admin/keys/{key_id}" in listing
        with closing(sqlite3.connect(db_path)) as db, db:
            assert db.execute("SELECT key_id FROM keys").fetchall() == [
                (key_id,)
            ]

        route = f"/admin/keys/{key_id}"
        saved = client.post(route, data={"action": "save", "models": "demo"})
        assert saved.status_code == 200
        headers = {"Authorization": f"Bearer {token}"}
        response = client.get("/v1/models", headers=headers)
        assert response.status_code == 200
        assert response.json()["data"][0]["id"] == "demo"
        for invalid in (key_id, "unknown"):
            response = client.get(
                "/v1/models", headers={"Authorization": f"Bearer {invalid}"}
            )
            assert response.status_code == 401
        assert client.post(route, data={"action": "revoke"}).status_code == 200
        assert client.get("/v1/models", headers=headers).status_code == 401

    audit_path = log_dir / "audit" / "audit.log"
    audit_text = audit_path.read_text(encoding="utf-8")
    audit = [json.loads(line) for line in audit_text.splitlines()]
    assert [entry["action"] for entry in audit] == [
        "key_issued",
        "key_updated",
        "token_accepted",
        "key_revoked",
    ]
    assert audit[0]["resource"] == key_id
    assert (
        HMACChainManager(b"k" * 32, audit_path).last_hmac == audit[-1]["hmac"]
    )

    security_text = (log_dir / "security" / "security.log").read_text(
        encoding="utf-8"
    )
    incidents = [json.loads(line) for line in security_text.splitlines()]
    assert [event["threat_type"] for event in incidents] == [
        "invalid_api_key"
    ] * 3

    system_text = (log_dir / "system" / "system.log").read_text(
        encoding="utf-8"
    )
    assert "gateway_started" in system_text
    assert "gateway_stopped" in system_text
    for log in (audit_text, security_text, system_text):
        assert token not in log
        assert "test-pass" not in log

    audit[0]["action"] = "modified"
    audit_path.write_text(
        "\n".join(map(json.dumps, audit)) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="Line 1"):
        with TestClient(app):
            pytest.fail("Gateway started with a corrupt log")


def test_duplicate_key_preserves_settings(db_path):
    async def check():
        await keys_dao.create_key("duplicate", models_allow=["first"])
        with pytest.raises(sqlite3.IntegrityError):
            await keys_dao.create_key("duplicate", models_allow=["second"])
        assert await keys_dao.get_models_allow("duplicate") == ["first"]

    asyncio.run(check())


def test_missing_key_has_no_secrets(db_path):
    assert asyncio.run(keys_dao.get_secret_used("missing")) == []


def test_missing_key_has_no_allowed_models(db_path):
    assert asyncio.run(keys_dao.get_models_allow("missing")) == []


def test_adding_usage_for_missing_key_leaves_storage_unchanged(db_path):
    async def check():
        await keys_dao.create_key("existing")
        previous = await keys_dao.get_active_key("existing")
        assert previous is not None

        await keys_dao.add_tokens_used("missing", 5)

        assert await keys_dao.get_active_key("missing") is None
        assert await keys_dao.get_active_key("existing") == previous

    asyncio.run(check())


def test_existing_key_returns_configured_secrets(db_path):
    """Return existing key bindings or an empty list if none exist."""

    async def check():
        await keys_dao.create_key("client")
        assert await keys_dao.get_secret_used("client") == []
        await keys_dao.set_secret_used("client", ["s1"])
        assert await keys_dao.get_secret_used("client") == ["s1"]

    asyncio.run(check())


def test_read_list():
    assert keys_dao._read_list('["demo"]') == ["demo"]
    for invalid in ("broken", "{}", "[1]"):
        with pytest.raises(sqlite3.DatabaseError):
            keys_dao._read_list(invalid)
