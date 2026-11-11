"""Migration tests for SQLite and client key lifecycle."""

import asyncio
import re
import sqlite3

import bcrypt
import pytest
from fastapi.testclient import TestClient

from src.database.connection import init_db
from src.database.key_storage import fingerprint
from src.database import keys_dao
from src.web.main import app


def create_legacy(path, records):
    with sqlite3.connect(path) as db:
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
    with sqlite3.connect(path) as db:
        assert set(db.execute("SELECT key_id FROM keys")) == {
            (fingerprint("client"),),
            (fingerprint("disabled"),),
        }


def test_failed_migration_rolls_back(tmp_path):
    path = tmp_path / "invalid.sqlite"
    create_legacy(path, [(None, 0, -1, "[]", "[]", 0)])
    with pytest.raises(sqlite3.DatabaseError):
        asyncio.run(init_db(str(path)))
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT key FROM keys").fetchall() == [(None,)]
        assert (
            db.execute(
                "SELECT name FROM sqlite_master WHERE name='keys_legacy'"
            ).fetchone()
            is None
        )


def test_http_key_lifecycle(db_path, monkeypatch):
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
        with sqlite3.connect(db_path) as db:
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


def test_duplicate_key_preserves_settings(db_path):
    async def check():
        await keys_dao.create_key("duplicate", models_allow=["first"])
        with pytest.raises(sqlite3.IntegrityError):
            await keys_dao.create_key("duplicate", models_allow=["second"])
        assert await keys_dao.get_models_allow("duplicate") == ["first"]

    asyncio.run(check())
