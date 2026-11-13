"""Test external gateway configuration and selection via HTTP."""

import sqlite3

import bcrypt
from fastapi.testclient import TestClient

from src.web import main


def test_two_gateways(db_path, tmp_path, monkeypatch):
    key_path = tmp_path / "master.key"
    key_path.write_bytes(b"k" * 32)
    monkeypatch.setenv("MASTER_KEY_PATH", str(key_path))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("ADMIN_LOGIN", "admin")
    password_hash = bcrypt.hashpw(b"test-pass", bcrypt.gensalt(rounds=4))
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", password_hash.decode())

    async def upstream(url, endpoint, key, model, messages, **options):
        yield f"{url}|{key}|{model}"

    monkeypatch.setattr(main, "generate_response", upstream)
    monkeypatch.setattr(main.secrets, "token_urlsafe", lambda _: "client-test")
    from hashlib import sha256

    key_id = sha256(b"4ke-client-test").hexdigest()
    with TestClient(main.app) as client:
        assert client.get("/admin/gateways", follow_redirects=False).status_code == 303
        client.post("/", data={"login": "admin", "password": "test-pass"})
        for name in ("first", "second"):
            form = {
                "name": name,
                "url": f"https://{name}.example/v1",
                "api_key": f"provider-secret-{name}",
                "bindings": f"{name}=upstream-{name}",
                "enabled": "true",
            }
            assert client.post("/admin/gateways", data=form).status_code == 200
        assert "provider-secret" not in client.get("/admin/gateways").text
        client.post("/admin/keys")
        client.post(
            f"/admin/keys/{key_id}",
            data={"action": "save", "models": "first,second"},
        )
        headers = {"Authorization": "Bearer 4ke-client-test"}
        for name in ("first", "second"):
            response = client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": name, "messages": [{"role": "user", "content": "Hi"}]},
            )
            assert response.status_code == 200
            assert response.json()["choices"][0]["message"]["content"] == (
                f"https://{name}.example/v1|provider-secret-{name}|upstream-{name}"
            )
    with sqlite3.connect(db_path) as db:
        assert all(
            b"provider-secret" not in credential
            for (credential,) in db.execute("SELECT credential FROM upstream_gateways")
        )
