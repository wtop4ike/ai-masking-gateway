"""Test rule editing via the dashboard form."""

import bcrypt
from fastapi.testclient import TestClient

from src.web.main import app


def test_admin_saves_and_validates_masking_rules(
    db_path, tmp_path, monkeypatch
):
    key_path = tmp_path / "master.key"
    key_path.write_bytes(b"k" * 32)
    monkeypatch.setenv("MASTER_KEY_PATH", str(key_path))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("ADMIN_LOGIN", "admin")
    password_hash = bcrypt.hashpw(b"test-pass", bcrypt.gensalt(rounds=4))
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", password_hash.decode())
    route = "/admin/secrets/rules"
    rule = r"\bDEMO-[0-9]{6}\b"
    with TestClient(app) as client:
        assert (
            client.post(
                route, data={"rules": rule}, follow_redirects=False
            ).headers["location"]
            == "/"
        )
        client.post("/", data={"login": "admin", "password": "test-pass"})
        page = client.get("/admin/secrets")
        assert 'name="rules"' in page.text
        assert "4ke-" in page.text
        response = client.post(route, data={"rules": rule})
        assert response.status_code == 200
        assert rule in response.text
        assert client.post(route, data={"rules": "["}).status_code == 400
        assert rule in client.get("/admin/secrets").text


def test_admin_login_rejects_wrong_password_and_accepts_correct_password(
    monkeypatch,
):
    monkeypatch.setenv("ADMIN_LOGIN", "admin")
    password_hash = bcrypt.hashpw(b"test-pass", bcrypt.gensalt(rounds=4))
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", password_hash.decode())
    client = TestClient(app)

    rejected = client.post(
        "/",
        data={"login": "admin", "password": "wrong"},
        follow_redirects=False,
    )
    assert rejected.status_code == 401
    assert "admin_session" not in rejected.cookies

    accepted = client.post(
        "/",
        data={"login": "admin", "password": "test-pass"},
        follow_redirects=False,
    )
    assert accepted.status_code == 303
    assert accepted.headers["location"] == "/admin/keys"
    assert accepted.cookies.get("admin_session")
