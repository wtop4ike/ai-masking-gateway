from pathlib import Path

from fastapi.testclient import TestClient

from src.config import get_log_paths
from src.web.main import app

LOG_PATHS = {
    "AUDIT_LOG_PATH": ("audit_path", "audit/audit.log"),
    "SECURITY_LOG_PATH": ("security_path", "security/security.log"),
    "SYSTEM_LOG_PATH": ("system_path", "system/system.log"),
}


def test_default_log_paths(monkeypatch, tmp_path):
    for env in (*LOG_PATHS, "LOG_DIR"):
        monkeypatch.delenv(env, raising=False)

    assert get_log_paths() == {
        name: Path("logs") / relative for name, relative in LOG_PATHS.values()
    }

    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    monkeypatch.setenv("AUDIT_LOG_PATH", " ")
    assert get_log_paths() == {
        name: tmp_path / relative for name, relative in LOG_PATHS.values()
    }


def test_gateway_uses_custom_log_paths(db_path, monkeypatch, tmp_path):
    key_path = tmp_path / "master.key"
    key_path.write_bytes(b"k" * 32)
    monkeypatch.setenv("MASTER_KEY_PATH", str(key_path))
    fallback = tmp_path / "fallback"
    monkeypatch.setenv("LOG_DIR", str(fallback))
    paths = {}
    for env in LOG_PATHS:
        path = tmp_path / env.lower() / "custom.log"
        paths[env] = path
        monkeypatch.setenv(env, str(path))

    with TestClient(app) as client:
        assert client.get("/v1/models").status_code == 401

    assert all(path.is_file() for path in paths.values())
    assert "invalid_api_key" in paths["SECURITY_LOG_PATH"].read_text("utf-8")
    assert "gateway_stopped" in paths["SYSTEM_LOG_PATH"].read_text("utf-8")
    assert not fallback.exists()
