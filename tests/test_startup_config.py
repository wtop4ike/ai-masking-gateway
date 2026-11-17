"""Test interface paths and gateway startup errors."""

import os
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from src.config import ConfigError
from src.web.main import app


def test_custom_web_directories(tmp_path):
    static = tmp_path / "assets"
    templates = tmp_path / "pages"
    static.mkdir()
    templates.mkdir()
    (static / "admin.css").write_text("body {}", encoding="utf-8")
    (templates / "login.html").write_text("Custom login", encoding="utf-8")
    (tmp_path / "master.key").write_bytes(b"k" * 32)
    env = dict(
        os.environ,
        STATIC_DIR=str(static),
        TEMPLATES_DIR=str(templates),
        MASTER_KEY_PATH=str(tmp_path / "master.key"),
        DB_PATH=str(tmp_path / "app.sqlite"),
        LOG_DIR=str(tmp_path / "logs"),
    )
    subprocess.run(
        [
            sys.executable,
            "-c",
            "from fastapi.testclient import TestClient\n"
            "from src.web.main import app\n"
            "with TestClient(app) as client:\n"
            "    assert client.get('/').text == 'Custom login'\n"
            "    assert client.get('/static/admin.css').text == 'body {}'\n",
        ],
        env=env,
        check=True,
        timeout=30,
    )


def test_startup_logs_missing_master_key(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "app.sqlite"))
    monkeypatch.delenv("MASTER_KEY_PATH", raising=False)
    with pytest.raises(ConfigError, match="MASTER_KEY_PATH"):
        with TestClient(app):
            pytest.fail("Startup without a key must fail")
    assert "Gateway startup failed" in caplog.text
