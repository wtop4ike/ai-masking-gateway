"""Tests for src/config.py. Run: pytest -q"""

import pytest

from src import config as cfg


def _set_valid(monkeypatch, tmp_path):
    key_file = tmp_path / "master.key"
    key_file.write_bytes(b"k" * 32)

    monkeypatch.setenv("DB_PATH", str(tmp_path / "data" / "gateway.db"))
    monkeypatch.setenv("ADMIN_LOGIN", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", "$2b$12$" + "a" * 53)  # len == 60
    monkeypatch.setenv("MASTER_KEY_PATH", str(key_file))


def test_missing_required_var_exits(monkeypatch, tmp_path, capsys):
    _set_valid(monkeypatch, tmp_path)
    monkeypatch.delenv("ADMIN_PASSWORD_HASH", raising=False)

    with pytest.raises(SystemExit):
        cfg.validate_config()

    assert "ADMIN_PASSWORD_HASH" in capsys.readouterr().err


def test_short_admin_login_exits(monkeypatch, tmp_path, capsys):
    _set_valid(monkeypatch, tmp_path)
    monkeypatch.setenv("ADMIN_LOGIN", "ab")

    with pytest.raises(SystemExit):
        cfg.validate_config()

    assert "LOGIN" in capsys.readouterr().err.upper()


def test_valid_config_returns_dict(monkeypatch, tmp_path):
    _set_valid(monkeypatch, tmp_path)

    config = cfg.get_config()

    assert isinstance(config, dict)
    assert config["DB_PATH"] == str(tmp_path / "data" / "gateway.db")
    assert len(config["ADMIN_PASSWORD_HASH"]) >= 60
    assert config["ADMIN_LOGIN"] == "admin"
