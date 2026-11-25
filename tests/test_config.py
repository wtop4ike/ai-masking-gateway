"""Tests for src/config.py. Run: pytest -q"""

import bcrypt
import pytest

from src import config as cfg
from src.hash_password import generate_password_hash


def _set_valid(monkeypatch, tmp_path):
    key_file = tmp_path / "master.key"
    key_file.write_bytes(b"k" * 32)

    monkeypatch.setenv("DB_PATH", str(tmp_path / "data" / "gateway.db"))
    monkeypatch.setenv("ADMIN_LOGIN", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", "$2b$12$" + "a" * 53)
    monkeypatch.setenv("MASTER_KEY_PATH", str(key_file))


def test_missing_required_var_raises(monkeypatch, tmp_path):
    _set_valid(monkeypatch, tmp_path)
    monkeypatch.delenv("ADMIN_PASSWORD_HASH", raising=False)

    with pytest.raises(cfg.ConfigError, match="ADMIN_PASSWORD_HASH"):
        cfg.validate_config()


def test_short_admin_login_raises(monkeypatch, tmp_path):
    _set_valid(monkeypatch, tmp_path)
    monkeypatch.setenv("ADMIN_LOGIN", "ab")

    with pytest.raises(cfg.ConfigError, match="ADMIN_LOGIN"):
        cfg.validate_config()


def test_valid_config_returns_dict(monkeypatch, tmp_path):
    _set_valid(monkeypatch, tmp_path)

    config = cfg.get_config()

    assert isinstance(config, dict)
    assert config["DB_PATH"] == str(tmp_path / "data" / "gateway.db")
    assert len(config["ADMIN_PASSWORD_HASH"]) >= 60
    assert config["ADMIN_LOGIN"] == "admin"


def test_get_config_requires_database_path(monkeypatch, tmp_path):
    _set_valid(monkeypatch, tmp_path)
    monkeypatch.delenv("DB_PATH")

    with pytest.raises(cfg.ConfigError, match="DB_PATH"):
        cfg.get_config()


def test_password_hash():
    hashed = generate_password_hash("test-pass")
    assert bcrypt.checkpw(b"test-pass", hashed.encode())
    for invalid in ("", "a" * 73):
        with pytest.raises(ValueError):
            generate_password_hash(invalid)
