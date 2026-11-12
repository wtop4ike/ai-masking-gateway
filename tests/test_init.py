"""Tests for src/database/__init__.py (public API package). Run: pytest -q"""

import src.database as db


def test_package_exports_keys_api():
    for name in (
        "create_key",
        "get_models_allow",
        "set_models_allow",
        "get_secret_used",
        "set_secret_used",
        "set_tokens_limit",
        "revoke_key",
        "get_all_keys",
    ):
        assert hasattr(db, name), f"none {name} in src.database"


def test_package_exports_secrets_api():
    for name in ("use_secret", "get_all_secrets"):
        assert hasattr(db, name), f"none {name} in src.database"


def test_package_exports_connection_api():
    assert hasattr(db, "init_db")


def test_all_contains_everything():
    expected = {
        "init_db",
        "create_key",
        "get_models_allow",
        "set_models_allow",
        "get_secret_used",
        "set_secret_used",
        "set_tokens_limit",
        "revoke_key",
        "get_all_keys",
        "use_secret",
        "get_all_secrets",
    }
    assert expected == set(db.__all__)
