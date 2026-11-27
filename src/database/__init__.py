"""Client key, secret and schema operations in SQLite."""

from .connection import init_db
from .keys_dao import (
    create_key,
    get_all_keys,
    get_models_allow,
    get_secret_used,
    revoke_key,
    set_models_allow,
    set_secret_used,
    set_tokens_limit,
)
from .secrets_dao import get_all_secrets, use_secret

__all__ = [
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
]
