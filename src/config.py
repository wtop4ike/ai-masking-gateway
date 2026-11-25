"""Application settings and SQLite database path."""

from __future__ import annotations

import os
import re
from pathlib import Path

_LOGIN_RE = re.compile(r"^[a-zA-Z0-9_-]+$")


class ConfigError(ValueError):
    """Missing or invalid required setting."""


def get_required_env(key: str, default=None):
    """Read an environment variable and trim whitespace.

    :param key: Environment variable name.
    :param default: Fallback value for an unset variable.
    :returns: Variable value or default.
    :raises ConfigError: Required variable missing.
    """
    value = os.environ.get(key)
    if value is None:
        if default is None:
            raise ConfigError(f"Missing required env var: {key}")
        return default
    return value.strip()


def _fail(msg: str):
    """Raise an exception explaining the configuration error.

    :param msg: Error message.
    :returns: Never returns to the caller.
    :raises ConfigError: Always, with the supplied message.
    """
    raise ConfigError(msg)


def validate_config() -> dict:
    """Validate application and SQLite settings database path.

    :returns: Validated settings dictionary.
    :raises ConfigError: Missing or invalid settings.
    """
    db_path = get_required_env("DB_PATH")
    admin_login = get_required_env("ADMIN_LOGIN")
    admin_password_hash = get_required_env("ADMIN_PASSWORD_HASH")
    master_key_path = get_required_env("MASTER_KEY_PATH")
    if len(admin_login) < 3:
        _fail(f"ADMIN_LOGIN too short (min 3 chars): {admin_login!r}")
    if not _LOGIN_RE.match(admin_login):
        _fail(f"ADMIN_LOGIN has invalid characters: {admin_login!r}")
    if len(admin_password_hash) < 60:
        _fail("ADMIN_PASSWORD_HASH must be at least 60 chars (bcrypt/argon2)")
    try:
        Path(db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        _fail(f"DB_PATH parent cannot be created: {e}")
    mk = Path(master_key_path).expanduser()
    if not mk.is_file():
        _fail(f"MASTER_KEY_PATH does not exist: {master_key_path}")
    try:
        size = mk.stat().st_size
    except OSError as e:
        _fail(f"MASTER_KEY_PATH not readable: {e}")
    if size != 32:
        _fail(f"MASTER_KEY_PATH must be exactly 32 bytes, got {size}")

    return {
        "DB_PATH": db_path,
        "ADMIN_LOGIN": admin_login,
        "ADMIN_PASSWORD_HASH": admin_password_hash,
        "MASTER_KEY_PATH": master_key_path,
    }


def get_config() -> dict:
    """Return validated application configuration.

    :returns: Dictionary of application and SQLite settings.
    :raises ConfigError: Configuration validation failed.
    """
    return validate_config()


def get_upstream_proxy_url() -> str | None:
    """Read the optional proxy URL for outbound API requests.

    :returns: URL from UPSTREAM_PROXY_URL or None for a direct connection.
    """
    return get_required_env("UPSTREAM_PROXY_URL", "") or None


def get_log_paths() -> dict[str, Path]:
    """Read three log paths with fallbacks under LOG_DIR.

    :returns: Audit, incident and system log paths.
    """
    log_dir = Path(get_required_env("LOG_DIR", "logs") or "logs")
    defaults = {
        "audit_path": ("AUDIT_LOG_PATH", "audit/audit.log"),
        "security_path": ("SECURITY_LOG_PATH", "security/security.log"),
        "system_path": ("SYSTEM_LOG_PATH", "system/system.log"),
    }
    return {
        name: Path(get_required_env(env, "") or log_dir / relative)
        for name, (env, relative) in defaults.items()
    }
