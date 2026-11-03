"""Application settings and SQLite database path."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

_LOGIN_RE = re.compile(r"^[a-zA-Z0-9_-]+$")

_ALL_KEYS = (
    "APP_HOST",
    "APP_PORT",
    "DB_PATH",
    "ADMIN_LOGIN",
    "ADMIN_PASSWORD_HASH",
    "MASTER_KEY_PATH",
)


def get_required_env(key: str, default=None):
    """Read an environment variable and trim whitespace.

    @param key: Environment variable name.
    @param default: Fallback value for an unset variable.
    @return: Variable value or default.
    @raise SystemExit: Required variable missing.
    """
    value = os.environ.get(key)
    if value is None:
        if default is None:
            print(f"FATAL: Missing required env var: {key}", file=sys.stderr)
            sys.exit(1)
        return default
    return value.strip()


def _fail(msg: str):
    """Print the configuration error and exit.

    @param msg: Error message.
    @raise SystemExit: Exit with code 1.
    """
    print(f"FATAL: {msg}", file=sys.stderr)
    sys.exit(1)


def validate_config() -> dict:
    """Validate application and SQLite settings database path.

    @return: Validated settings dictionary.
    @raise SystemExit: Missing or invalid settings.
    """
    app_host = get_required_env("APP_HOST", default="0.0.0.0")
    app_port_raw = get_required_env("APP_PORT")
    db_path = get_required_env("DB_PATH")
    admin_login = get_required_env("ADMIN_LOGIN")
    admin_password_hash = get_required_env("ADMIN_PASSWORD_HASH")
    master_key_path = get_required_env("MASTER_KEY_PATH")
    try:
        app_port = int(app_port_raw)
    except ValueError:
        _fail(f"APP_PORT must be an integer, got: {app_port_raw!r}")
    if not (1 <= app_port <= 65535):

        _fail(f"APP_PORT out of range 1..65535: {app_port}")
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
        "APP_HOST": app_host,
        "APP_PORT": app_port,
        "DB_PATH": db_path,
        "ADMIN_LOGIN": admin_login,
        "ADMIN_PASSWORD_HASH": admin_password_hash,
        "MASTER_KEY_PATH": master_key_path,
    }


def get_config() -> dict:
    """Return validated application configuration.

    @return: Dictionary of application and SQLite settings.
    @raise SystemExit: Configuration validation failed.
    """
    return validate_config()
