"""Generate a bcrypt hash of the administrator password."""

from getpass import getpass

import bcrypt


def generate_password_hash(password: str) -> str:
    """Generate a bcrypt password hash with a random salt.

    :param password: Password string.
    :returns: bcrypt hash as an ASCII string.
    """
    password_bytes = password.encode("utf-8")
    if not 1 <= len(password_bytes) <= 72:
        raise ValueError("Password length must be from 1 to 72 bytes")
    salt = bcrypt.gensalt()
    password_hash = bcrypt.hashpw(password_bytes, salt)
    return password_hash.decode("ascii")


if __name__ == "__main__":
    try:
        print(generate_password_hash(getpass("Administrator password: ")))
    except (OSError, ValueError, EOFError, KeyboardInterrupt):
        raise SystemExit("Password input error") from None
