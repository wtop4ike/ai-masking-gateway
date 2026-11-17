"""Generate a bcrypt hash of the administrator password."""

from getpass import getpass

import bcrypt


def generate_password_hash(password: str) -> str:
    """Generate a bcrypt password hash with a random salt.

    :param password: Password string.
    :returns: bcrypt hash as an ASCII string.
    """
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt()
    password_hash = bcrypt.hashpw(password_bytes, salt)
    return password_hash.decode("ascii")


password = getpass("Administrator password: ")
password_hash = generate_password_hash(password)
print(password_hash)
