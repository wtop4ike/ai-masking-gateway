"""Authenticated encryption of service settings SQLite."""

import hmac
from os import urandom

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import get_required_env
from ..master_key import read_master_key


def settings_cipher() -> AESGCM:
    """Return a cipher with a dedicated settings key SQLite.

    :returns: Instance of AES-GCM.
    """
    master = read_master_key(get_required_env("MASTER_KEY_PATH"))
    return AESGCM(hmac.digest(master, b"gateway-settings-v1", "sha256"))


def seal(value: str, *context: str) -> bytes:
    """Encrypt a setting bound to its storage location.

    :param value: Original text.
    :param context: Field name and record IDs.
    :returns: Single-use nonce and encrypted value.
    """
    nonce = urandom(12)
    return nonce + settings_cipher().encrypt(
        nonce, value.encode("utf-8"), repr(context).encode("utf-8")
    )


def unseal(blob: bytes, *context: str) -> str:
    """Decrypt and authenticate a setting.

    :param blob: Result of seal.
    :param context: Encryption context.
    :returns: Decrypted text.
    """
    return (
        settings_cipher()
        .decrypt(blob[:12], blob[12:], repr(context).encode("utf-8"))
        .decode("utf-8")
    )
