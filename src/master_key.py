"""Reading the gateway master key."""

from pathlib import Path


def read_master_key(path: str | Path) -> bytes:
    """Read the master key from a file.

    :param path: Key file path.
    :returns: 32 key bytes.
    :raises OSError: File unavailable.
    :raises ValueError: Key length differs from 32 bytes.
    """
    with Path(path).expanduser().open("rb") as stream:
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("The master key file must contain 32 bytes")
    return key
