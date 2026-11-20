"""Read the master key file without following symlinks."""

import os
import stat
from pathlib import Path


def read_master_key(path: str | Path) -> bytes:
    """Read a private 32-byte key on POSIX.

    :param path: Path to a regular file owned by the process.
    :returns: 32 key bytes.
    :raises OSError: File unavailable or check unsupported on this platform.
    :raises ValueError: Invalid permissions, owner, file type or length.
    """
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise OSError("The master key file requires POSIX with O_NOFOLLOW")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(Path(path).expanduser(), flags), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o077
        ):
            raise ValueError(
                "The master key file must belong to the user "
                "running the gateway and be accessible only to its owner (e.g., 0600)"
            )
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("The master key file must contain 32 bytes")
    return key
