"""Test master key loading."""

import pytest

from src.master_key import read_master_key


def test_read_master_key(tmp_path):
    """Read an accessible file and validate key length."""
    key_file = tmp_path / "master.key"
    key_file.write_bytes(b"k" * 32)
    key_file.chmod(0o644)
    assert read_master_key(key_file) == b"k" * 32
    key_file.write_bytes(b"short")
    with pytest.raises(ValueError, match="32 bytes"):
        read_master_key(key_file)
