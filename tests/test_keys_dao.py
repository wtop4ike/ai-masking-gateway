"""Tests for src/database/keys.py. Run: pytest -q"""

import asyncio
from hashlib import sha256

from src.database import keys_dao as keys


def test_create_key_defaults(db_path):
    async def _run():
        await keys.create_key("k1")
        return await keys.get_all_keys()

    k = asyncio.run(_run())[sha256(b"k1").hexdigest()]
    assert k["tokens_used"] == 0
    assert k["tokens_limits"] == -1
    assert k["models_allow"] == []
    assert k["secret_used"] == []
    assert k["revoke"] is False


def test_create_key_with_optional_fields(db_path):
    async def _run():
        await keys.create_key(
            "k1", tokens_limits=100, models_allow=["gpt-4"], secret_used=["s1"]
        )
        return await keys.get_all_keys()

    k = asyncio.run(_run())[sha256(b"k1").hexdigest()]
    assert k["tokens_limits"] == 100
    assert k["models_allow"] == ["gpt-4"]
    assert k["secret_used"] == ["s1"]


def test_set_and_get_models_allow(db_path):
    async def _run():
        await keys.create_key("k1")
        await keys.set_models_allow("k1", ["a", "b"])
        return await keys.get_models_allow("k1")

    assert asyncio.run(_run()) == ["a", "b"]


def test_get_models_allow_missing(db_path):
    assert asyncio.run(keys.get_models_allow("nope")) == []


def test_set_and_get_secret_used(db_path):
    async def _run():
        await keys.create_key("k1")
        await keys.set_secret_used("k1", ["s1", "s2"])
        return await keys.get_secret_used("k1")

    assert asyncio.run(_run()) == ["s1", "s2"]


def test_set_tokens_limit(db_path):
    async def _run():
        await keys.create_key("k1")
        await keys.set_tokens_limit("k1", 42)
        return await keys.get_all_keys()

    assert (
        asyncio.run(_run())[sha256(b"k1").hexdigest()]["tokens_limits"] == 42
    )


def test_revoke_key(db_path):
    async def _run():
        await keys.create_key("k1")
        await keys.revoke_key("k1")
        return await keys.get_all_keys()

    assert asyncio.run(_run())[sha256(b"k1").hexdigest()]["revoke"] is True


def test_get_all_keys_multiple(db_path):
    async def _run():
        await keys.create_key("k1")
        await keys.create_key("k2")
        return await keys.get_all_keys()

    assert set(asyncio.run(_run())) == {
        sha256(token).hexdigest() for token in (b"k1", b"k2")
    }
