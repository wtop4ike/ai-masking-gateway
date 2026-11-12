import asyncio

import pytest

from src.database.init import init_db


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    path = tmp_path / "test.sqlite"
    monkeypatch.setenv("DB_PATH", str(path))
    asyncio.run(init_db(str(path)))
    return str(path)
