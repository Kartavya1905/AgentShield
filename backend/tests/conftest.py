import pytest

from agentshield.blackbox.store import EventStore
from agentshield.core.db import Database


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "test.db")
    database.migrate()
    yield database
    database.close()


@pytest.fixture
def events(db):
    return EventStore(db)
