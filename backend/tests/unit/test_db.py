import sqlite3

import pytest

from agentshield.core.migrations import MIGRATIONS


def test_migrate_is_idempotent(db):
    assert db.migrate() == db.migrate() == len(MIGRATIONS)


def test_transaction_rolls_back_on_error(db):
    with pytest.raises(RuntimeError), db.transaction() as conn:
        conn.execute("INSERT INTO schema_migrations VALUES (99, 'x')")
        raise RuntimeError("boom")
    with db.read() as conn:
        assert conn.execute("SELECT 1 FROM schema_migrations WHERE version = 99").fetchone() is None


def test_nested_transaction_is_rejected(db):
    with pytest.raises(sqlite3.OperationalError), db.transaction(), db.transaction():
        pass
