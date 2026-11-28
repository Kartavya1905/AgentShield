import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentshield.blackbox.redaction import REDACTED
from agentshield.blackbox.store import EventStore, record_hash
from agentshield.core.db import Database


def fill(events, n=5):
    return [events.append("test.event", {"i": i}) for i in range(n)]


def tamper(db, sql, params=()):
    """Simulates an attacker with file access: drops the guard triggers, then edits rows."""
    with db.transaction() as conn:
        conn.execute("DROP TRIGGER IF EXISTS events_append_only_update")
        conn.execute("DROP TRIGGER IF EXISTS events_append_only_delete")
        conn.execute(sql, params)


def test_intact_chain_verifies(events):
    written = fill(events)
    result = events.verify()
    assert result.ok and result.checked == 5
    assert result.head.event_hash == written[-1].event_hash


def test_triggers_block_update_and_delete(db, events):
    fill(events, 2)
    for sql in ("UPDATE events SET payload = '{}' WHERE seq = 1", "DELETE FROM events"):
        with pytest.raises(sqlite3.DatabaseError), db.transaction() as conn:
            conn.execute(sql)


def test_modified_payload_detected(db, events):
    fill(events)
    tamper(db, "UPDATE events SET payload = ? WHERE seq = 3", ('{"i":99}',))
    result = events.verify()
    assert not result.ok and result.error_seq == 3 and result.reason == "hash mismatch"


def test_rehashed_forgery_breaks_next_link(db, events):
    fill(events)
    with db.read() as conn:
        row = conn.execute(
            "SELECT event_id, event_type, ts, correlation, prev_hash FROM events WHERE seq = 3"
        ).fetchone()
    forged = record_hash(
        {
            "seq": 3,
            "event_id": row[0],
            "event_type": row[1],
            "timestamp": row[2],
            "correlation": json.loads(row[3]),
            "payload": {"i": 99},
            "prev_hash": row[4],
        }
    )
    tamper(
        db, "UPDATE events SET payload = ?, event_hash = ? WHERE seq = 3", ('{"i":99}', forged)
    )
    result = events.verify()
    assert not result.ok and result.error_seq == 4 and result.reason == "broken link"


def test_reordered_payloads_detected(db, events):
    fill(events)
    tamper(
        db,
        "UPDATE events SET payload = CASE seq WHEN 2 THEN '{\"i\":2}' ELSE '{\"i\":1}' END "
        "WHERE seq IN (2, 3)",
    )
    result = events.verify()
    assert not result.ok and result.error_seq == 2


def test_deleted_middle_event_detected(db, events):
    fill(events)
    tamper(db, "DELETE FROM events WHERE seq = 3")
    result = events.verify()
    assert not result.ok and result.error_seq == 3 and result.reason == "sequence gap"


def test_truncation_detected_only_with_anchor(db, events):
    fill(events)
    anchor = events.head()
    tamper(db, "DELETE FROM events WHERE seq = 5")
    assert events.verify().ok
    result = events.verify(expected_head=anchor)
    assert not result.ok and result.reason == "truncated"


def test_secrets_are_redacted_before_storage(db, events):
    secret = "s3cr3t-value-xyz"
    events.append(
        "test.event",
        {"api_key": secret, "nested": {"note": f"Bearer {secret}"}, "keep": 1},
    )
    with db.read() as conn:
        stored = conn.execute("SELECT payload FROM events").fetchone()[0]
    assert secret not in stored
    assert json.loads(stored) == {"api_key": REDACTED, "nested": {"note": REDACTED}, "keep": 1}


def test_concurrent_appends_keep_chain_valid(events):
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda i: events.append("test.event", {"i": i}), range(200)))
    result = events.verify()
    assert result.ok and result.checked == 200


@settings(max_examples=25, deadline=None)
@given(st.lists(st.dictionaries(st.text(max_size=8), st.integers() | st.text()), max_size=10))
def test_any_appended_sequence_verifies(payloads):
    db = Database(":memory:")
    db.migrate()
    store = EventStore(db)
    for payload in payloads:
        store.append("test.event", payload)
    result = store.verify()
    db.close()
    assert result.ok and result.checked == len(payloads)
