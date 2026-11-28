"""Append-only, SHA-256 hash-chained event store. Tamper-evident, not immutable: anyone with
write access to the file can rewrite it, and truncation is only detectable against an anchor."""

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from agentshield.blackbox.redaction import redact
from agentshield.core.canonical import CanonicalError, canonical_json, sha256_hex
from agentshield.core.db import Database
from agentshield.core.ids import new_id, utcnow
from agentshield.core.schemas import Correlation, Event

GENESIS_HASH = "0" * 64
_DOMAIN = b"agentshield/event/v1\x00"


def record_hash(record: dict[str, Any]) -> str:
    return sha256_hex(_DOMAIN + canonical_json(record))


@dataclass(frozen=True)
class ChainHead:
    seq: int
    event_hash: str


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    checked: int
    head: ChainHead
    error_seq: int | None = None
    reason: str | None = None


class EventStore:
    def __init__(self, db: Database, redactor: Callable[[Any], Any] = redact) -> None:
        self._db = db
        self._redactor = redactor

    def append(
        self,
        event_type: str,
        payload: dict[str, Any] | None = None,
        correlation: Correlation | None = None,
    ) -> Event:
        clean = self._redactor(payload or {})
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq, prev = (row[0] + 1, row[1]) if row else (1, GENESIS_HASH)
            draft = Event.model_validate(
                {
                    "seq": seq,
                    "event_id": new_id("evt"),
                    "event_type": event_type,
                    "timestamp": utcnow(),
                    "correlation": correlation or Correlation(),
                    "payload": clean,
                    "prev_hash": prev,
                    "event_hash": GENESIS_HASH,
                }
            )
            record = draft.chain_record()
            event = draft.model_copy(update={"event_hash": record_hash(record)})
            conn.execute(
                "INSERT INTO events (seq, event_id, event_type, ts, correlation, payload, "
                "prev_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    seq,
                    event.event_id,
                    event.event_type,
                    record["timestamp"],
                    canonical_json(record["correlation"]).decode(),
                    canonical_json(record["payload"]).decode(),
                    prev,
                    event.event_hash,
                ),
            )
        return event

    def head(self) -> ChainHead:
        with self._db.read() as conn:
            row = conn.execute(
                "SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return ChainHead(row[0], row[1]) if row else ChainHead(0, GENESIS_HASH)

    def verify(self, expected_head: ChainHead | None = None) -> VerificationResult:
        """Recompute the chain from the stored text, never from re-serialized models."""
        prev, expected_seq = GENESIS_HASH, 1
        with self._db.read() as conn:
            rows = conn.execute(
                "SELECT seq, event_id, event_type, ts, correlation, payload, prev_hash, "
                "event_hash FROM events ORDER BY seq"
            )
            for seq, event_id, event_type, ts, correlation, payload, prev_hash, stored in rows:
                if seq != expected_seq:
                    return self._fail(expected_seq, prev, "sequence gap")
                if prev_hash != prev:
                    return self._fail(seq, prev, "broken link")
                try:
                    computed = record_hash(
                        {
                            "seq": seq,
                            "event_id": event_id,
                            "event_type": event_type,
                            "timestamp": ts,
                            "correlation": json.loads(correlation),
                            "payload": json.loads(payload),
                            "prev_hash": prev_hash,
                        }
                    )
                except (ValueError, CanonicalError):
                    return self._fail(seq, prev, "malformed record")
                if computed != stored:
                    return self._fail(seq, prev, "hash mismatch")
                prev, expected_seq = stored, expected_seq + 1
        head = ChainHead(expected_seq - 1, prev)
        if expected_head is not None and head != expected_head:
            reason = "truncated" if head.seq < expected_head.seq else "head mismatch"
            return VerificationResult(False, head.seq, head, head.seq + 1, reason)
        return VerificationResult(True, head.seq, head)

    @staticmethod
    def _fail(seq: int, prev: str, reason: str) -> VerificationResult:
        return VerificationResult(False, seq - 1, ChainHead(seq - 1, prev), seq, reason)
