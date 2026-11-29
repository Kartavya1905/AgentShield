"""Shared state manager.

Committed state lives in SQLite and changes only through load() and commit(). Reserved state is the
reservations table. Observed state is what adapters report. Predicted state (projection()) is
computed in memory and never written back.
"""

import json
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from agentshield.blackbox.store import EventStore
from agentshield.core.canonical import canonical_json
from agentshield.core.db import Database
from agentshield.core.ids import new_id, utcnow
from agentshield.core.schemas import Correlation
from agentshield.twin.engine import simulate_action
from agentshield.twin.graph import validate_state
from agentshield.twin.model import Delta, EnvironmentState, Relationship, Resource, StateError
from agentshield.twin.specs import (
    ActionRegistry,
    BoundAction,
    InvalidActionError,
    UnsupportedActionError,
)

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}")
_ACTIVE = "('active', 'executing')"


def _us(moment: datetime) -> int:
    return (moment - _EPOCH) // timedelta(microseconds=1)


def _from_us(value: int) -> datetime:
    return _EPOCH + timedelta(microseconds=value)


def _marks(n: int) -> str:
    return ", ".join("?" * n)


class StaleStateError(Exception):
    def __init__(self, stale: Mapping[str, tuple[int, int]]) -> None:
        self.stale = dict(stale)
        detail = ", ".join(f"{k} expected v{e} found v{a}" for k, (e, a) in sorted(stale.items()))
        super().__init__(f"stale state: {detail}")


class ReservationConflictError(Exception):
    def __init__(self, action_ids: Iterable[str]) -> None:
        self.action_ids = tuple(action_ids)
        super().__init__("conflicting reservations: " + ", ".join(self.action_ids))


@dataclass(frozen=True)
class Reservation:
    action_id: str
    action: dict[str, Any]
    reads: frozenset[str]
    writes: frozenset[str]
    created_at: datetime
    expires_at: datetime
    status: str


@dataclass(frozen=True)
class CommitResult:
    global_version: int
    versions: dict[str, int]
    pre_hash: str
    post_hash: str


@dataclass(frozen=True)
class Projection:
    state: EnvironmentState
    applied: tuple[str, ...]
    failed: tuple[tuple[str, tuple[str, ...]], ...]


@dataclass(frozen=True)
class Drift:
    key: str
    kind: Literal["missing", "unexpected", "changed"]


class StateManager:
    def __init__(
        self,
        db: Database,
        clock: Callable[[], datetime] = utcnow,
        events: EventStore | None = None,
    ) -> None:
        self._db = db
        self._clock = clock
        # When set, every committed transition is also written to the hash chain, in the same
        # transaction, so replay can rebuild state from tamper-evident records alone.
        self._events = events

    # Committed state

    @staticmethod
    def _read_state(conn: sqlite3.Connection) -> EnvironmentState:
        bodies = conn.execute("SELECT body FROM resources WHERE deleted = 0 ORDER BY key")
        resources = [Resource.model_validate_json(body) for (body,) in bodies]
        rels = conn.execute("SELECT source, relation, target FROM relationships").fetchall()
        return EnvironmentState(
            resources, (Relationship(source=s, relation=r, target=t) for s, r, t in rels)
        )

    @staticmethod
    def _versions(conn: sqlite3.Connection, keys: Iterable[str]) -> dict[str, int]:
        wanted = sorted(set(keys))
        if not wanted:
            return {}
        rows = conn.execute(
            f"SELECT key, version FROM resources WHERE key IN ({_marks(len(wanted))})",  # noqa: S608 - placeholders only
            wanted,
        ).fetchall()
        found = dict(rows)
        return {k: found.get(k, 0) for k in wanted}

    def committed(self) -> EnvironmentState:
        with self._db.read() as conn:
            return self._read_state(conn)

    def versions(self, keys: Iterable[str]) -> dict[str, int]:
        """Current version per key; 0 for never-seen keys. Deleted keys keep their version."""
        with self._db.read() as conn:
            return self._versions(conn, keys)

    def global_version(self) -> int:
        with self._db.read() as conn:
            row = conn.execute("SELECT value FROM state_meta WHERE name = 'global_version'")
            return int(row.fetchone()[0])

    def load(
        self, state: EnvironmentState, *, replace: bool = False, label: str = "system.load"
    ) -> CommitResult:
        errors = validate_state(state)
        if errors:
            raise StateError("; ".join(errors))
        with self._db.transaction() as conn:
            pre = self._read_state(conn)
            if pre.resources and not replace:
                raise StateError("state already loaded; pass replace=True")
            # Every key is bumped (never reset) so decisions made before a reload go stale.
            touched = set(pre.resources) | set(state.resources)
            self._write(conn, pre, state, touched)
            return self._record(conn, label, "load", None, pre, state, touched)

    def commit(
        self, delta: Delta, expected_versions: Mapping[str, int], action_id: str
    ) -> CommitResult:
        """Compare-and-swap commit: every touched key needs an expected version, and every
        expected version (reads included) must still be current."""
        unversioned = delta.touched() - set(expected_versions)
        if unversioned:
            raise StateError("writes without expected versions: " + ", ".join(sorted(unversioned)))
        with self._db.transaction() as conn:
            actual = self._versions(conn, expected_versions)
            stale = {k: (e, actual[k]) for k, e in expected_versions.items() if actual[k] != e}
            if stale:
                raise StaleStateError(stale)
            pre = self._read_state(conn)
            post = pre.apply(delta)
            self._write(conn, pre, post, delta.touched())
            return self._record(conn, action_id, "commit", delta, pre, post, delta.touched())

    @staticmethod
    def _write(
        conn: sqlite3.Connection,
        pre: EnvironmentState,
        post: EnvironmentState,
        touched: Iterable[str],
    ) -> None:
        for key in sorted(touched):
            resource = post.get(key)
            if resource is None:
                conn.execute(
                    "UPDATE resources SET deleted = 1, version = version + 1 "
                    "WHERE key = ? AND deleted = 0",
                    (key,),
                )
            else:
                conn.execute(
                    "INSERT INTO resources (key, body, version, deleted) VALUES (?, ?, 1, 0) "
                    "ON CONFLICT(key) DO UPDATE SET body = excluded.body, "
                    "version = resources.version + 1, deleted = 0",
                    (key, canonical_json(resource).decode()),
                )
        if post.relationships != pre.relationships:
            conn.execute("DELETE FROM relationships")
            conn.executemany(
                "INSERT INTO relationships (source, relation, target) VALUES (?, ?, ?)",
                sorted((r.source, r.relation, r.target) for r in post.relationships),
            )

    def _record(
        self,
        conn: sqlite3.Connection,
        action_id: str,
        kind: str,
        delta: Delta | None,
        pre: EnvironmentState,
        post: EnvironmentState,
        touched: Iterable[str],
    ) -> CommitResult:
        conn.execute("UPDATE state_meta SET value = value + 1 WHERE name = 'global_version'")
        version = conn.execute("SELECT value FROM state_meta WHERE name = 'global_version'")
        global_version = int(version.fetchone()[0])
        pre_hash, post_hash = pre.state_hash(), post.state_hash()
        conn.execute(
            "INSERT INTO transitions (action_id, kind, delta, pre_hash, post_hash, "
            "global_version, ts) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                action_id,
                kind,
                canonical_json(delta).decode() if delta else None,
                pre_hash,
                post_hash,
                global_version,
                self._clock().isoformat(),
            ),
        )
        if self._events is not None:
            self._events.append_in(
                conn,
                "state.transition",
                {
                    "kind": kind,
                    "action_id": action_id,
                    "delta": delta.model_dump(mode="json") if delta else None,
                    "state": post.to_dict() if kind == "load" else None,
                    "pre_hash": pre_hash,
                    "post_hash": post_hash,
                    "global_version": global_version,
                },
                Correlation(action_id=action_id) if _ID.fullmatch(action_id) else Correlation(),
            )
        return CommitResult(global_version, self._versions(conn, touched), pre_hash, post_hash)

    def history(self, after_seq: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        with self._db.read() as conn:
            rows = conn.execute(
                "SELECT seq, action_id, kind, delta, pre_hash, post_hash, global_version, ts "
                "FROM transitions WHERE seq > ? ORDER BY seq LIMIT ?",
                (after_seq, limit),
            ).fetchall()
        cols = (
            "seq",
            "action_id",
            "kind",
            "delta",
            "pre_hash",
            "post_hash",
            "global_version",
            "ts",
        )
        out = [dict(zip(cols, row, strict=True)) for row in rows]
        for item in out:
            item["delta"] = json.loads(item["delta"]) if item["delta"] else None
        return out

    # Reserved state

    def reserve(
        self,
        action_id: str,
        action: BoundAction,
        *,
        ttl: timedelta = timedelta(seconds=30),
        basis: EnvironmentState | None = None,
    ) -> Reservation:
        if ttl <= timedelta(0):
            raise ValueError("ttl must be positive")
        basis = basis or self.committed()
        writes = action.write_set(basis)
        reads = action.read_set(basis) - writes
        now = self._clock()
        with self._db.transaction() as conn:
            self._expire(conn, now)
            conflicts = self._conflicts(conn, reads, writes)
            if conflicts:
                raise ReservationConflictError(conflicts)
            # A deferred action that resumes takes a fresh reservation (and a fresh queue slot).
            conn.execute(
                f"DELETE FROM reservations WHERE action_id = ? AND status NOT IN {_ACTIVE}",  # noqa: S608 - constant
                (action_id,),
            )
            try:
                conn.execute(
                    "INSERT INTO reservations (action_id, action, created_us, expires_us, status) "
                    "VALUES (?, ?, ?, ?, 'active')",
                    (
                        action_id,
                        canonical_json(action.to_dict()).decode(),
                        _us(now),
                        _us(now + ttl),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"reservation {action_id} already exists") from exc
            conn.executemany(
                "INSERT INTO reservation_locks (resource_key, action_id, mode) VALUES (?, ?, ?)",
                [(k, action_id, "write") for k in sorted(writes)]
                + [(k, action_id, "read") for k in sorted(reads)],
            )
        return Reservation(action_id, action.to_dict(), reads, writes, now, now + ttl, "active")

    def conflicts(self, action: BoundAction, basis: EnvironmentState | None = None) -> list[str]:
        basis = basis or self.committed()
        writes = action.write_set(basis)
        with self._db.transaction() as conn:
            self._expire(conn, self._clock())
            return self._conflicts(conn, action.read_set(basis) - writes, writes)

    @staticmethod
    def _conflicts(
        conn: sqlite3.Connection, reads: frozenset[str], writes: frozenset[str]
    ) -> list[str]:
        clauses, params = [], []
        if writes:
            clauses.append(f"l.resource_key IN ({_marks(len(writes))})")
            params.extend(sorted(writes))
        if reads:
            clauses.append(f"(l.resource_key IN ({_marks(len(reads))}) AND l.mode = 'write')")
            params.extend(sorted(reads))
        if not clauses:
            return []
        rows = conn.execute(
            "SELECT l.action_id FROM reservation_locks l "  # noqa: S608 - placeholders only
            "JOIN reservations r ON r.action_id = l.action_id "
            f"WHERE r.status IN {_ACTIVE} AND ({' OR '.join(clauses)}) "
            "GROUP BY l.action_id ORDER BY MIN(r.seq)",
            params,
        )
        return [row[0] for row in rows]

    def _expire(self, conn: sqlite3.Connection, now: datetime) -> None:
        # Only unstarted reservations expire; an executing one must be released explicitly.
        ids = [
            row[0]
            for row in conn.execute(
                "SELECT action_id FROM reservations WHERE status = 'active' AND expires_us <= ?",
                (_us(now),),
            )
        ]
        for action_id in ids:
            conn.execute(
                "UPDATE reservations SET status = 'expired' WHERE action_id = ?", (action_id,)
            )
            conn.execute("DELETE FROM reservation_locks WHERE action_id = ?", (action_id,))

    def mark_executing(self, action_id: str) -> bool:
        with self._db.transaction() as conn:
            self._expire(conn, self._clock())
            cur = conn.execute(
                "UPDATE reservations SET status = 'executing' "
                "WHERE action_id = ? AND status = 'active'",
                (action_id,),
            )
            return cur.rowcount == 1

    def release(
        self, action_id: str, status: Literal["released", "committed"] = "released"
    ) -> bool:
        with self._db.transaction() as conn:
            cur = conn.execute(
                f"UPDATE reservations SET status = ? WHERE action_id = ? AND status IN {_ACTIVE}",  # noqa: S608 - constant
                (status, action_id),
            )
            conn.execute("DELETE FROM reservation_locks WHERE action_id = ?", (action_id,))
            return cur.rowcount == 1

    def release_all(self) -> int:
        """Release every pending reservation (used when the environment is reset)."""
        with self._db.transaction() as conn:
            cur = conn.execute(
                f"UPDATE reservations SET status = 'released' WHERE status IN {_ACTIVE}"  # noqa: S608 - constant
            )
            conn.execute("DELETE FROM reservation_locks")
            return cur.rowcount

    def _active(self, conn: sqlite3.Connection) -> list[Reservation]:
        self._expire(conn, self._clock())
        rows = conn.execute(
            "SELECT action_id, action, created_us, expires_us, status FROM reservations "  # noqa: S608 - constant
            f"WHERE status IN {_ACTIVE} ORDER BY seq"
        ).fetchall()
        locks: dict[str, dict[str, set[str]]] = {}
        for key, action_id, mode in conn.execute(
            "SELECT resource_key, action_id, mode FROM reservation_locks"
        ):
            locks.setdefault(action_id, {"read": set(), "write": set()})[mode].add(key)
        out = []
        for action_id, action, created, expires, status in rows:
            held = locks.get(action_id, {"read": set(), "write": set()})
            out.append(
                Reservation(
                    action_id,
                    json.loads(action),
                    frozenset(held["read"]),
                    frozenset(held["write"]),
                    _from_us(created),
                    _from_us(expires),
                    status,
                )
            )
        return out

    def active_reservations(self) -> list[Reservation]:
        with self._db.transaction() as conn:
            return self._active(conn)

    # Predicted state

    def projection(self, registry: ActionRegistry, exclude: Iterable[str] = ()) -> Projection:
        """Committed state plus the effects of active reservations, in reservation order."""
        with self._db.transaction() as conn:
            state = self._read_state(conn)
            skip = set(exclude)
            reservations = [r for r in self._active(conn) if r.action_id not in skip]
        applied: list[str] = []
        failed: list[tuple[str, tuple[str, ...]]] = []
        for res in reservations:
            try:
                bound = registry.bind(**res.action)
            except (UnsupportedActionError, InvalidActionError) as exc:
                failed.append((res.action_id, (str(exc),)))
                continue
            step, new_state = simulate_action(state, bound)
            if step.ok:
                state = new_state
                applied.append(res.action_id)
            else:
                failed.append((res.action_id, step.failures))
        return Projection(state, tuple(applied), tuple(failed))

    # Observed state

    def record_observed(self, observed: EnvironmentState) -> None:
        now = self._clock().isoformat()
        with self._db.transaction() as conn:
            conn.execute("DELETE FROM observed")
            conn.executemany(
                "INSERT INTO observed (key, body, observed_at) VALUES (?, ?, ?)",
                [
                    (k, canonical_json(r).decode(), now)
                    for k, r in sorted(observed.resources.items())
                ],
            )

    def observed(self) -> dict[str, Resource]:
        with self._db.read() as conn:
            rows = conn.execute("SELECT key, body FROM observed ORDER BY key").fetchall()
        return {k: Resource.model_validate_json(body) for k, body in rows}

    def reconcile(self, observed: EnvironmentState) -> list[Drift]:
        """Record what the adapter reports and list where it differs from committed state."""
        self.record_observed(observed)
        committed = self.committed()
        drifts: list[Drift] = []
        for key in sorted(set(committed.resources) | set(observed.resources)):
            mine, theirs = committed.get(key), observed.get(key)
            if theirs is None:
                drifts.append(Drift(key, "missing"))
            elif mine is None:
                drifts.append(Drift(key, "unexpected"))
            elif mine != theirs:
                drifts.append(Drift(key, "changed"))
        return drifts

    def adopt(
        self, observed: EnvironmentState, keys: Iterable[str], action_id: str
    ) -> CommitResult | None:
        """Trusted reconciliation: make committed state match what the environment reports for
        `keys`. Bypasses CAS on purpose (reality wins) but still bumps versions and is recorded."""
        keys = sorted(set(keys))
        if not keys:
            return None
        with self._db.transaction() as conn:
            pre = self._read_state(conn)
            delta = Delta(
                upserts=tuple(observed.get(k) for k in keys if observed.get(k) is not None),
                deletes=tuple(k for k in keys if observed.get(k) is None and pre.get(k)),
            )
            post = pre.apply(delta)
            self._write(conn, pre, post, keys)
            return self._record(conn, action_id, "reconcile", delta, pre, post, keys)

    # Snapshots and policy versions

    def snapshot(self, label: str) -> str:
        snapshot_id = new_id("snap")
        with self._db.transaction() as conn:
            state = self._read_state(conn)
            gv = conn.execute("SELECT value FROM state_meta WHERE name = 'global_version'")
            conn.execute(
                "INSERT INTO snapshots (snapshot_id, label, state, state_hash, global_version, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    snapshot_id,
                    label,
                    canonical_json(state.to_dict()).decode(),
                    state.state_hash(),
                    int(gv.fetchone()[0]),
                    self._clock().isoformat(),
                ),
            )
        return snapshot_id

    def snapshot_state(self, snapshot_id: str) -> EnvironmentState:
        with self._db.read() as conn:
            row = conn.execute(
                "SELECT state, state_hash FROM snapshots WHERE snapshot_id = ?", (snapshot_id,)
            ).fetchone()
        if row is None:
            raise StateError(f"unknown snapshot {snapshot_id}")
        state = EnvironmentState.from_dict(json.loads(row[0]))
        if state.state_hash() != row[1]:
            raise StateError(f"snapshot {snapshot_id} failed integrity check")
        return state

    def restore(self, snapshot_id: str) -> CommitResult:
        state = self.snapshot_state(snapshot_id)
        return self.load(state, replace=True, label=f"system.restore.{snapshot_id}")

    def record_policy_version(self, policy_set: str, version: str, document: dict) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO policy_versions (version, policy_set, document, "
                "recorded_at) VALUES (?, ?, ?, ?)",
                (version, policy_set, canonical_json(document).decode(), self._clock().isoformat()),
            )
