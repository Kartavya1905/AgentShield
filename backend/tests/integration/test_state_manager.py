from datetime import UTC, datetime, timedelta

import pytest
from support.mini_env import MINI_POLICY, MiniAdapter, initial_state

from agentshield.policy.registry import PolicyRegistry
from agentshield.state.manager import (
    ReservationConflictError,
    StaleStateError,
    StateManager,
)
from agentshield.twin.engine import simulate_action
from agentshield.twin.model import Delta, EnvironmentState, Resource, StateError

ADAPTER = MiniAdapter()


class Clock:
    def __init__(self):
        self.now = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def sm(db, clock):
    manager = StateManager(db, clock)
    manager.load(initial_state())
    return manager


def act(op, rid, kind="server", **params):
    return ADAPTER.normalize("mini", op, {"resource_type": kind, "resource_id": rid}, params)


def delta_for(sm, action):
    step, _ = simulate_action(sm.committed(), action)
    assert step.ok
    return step.delta


def test_load_round_trip_and_single_load(sm):
    assert sm.committed() == initial_state()
    with pytest.raises(StateError):
        sm.load(initial_state())


def test_commit_bumps_versions_and_records_history(sm):
    action = act("stop_server", "s1")
    result = sm.commit(delta_for(sm, action), {"server:s1": 1}, "act-1")
    assert result.versions == {"server:s1": 2}
    assert sm.committed().get("server:s1").status == "stopped"
    assert sm.history()[-1]["action_id"] == "act-1"
    assert sm.global_version() == 2


def test_stale_commit_rejected_without_side_effects(sm):
    delta = delta_for(sm, act("stop_server", "s1"))
    sm.commit(delta, {"server:s1": 1}, "first")
    before = sm.committed().state_hash()
    with pytest.raises(StaleStateError):
        sm.commit(delta, {"server:s1": 1}, "second")
    with pytest.raises(StaleStateError):
        sm.commit(delta_for(sm, act("set_cost", "s2", cost=1)), {"server:s2": 1, "db:main": 9}, "x")
    assert sm.committed().state_hash() == before


def test_unversioned_writes_rejected(sm):
    with pytest.raises(StateError):
        sm.commit(delta_for(sm, act("stop_server", "s1")), {}, "x")


def test_delete_then_recreate_keeps_versions_increasing(sm):
    sm.commit(Delta(deletes=("backup:b1",)), {"backup:b1": 1}, "del")
    assert sm.versions(["backup:b1"]) == {"backup:b1": 2}
    with pytest.raises(StaleStateError):
        sm.commit(
            Delta(upserts=(Resource(resource_type="backup", resource_id="b1"),)),
            {"backup:b1": 0},
            "stale-create",
        )
    sm.commit(
        Delta(upserts=(Resource(resource_type="backup", resource_id="b1"),)),
        {"backup:b1": 2},
        "new",
    )
    assert sm.versions(["backup:b1"]) == {"backup:b1": 3}


def test_reservation_conflicts(sm):
    sm.reserve("a1", act("stop_server", "s1"))
    with pytest.raises(ReservationConflictError) as err:
        sm.reserve("a2", act("set_cost", "s1", cost=1))
    assert err.value.action_ids == ("a1",)
    sm.reserve("a3", act("stop_server", "s2"))
    assert [r.action_id for r in sm.active_reservations()] == ["a1", "a3"]
    assert sm.release("a1") and not sm.release("a1")
    sm.reserve("a2", act("set_cost", "s1", cost=1))
    with pytest.raises(ValueError):
        sm.reserve("a2", act("stop_server", "s3"))


def test_read_write_conflict_through_declared_reads(db, clock):
    from agentshield.twin.specs import ActionRegistry, ActionSpec

    reads_db = ActionSpec(
        "mini", "audit", "server", lambda *_: Delta(), reads=lambda *_: {"db:main"}
    )
    reg = ActionRegistry([reads_db, *ADAPTER.registry.specs()])
    sm = StateManager(db, clock)
    sm.load(initial_state())
    target = {"resource_type": "server", "resource_id": "s1"}
    sm.reserve("reader", reg.bind("mini", "audit", target))
    sm.reserve("reader2", reg.bind("mini", "audit", {**target, "resource_id": "s2"}))
    with pytest.raises(ReservationConflictError):
        sm.reserve(
            "writer", reg.bind("mini", "delete_db", {"resource_type": "db", "resource_id": "main"})
        )


def test_reservations_expire_but_executing_ones_do_not(sm, clock):
    sm.reserve("a1", act("stop_server", "s1"), ttl=timedelta(seconds=5))
    sm.reserve("a2", act("stop_server", "s2"), ttl=timedelta(seconds=5))
    assert sm.mark_executing("a2")
    clock.now += timedelta(seconds=6)
    assert [r.action_id for r in sm.active_reservations()] == ["a2"]
    assert not sm.mark_executing("a1")
    sm.reserve("a3", act("set_cost", "s1", cost=1))


def test_projection_applies_reservations_without_writing(sm):
    sm.reserve("a1", act("stop_server", "s1"))
    sm.reserve("a2", act("stop_server", "s2"))
    before = sm.committed().state_hash()
    projection = sm.projection(ADAPTER.registry)
    assert projection.applied == ("a1", "a2") and not projection.failed
    assert projection.state.get("server:s2").status == "stopped"
    report = PolicyRegistry()
    report.load(MINI_POLICY)
    violations = report.evaluate(sm.committed(), projection.state).violations
    assert {v.invariant_id for v in violations} == {"critical_service_min_servers"}
    assert sm.committed().state_hash() == before


def test_projection_reports_reservations_that_no_longer_apply(sm):
    sm.reserve("a1", act("delete_backup", "b1", kind="backup"))
    sm.commit(Delta(deletes=("backup:b1",)), {"backup:b1": 1}, "external")
    projection = sm.projection(ADAPTER.registry)
    assert projection.failed and projection.failed[0][0] == "a1"


def test_reconcile_reports_drift(sm):
    state = sm.committed()
    observed = state.apply(
        Delta(
            upserts=(
                state.get("server:s1").evolve(status="stopped"),
                Resource(resource_type="server", resource_id="rogue"),
            ),
            deletes=("backup:b1",),
        )
    )
    drifts = {(d.key, d.kind) for d in sm.reconcile(observed)}
    assert drifts == {
        ("server:s1", "changed"),
        ("server:rogue", "unexpected"),
        ("backup:b1", "missing"),
    }
    assert "server:rogue" in sm.observed()
    assert sm.committed() == state


def test_snapshot_restore_never_rewinds_versions(sm, db):
    snap = sm.snapshot("initial")
    sm.commit(delta_for(sm, act("stop_server", "s1")), {"server:s1": 1}, "a1")
    sm.restore(snap)
    assert sm.committed() == initial_state()
    assert sm.versions(["server:s1"]) == {"server:s1": 3}
    with db.transaction() as conn:
        conn.execute("UPDATE snapshots SET state = replace(state, 'available', 'gone')")
    with pytest.raises(StateError):
        sm.restore(snap)


def test_load_rejects_dependency_cycles(db, clock):
    from agentshield.twin.model import Relationship

    state = initial_state()
    cyclic = EnvironmentState(
        state.resources.values(),
        {
            *state.relationships,
            Relationship(source="db:main", relation="depends_on", target="service:api"),
        },
    )
    with pytest.raises(StateError):
        StateManager(db, clock).load(cyclic)


def test_policy_versions_recorded(sm, db):
    reg = PolicyRegistry()
    policy = reg.load(MINI_POLICY)
    for _ in range(2):
        sm.record_policy_version(
            policy.name, policy.version, policy.document.model_dump(mode="json")
        )
    with db.read() as conn:
        assert conn.execute("SELECT COUNT(*) FROM policy_versions").fetchone()[0] == 1
