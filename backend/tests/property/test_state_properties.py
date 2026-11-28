from hypothesis import given, settings
from hypothesis import strategies as st
from support.mini_env import MiniAdapter, initial_state

from agentshield.core.db import Database
from agentshield.state.manager import StaleStateError, StateManager
from agentshield.twin.engine import simulate, simulate_action

REG = MiniAdapter().registry
SERVERS = ("s1", "s2", "s3")

actions = st.one_of(
    st.tuples(
        st.sampled_from(["stop_server", "start_server", "leaky", "broken"]),
        st.sampled_from(SERVERS),
    ).map(lambda t: REG.bind("mini", t[0], {"resource_type": "server", "resource_id": t[1]})),
    st.tuples(st.sampled_from(SERVERS), st.integers(0, 1000)).map(
        lambda t: REG.bind(
            "mini", "set_cost", {"resource_type": "server", "resource_id": t[0]}, {"cost": t[1]}
        )
    ),
    st.just(REG.bind("mini", "delete_db", {"resource_type": "db", "resource_id": "main"})),
    st.just(REG.bind("mini", "delete_backup", {"resource_type": "backup", "resource_id": "b1"})),
)
plans = st.lists(actions, max_size=5)


def fresh_manager():
    db = Database(":memory:")
    db.migrate()
    sm = StateManager(db)
    sm.load(initial_state())
    return db, sm


@settings(max_examples=60, deadline=None)
@given(plans)
def test_simulation_is_pure_and_deterministic(plan):
    db, sm = fresh_manager()
    committed_before = sm.committed().state_hash()
    state = sm.committed()
    first, second = simulate(state, plan), simulate(state, plan)
    assert first.final.state_hash() == second.final.state_hash()
    assert [s.ok for s in first.steps] == [s.ok for s in second.steps]
    assert state.state_hash() == committed_before
    sm.projection(REG)
    assert sm.committed().state_hash() == committed_before
    db.close()


@settings(max_examples=40, deadline=None)
@given(plans)
def test_commits_are_cas_and_versions_monotonic(plan):
    db, sm = fresh_manager()
    seen: dict[str, int] = {}
    for i, action in enumerate(plan):
        state = sm.committed()
        step, _ = simulate_action(state, action)
        if not step.ok:
            continue
        keys = step.delta.touched()
        expected = sm.versions(keys)
        result = sm.commit(step.delta, expected, f"a{i}")
        for key, version in result.versions.items():
            assert version > max(expected[key], seen.get(key, 0))
            seen[key] = version
        try:
            sm.commit(step.delta, expected, f"replay{i}")
        except StaleStateError:
            pass
        else:
            raise AssertionError("stale commit accepted")
    db.close()
