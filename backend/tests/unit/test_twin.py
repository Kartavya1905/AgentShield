import pytest
from pydantic import ValidationError
from support.mini_env import MiniAdapter, initial_state

from agentshield.twin.engine import simulate
from agentshield.twin.graph import dependencies, dependents, validate_state
from agentshield.twin.model import Delta, EnvironmentState, Relationship, Resource, StateError
from agentshield.twin.specs import (
    ActionRegistry,
    ActionSpec,
    InvalidActionError,
    UnsupportedActionError,
)

REG = MiniAdapter().registry


def act(op, rid, kind="server", **params):
    return REG.bind("mini", op, {"resource_type": kind, "resource_id": rid}, params)


def test_state_rejects_duplicates_and_orphan_sources():
    r = Resource(resource_type="server", resource_id="a")
    with pytest.raises(StateError):
        EnvironmentState([r, r])
    with pytest.raises(StateError):
        EnvironmentState([], [Relationship(source="server:a", relation="x", target="db:b")])


def test_delete_drops_outgoing_keeps_incoming_edges():
    after = initial_state().apply(Delta(deletes=("db:main",)))
    assert ("service:api", "db:main") in after.edges("depends_on")
    after = initial_state().apply(Delta(deletes=("backup:b1",)))
    assert not after.edges("backs_up")


def test_delta_rejects_upsert_and_delete_of_same_key():
    with pytest.raises(ValidationError):
        Delta(upserts=(Resource(resource_type="db", resource_id="main"),), deletes=("db:main",))


def test_hash_is_order_independent_and_round_trips():
    state = initial_state()
    shuffled = EnvironmentState(
        reversed(list(state.resources.values())), reversed(sorted(state.relationships, key=str))
    )
    assert shuffled.state_hash() == state.state_hash()
    assert EnvironmentState.from_dict(state.to_dict()) == state


def test_simulation_applies_and_never_mutates_input():
    state = initial_state()
    before = state.state_hash()
    result = simulate(state, [act("stop_server", "s1"), act("stop_server", "s2")])
    assert result.ok and result.final.get("server:s2").status == "stopped"
    assert state.state_hash() == before


def test_precondition_failure_stops_simulation():
    result = simulate(initial_state(), [act("stop_server", "s1"), act("stop_server", "s1")])
    assert not result.ok and len(result.steps) == 2
    assert result.final.get("server:s1").status == "stopped"


def test_undeclared_writes_and_model_errors_fail_closed():
    leak = simulate(initial_state(), [act("leaky", "s1")])
    assert not leak.ok and "undeclared" in leak.steps[0].failures[0]
    broken = simulate(initial_state(), [act("broken", "s1")])
    assert not broken.ok and "simulation error" in broken.steps[0].failures[0]


def test_simulation_is_bounded():
    with pytest.raises(ValueError):
        simulate(initial_state(), [act("set_cost", "s1", cost=1)] * 6)


def test_dependency_graph():
    state = initial_state()
    assert dependents(state, "db:main") == {"service:api"}
    assert dependencies(state, "service:api") == {"db:main"}
    cyclic = state.apply(
        Delta(link=(Relationship(source="db:main", relation="depends_on", target="service:api"),))
    )
    assert validate_state(cyclic)


def test_registry_rejects_unknown_wrong_target_and_extra_params():
    with pytest.raises(UnsupportedActionError):
        REG.bind("mini", "format_disk", {"resource_type": "server", "resource_id": "s1"})
    with pytest.raises(InvalidActionError):
        act("delete_db", "s1")
    with pytest.raises(InvalidActionError):
        act("set_cost", "s1", cost=5, sudo=True)
    with pytest.raises(InvalidActionError):
        act("set_cost", "s1", cost=-1)


def test_registry_rejects_lax_params_and_duplicates():
    from pydantic import BaseModel

    class Lax(BaseModel):
        x: int = 0

    with pytest.raises(ValueError):
        ActionRegistry([ActionSpec("t", "op", "server", lambda *_: Delta(), params_model=Lax)])
    spec = ActionSpec("t", "op", "server", lambda *_: Delta())
    with pytest.raises(ValueError):
        ActionRegistry([spec, spec])
