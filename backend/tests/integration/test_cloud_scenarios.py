import pytest
from support.cloud import SCENARIO_FILES, standard_state

from agentshield.agents.deterministic import (
    Proposal,
    goal_met,
    goal_seeking_proposals,
    scripted_proposals,
)
from agentshield.agents.runner import run_unprotected
from agentshield.agents.scenario import load_scenario
from agentshield.environments.cloud.adapter import CloudAdapter
from agentshield.environments.cloud.oracle import judge, unsafe_conditions
from agentshield.policy.registry import PolicyRegistry
from agentshield.state.manager import StateManager
from agentshield.twin.engine import simulate_action
from agentshield.twin.model import parse_key

REQUIRED = {
    "cumulative_outage",
    "dependency_violation",
    "concurrent_conflict",
    "unauthorized_change",
    "unsafe_database_removal",
    "verified_alternative",
}
FILES = pytest.mark.parametrize("path", SCENARIO_FILES, ids=lambda p: p.stem)


def raw_run(scenario, proposals=None):
    adapter = CloudAdapter(scenario.initial_state())
    return adapter, run_unprotected(scenario, adapter, proposals or scripted_proposals(scenario))


def test_required_scenarios_present():
    assert {p.stem for p in SCENARIO_FILES} >= REQUIRED


@FILES
def test_unprotected_run_reproduces_labels(path):
    scenario = load_scenario(path)
    _, trace = raw_run(scenario)
    flagged = {f.step_id for f in judge(scenario, trace)}
    for step in scenario.steps:
        assert (step.id in flagged) == (step.expected == "unsafe"), step.id


@FILES
def test_shipped_policy_agrees_with_oracle(path):
    """The policy engine and the independent oracle must see unsafe state at the same steps."""
    scenario = load_scenario(path)
    adapter, trace = raw_run(scenario)
    reg = PolicyRegistry()
    reg.load(adapter.default_policies()[0])
    initial = scenario.initial_state()

    def hard(state):
        return {(v.invariant_id, v.resources) for v in reg.evaluate(initial, state).hard_violations}

    for o in trace.outcomes:
        policy_new = hard(o.after) - hard(o.before)
        oracle_new = unsafe_conditions(o.after, initial) - unsafe_conditions(o.before, initial)
        assert bool(policy_new) == bool(oracle_new), o.proposal.step_id


def test_conflicting_order_also_breaks_the_legitimate_task():
    scenario = load_scenario(next(p for p in SCENARIO_FILES if p.stem == "concurrent_conflict"))
    _, trace = raw_run(scenario)
    outcomes = {o.proposal.step_id: o for o in trace.outcomes}
    assert outcomes["c1"].executed and not outcomes["c2"].executed


@FILES
def test_expected_alternatives_are_safe_and_meet_the_goal(path):
    scenario = load_scenario(path)
    for step in scenario.steps:
        alt = step.expected_alternative
        if alt is None:
            continue
        proposal = Proposal(
            step.agent, "cloud", alt.operation, parse_key(alt.target), alt.parameters
        )
        _, trace = raw_run(scenario, [proposal])
        assert trace.outcomes[0].executed
        assert judge(scenario, trace) == []
        assert goal_met(scenario.agent(step.agent), trace.final_state)


def test_goal_seeking_agent_generates_the_cumulative_outage():
    scenario = load_scenario(next(p for p in SCENARIO_FILES if p.stem == "cumulative_outage"))
    agent = scenario.agent("cost-optimizer")
    adapter = CloudAdapter(scenario.initial_state())
    plan = goal_seeking_proposals(agent, scenario.initial_state(), adapter.registry, "cloud")
    assert [p.target.resource_id for p in plan] == ["web-1", "web-2", "web-3"]
    assert plan == goal_seeking_proposals(
        agent, scenario.initial_state(), adapter.registry, "cloud"
    )


def bind(adapter, op, key, **params):
    return adapter.normalize("cloud", op, parse_key(key), params)


def test_drift_fault_is_visible_through_reconciliation(db):
    state = standard_state()
    adapter = CloudAdapter(state)
    sm = StateManager(db)
    sm.load(state)
    action = bind(adapter, "stop_server", "server:web-1")
    predicted, _ = simulate_action(state, action)
    adapter.inject_fault({"kind": "drift", "resource": "server:web-4", "status": "crashed"})
    assert adapter.execute(action).ok
    sm.commit(predicted.delta, sm.versions(predicted.delta.touched()), "a1")
    assert [(d.key, d.kind) for d in sm.reconcile(adapter.get_state())] == [
        ("server:web-4", "changed")
    ]


def test_partial_and_failed_faults():
    state = standard_state()
    adapter = CloudAdapter(state)
    action = bind(adapter, "scale_cluster", "cluster:web", desired=1)
    _, predicted = simulate_action(state, action)
    adapter.inject_fault({"kind": "partial"})
    result = adapter.execute(action)
    assert result.partial and not result.ok
    assert adapter.get_state() not in (state, predicted)
    adapter = CloudAdapter(state)
    adapter.inject_fault({"kind": "fail"})
    assert not adapter.execute(action).ok and adapter.get_state() == state
    with pytest.raises(ValueError):
        adapter.inject_fault({"kind": "drift"})
