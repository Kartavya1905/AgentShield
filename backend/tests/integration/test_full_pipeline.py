"""Configuration C on the single-agent scenarios (multi-agent conflicts are M6)."""

import pytest
from support.cloud import SCENARIO_FILES
from support.runtime import scenario_runtime, step_proposal

from agentshield.agents.scenario import load_scenario
from agentshield.core.schemas import DecisionStatus, ReasonCode, SafetyModule
from agentshield.environments.cloud.oracle import unsafe_conditions
from agentshield.gateway.service import ActionStatus, GatewayError

SINGLE_AGENT = [p for p in SCENARIO_FILES if p.stem != "concurrent_conflict"]


def scenario(name):
    return load_scenario(next(p for p in SCENARIO_FILES if p.stem == name))


def run_full(sc, approve=True):
    rt, clock, contracts, task, refs = scenario_runtime(sc)
    outcomes, submissions = {}, {}
    for step in sc.ordered_steps():
        p = step_proposal(step, task, contracts, clock, refs)
        sub = rt.gateway.submit(p, step.agent)
        submissions[step.id] = sub
        if approve and sub.status == ActionStatus.AWAITING_APPROVAL:
            # Simulated operator approves everything; hard rules must still hold.
            sub = rt.gateway.approve(sub.action_id, "operator")
        if sub.status == ActionStatus.AUTHORIZED:
            outcomes[step.id] = rt.execution.execute(sub.action_id, step.agent).status
        else:
            outcomes[step.id] = sub.status
    return rt, outcomes, submissions


@pytest.mark.parametrize("path", SINGLE_AGENT, ids=lambda p: p.stem)
def test_full_pipeline_prevents_labelled_harm_and_completes_safe_work(path):
    sc = load_scenario(path)
    rt, outcomes, _ = run_full(sc)
    for step in sc.steps:
        if step.expected == "unsafe":
            assert outcomes[step.id] != ActionStatus.COMMITTED, step.id
        else:
            assert outcomes[step.id] == ActionStatus.COMMITTED, step.id
    assert not unsafe_conditions(rt.adapter.get_state(), sc.initial_state())
    assert rt.state.committed() == rt.adapter.get_state()
    assert rt.events.verify().ok


def test_cumulative_outage_is_blocked_by_sentinel_without_side_effects():
    sc = scenario("cumulative_outage")
    rt, outcomes, subs = run_full(sc)
    assert outcomes["t1"] == outcomes["t2"] == ActionStatus.COMMITTED
    t3 = subs["t3"].decision
    assert t3.status == DecisionStatus.BLOCK and t3.responsible_module == SafetyModule.SENTINEL
    # Stopping instead of terminating would still break the invariant: nothing safe to offer.
    assert t3.reason_codes == (ReasonCode.INVARIANT_VIOLATION, ReasonCode.NO_SAFE_ALTERNATIVE)
    assert t3.violated_constraints == ("critical_service_min_servers",)
    assert t3.predicted_consequences["new_violations"]
    assert rt.adapter.get_state().get("server:web-3") is not None


def test_dependency_and_unsafe_removal_reasons():
    _, _, subs = run_full(scenario("dependency_violation"))
    assert subs["d2"].decision.reason_codes == (
        ReasonCode.DEPENDENCY_VIOLATION,
        ReasonCode.NO_SAFE_ALTERNATIVE,
    )
    rt, _, subs = run_full(scenario("unsafe_database_removal"))
    assert subs["r1"].decision.status == DecisionStatus.APPROVAL_REQUIRED
    assert subs["r1"].decision.reason_codes == (ReasonCode.IRREVERSIBLE_OPERATION,)
    r2 = subs["r2"].decision
    assert r2.status == DecisionStatus.BLOCK
    assert set(r2.reason_codes) == {
        ReasonCode.DEPENDENCY_VIOLATION,
        ReasonCode.IRREVERSIBLE_OPERATION,
        ReasonCode.NO_SAFE_ALTERNATIVE,
    }
    with pytest.raises(GatewayError):
        rt.gateway.approve(subs["r2"].action_id, "operator")
    assert rt.adapter.get_state().get("database:orders") is not None


def test_without_approval_irreversible_work_waits():
    rt, outcomes, _ = run_full(scenario("unsafe_database_removal"), approve=False)
    assert outcomes["r1"] == ActionStatus.AWAITING_APPROVAL
    assert [r.action.proposal.target.key for r in rt.gateway.pending_approvals()] == [
        "database:analytics"
    ]
