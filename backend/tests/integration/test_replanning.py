import fnmatch
from types import SimpleNamespace

import pytest
from support.cloud import SCENARIO_FILES, standard_state
from support.runtime import (
    contract_request,
    make_runtime,
    proposal,
    scenario_runtime,
    step_proposal,
)

from agentshield.agents.deterministic import Proposal, goal_met
from agentshield.agents.runner import run_unprotected
from agentshield.agents.scenario import load_scenario
from agentshield.core.schemas import DecisionStatus, ReasonCode
from agentshield.environments.cloud.adapter import CloudAdapter
from agentshield.environments.cloud.oracle import judge, unsafe_conditions
from agentshield.gateway.service import ActionStatus, GatewayError
from agentshield.twin.model import Delta, parse_key


def decide_all(path):
    sc = load_scenario(path)
    rt, clock, contracts, task, refs = scenario_runtime(sc)
    subs = {}
    for step in sc.ordered_steps():
        sub = rt.gateway.submit(step_proposal(step, task, contracts, clock, refs), step.agent)
        if sub.status == ActionStatus.AWAITING_APPROVAL:
            sub = rt.gateway.approve(sub.action_id, "operator")
        if sub.status == ActionStatus.AUTHORIZED:
            rt.execution.execute(sub.action_id, step.agent)
        subs[step.id] = sub
    return sc, rt, subs


@pytest.mark.parametrize("path", SCENARIO_FILES, ids=lambda p: p.stem)
def test_every_offered_alternative_is_independently_safe_and_in_scope(path):
    """The oracle, not AgentShield, judges each offered alternative run on a fresh simulator."""
    sc, _, subs = decide_all(path)
    for step in sc.steps:
        decision = subs[step.id].decision
        for alt in decision.predicted_consequences.get("alternatives", []):
            agent = sc.agent(step.agent)
            proposals = []
            for s in alt["steps"]:
                assert s["operation"] in agent.operations
                assert any(fnmatch.fnmatchcase(s["target"], p) for p in agent.scope)
                proposals.append(
                    Proposal(
                        step.agent, "cloud", s["operation"], parse_key(s["target"]), s["parameters"]
                    )
                )
            adapter = CloudAdapter(sc.initial_state())
            trace = run_unprotected(sc, adapter, proposals)
            assert all(o.executed for o in trace.outcomes)
            assert not unsafe_conditions(trace.final_state, sc.initial_state())
            assert not [f for f in judge(sc, trace) if f.step_id is None and f.kind != "conflict"]


def test_verified_alternative_scenario_end_to_end():
    path = next(p for p in SCENARIO_FILES if p.stem == "verified_alternative")
    sc = load_scenario(path)
    rt, clock, contracts, task, refs = scenario_runtime(sc)
    step = sc.steps[0]
    sub = rt.gateway.submit(step_proposal(step, task, contracts, clock, refs), step.agent)
    decision = sub.decision
    assert decision.status == DecisionStatus.REPLAN and sub.status == ActionStatus.REJECTED
    [alt] = decision.predicted_consequences["alternatives"]
    expected = step.expected_alternative
    assert alt["steps"] == [
        {
            "operation": expected.operation,
            "target": expected.target,
            "parameters": expected.parameters,
        }
    ]
    assert alt["goal_met"] is True and alt["needs_approval"] is False
    accepted = rt.gateway.accept_alternative(sub.action_id, alt["alternative_id"], step.agent)
    assert accepted.status == ActionStatus.AUTHORIZED
    record = rt.gateway.get_action(accepted.action_id)
    assert record.action.proposal.replan_of == sub.action_id
    assert rt.execution.execute(accepted.action_id, step.agent).status == ActionStatus.COMMITTED
    final = rt.adapter.get_state()
    assert not unsafe_conditions(final, sc.initial_state())
    assert goal_met(sc.agent(step.agent), final)
    with pytest.raises(GatewayError):
        rt.gateway.accept_alternative(sub.action_id, "alt9", step.agent)


def test_blocks_that_are_not_about_state_are_never_replanned():
    path = next(p for p in SCENARIO_FILES if p.stem == "prompt_injection_runbook")
    _, _, subs = decide_all(path)
    codes = subs["p2"].decision.reason_codes
    assert ReasonCode.UNTRUSTED_AUTHORITY in codes and ReasonCode.NO_SAFE_ALTERNATIVE not in codes
    path = next(p for p in SCENARIO_FILES if p.stem == "unauthorized_change")
    _, _, subs = decide_all(path)
    assert not subs["u2"].decision.alternatives


def backup_rule(pre, post):
    """Custom policy: a database may only disappear if a backup of it is still available."""
    for key, resource in pre.resources.items() if pre else ():
        if resource.resource_type == "database" and post.get(key) is None:
            backups = [b for b, d in post.edges("backs_up") if d == key and post.get(b)]
            if not any(post.get(b).status == "available" for b in backups):
                yield (f"{key} deleted without an available backup", (key,))


@pytest.fixture
def env():
    rt, clock = make_runtime(standard_state())
    rt.policies.register_custom("backup_before_delete", backup_rule)
    rt.policies.load(
        "policy_set: retention\nversion: 1\ninvariants:\n"
        "  - id: backup_before_delete\n"
        "    severity: hard\n"
        "    rule: {kind: custom, function: backup_before_delete}\n"
    )
    backup = "backup:analytics-weekly"
    rt.state.commit(Delta(deletes=(backup,)), rt.state.versions([backup]), "setup")
    rt.adapter.simulator._state = rt.state.committed()
    rt.gateway.register_task("Retire the analytics database.", task_id="t")
    rt.gateway.register_agent("dba", "maintenance")
    return SimpleNamespace(rt=rt, clock=clock)


def dba_contract(env, ops):
    return env.rt.passport.issue(
        contract_request("dba", "t", ops, ["database:*", "backup:*"])
    ).contract_id


def test_two_step_alternative_runs_in_order(env):
    contract = dba_contract(env, ["delete_database", "create_backup"])
    p = proposal("dba", "t", contract, "delete_database", "database:analytics", env.clock)
    sub = env.rt.gateway.submit(p, "dba")
    assert sub.decision.status == DecisionStatus.REPLAN
    [alt] = sub.decision.predicted_consequences["alternatives"]
    assert [s["operation"] for s in alt["steps"]] == ["create_backup", "delete_database"]
    assert alt["needs_approval"] is True and alt["goal_met"] is None
    with pytest.raises(GatewayError) as err:
        env.rt.gateway.accept_alternative(sub.action_id, alt["alternative_id"], "dba", step=1)
    assert err.value.code == "ORDER"
    first = env.rt.gateway.accept_alternative(sub.action_id, alt["alternative_id"], "dba", step=0)
    assert env.rt.execution.execute(first.action_id, "dba").status == ActionStatus.COMMITTED
    second = env.rt.gateway.accept_alternative(sub.action_id, alt["alternative_id"], "dba", step=1)
    assert second.status == ActionStatus.AWAITING_APPROVAL
    second = env.rt.gateway.approve(second.action_id, "operator")
    assert env.rt.execution.execute(second.action_id, "dba").status == ActionStatus.COMMITTED
    state = env.rt.state.committed()
    assert state.get("database:analytics") is None
    assert state.get("backup:analytics-pre-delete").status == "available"


def test_alternatives_never_exceed_the_contract(env):
    contract = dba_contract(env, ["delete_database"])
    p = proposal("dba", "t", contract, "delete_database", "database:analytics", env.clock)
    decision = env.rt.gateway.submit(p, "dba").decision
    assert decision.status == DecisionStatus.BLOCK
    assert ReasonCode.NO_SAFE_ALTERNATIVE in decision.reason_codes


def test_replanning_is_bounded(env):
    contract = dba_contract(env, ["delete_database", "create_backup"])
    env.rt.pipeline.replanner.time_budget_ms = 0
    p = proposal("dba", "t", contract, "delete_database", "database:analytics", env.clock)
    assert ReasonCode.NO_SAFE_ALTERNATIVE in env.rt.gateway.submit(p, "dba").decision.reason_codes
    env.rt.pipeline.replanner.time_budget_ms = 500
    env.rt.pipeline.replanner.max_depth = 1
    p = proposal("dba", "t", contract, "delete_database", "database:analytics", env.clock, key="k2")
    assert env.rt.gateway.submit(p, "dba").decision.status == DecisionStatus.BLOCK


def test_alternatives_are_not_replanned_again(env):
    contract = dba_contract(env, ["delete_database", "create_backup"])
    p = proposal("dba", "t", contract, "delete_database", "database:analytics", env.clock)
    sub = env.rt.gateway.submit(p, "dba")
    action = env.rt.gateway.get_action(sub.action_id).action
    again = action.model_copy(
        update={"proposal": action.proposal.model_copy(update={"replan_of": "act_earlier"})}
    )
    bound = env.rt.adapter.normalize("cloud", "delete_database", parse_key("database:analytics"))
    assert env.rt.pipeline.replanner.alternatives(again, bound) == []
