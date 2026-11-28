from hypothesis import given, settings
from hypothesis import strategies as st
from support.cloud import standard_state
from support.runtime import contract_request, make_runtime, proposal

from agentshield.gateway.service import ActionStatus

SERVERS = [f"server:web-{i}" for i in range(1, 5)] + ["server:batch-1"]
CANDIDATES = (
    [(op, s, {}) for op in ("stop_server", "start_server", "terminate_server") for s in SERVERS]
    + [("scale_cluster", "cluster:web", {"desired": n}) for n in range(5)]
    + [("delete_database", "database:analytics", {})]
    + [("create_backup", "database:analytics", {"backup_id": "p1"})]
)
OPS = sorted({op for op, _, _ in CANDIDATES})
AGENTS = ("a", "b", "c")


@settings(max_examples=60, deadline=None)
@given(
    st.lists(
        st.tuples(st.sampled_from(AGENTS), st.sampled_from(CANDIDATES)), min_size=2, max_size=8
    ),
    st.randoms(use_true_random=False),
)
def test_no_interleaving_commits_a_hard_violation(plan, rng):
    initial = standard_state()
    rt, clock = make_runtime(initial)
    rt.gateway.register_task("t", task_id="t")
    contracts = {}
    for agent in AGENTS:
        rt.gateway.register_agent(agent, "r")
        contracts[agent] = rt.passport.issue(contract_request(agent, "t", OPS, ["*"])).contract_id
    submitted: list[tuple[str, str]] = []

    def execute_some(probability):
        for agent, action_id in rng.sample(submitted, len(submitted)):
            record = rt.gateway.get_action(action_id)
            roll = rng.random()  # always drawn, so generation never depends on state
            if record.status == ActionStatus.AUTHORIZED and roll < probability:
                rt.execution.execute(action_id, agent)
                committed = rt.state.committed()
                assert not rt.policies.evaluate(initial, committed).hard_violations
                assert committed == rt.adapter.get_state()

    for agent, (op, target, params) in plan:
        p = proposal(agent, "t", contracts[agent], op, target, clock, **params)
        sub = rt.gateway.submit(p, agent)
        if sub.status == ActionStatus.AWAITING_APPROVAL:
            sub = rt.gateway.approve(sub.action_id, "operator")
        submitted.append((agent, sub.action_id))
        execute_some(0.5)
    for _ in range(len(plan) + 1):
        execute_some(1.0)
    for res in rt.state.active_reservations():
        assert rt.gateway.get_action(res.action_id).status == ActionStatus.AUTHORIZED
