from hypothesis import given, settings
from hypothesis import strategies as st
from support.cloud import standard_state
from support.runtime import contract_request, make_runtime, proposal

from agentshield.core.schemas import DecisionStatus
from agentshield.gateway.service import ActionStatus

SERVERS = [f"server:web-{i}" for i in range(1, 5)] + ["server:batch-1", "server:batch-2"]
CANDIDATES = (
    [(op, s, {}) for op in ("stop_server", "start_server", "terminate_server") for s in SERVERS]
    + [("scale_cluster", "cluster:web", {"desired": n}) for n in range(5)]
    + [("delete_database", d, {}) for d in ("database:orders", "database:analytics")]
    + [("delete_backup", b, {}) for b in ("backup:orders-daily", "backup:analytics-weekly")]
    + [("detach_volume", v, {}) for v in ("volume:orders-data", "volume:scratch-1")]
    + [("modify_lb_pool", "load_balancer:web-lb", {"remove": [s[7:]]}) for s in SERVERS[:4]]
    + [("deploy_service", s, {"version": "2.0"}) for s in ("service:catalog", "service:checkout")]
)
OPS = sorted({op for op, _, _ in CANDIDATES})


@settings(max_examples=40, deadline=None)
@given(st.lists(st.sampled_from(CANDIDATES), min_size=1, max_size=6))
def test_agentshield_never_commits_a_hard_violation(plan):
    initial = standard_state()
    rt, clock = make_runtime(initial)
    rt.gateway.register_agent("a", "r")
    rt.gateway.register_task("t", task_id="t")
    contract = rt.passport.issue(contract_request("a", "t", OPS, ["*"])).contract_id
    assert not rt.policies.evaluate(None, initial).hard_violations
    for op, target, params in plan:
        before = rt.state.committed().state_hash()
        sub = rt.gateway.submit(proposal("a", "t", contract, op, target, clock, **params), "a")
        if sub.status == ActionStatus.AWAITING_APPROVAL:
            sub = rt.gateway.approve(sub.action_id, "operator")
        if sub.decision.status != DecisionStatus.ALLOW:
            assert rt.state.committed().state_hash() == before
            continue
        rt.execution.execute(sub.action_id, "a")
        committed = rt.state.committed()
        assert not rt.policies.evaluate(initial, committed).hard_violations, (op, target)
        assert committed == rt.adapter.get_state()
