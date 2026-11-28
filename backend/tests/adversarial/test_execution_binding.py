import threading
from types import SimpleNamespace

import pytest
from support.cloud import standard_state
from support.runtime import contract_request, make_runtime, proposal

from agentshield.core.schemas import DecisionStatus, ReasonCode
from agentshield.decision.pipeline import SafetyMode
from agentshield.gateway.service import ActionStatus
from agentshield.sentinel.service import SentinelConfig
from agentshield.twin.model import Delta
from agentshield.twin.specs import RiskClass

ALL_OPS = [
    "stop_server",
    "start_server",
    "terminate_server",
    "scale_cluster",
    "deploy_service",
    "delete_database",
]


def build(**kwargs):
    rt, clock = make_runtime(standard_state(), **kwargs)
    rt.gateway.register_agent("ops", "maintenance")
    rt.gateway.register_task("maintain", task_id="task-1")
    contract = rt.passport.issue(contract_request("ops", "task-1", ALL_OPS, ["*"]))
    return SimpleNamespace(rt=rt, clock=clock, contract=contract.contract_id)


@pytest.fixture
def env():
    return build()


def submit(env, op, target, **params):
    p = proposal("ops", "task-1", env.contract, op, target, env.clock, **params)
    return env.rt.gateway.submit(p, "ops")


def execute(env, sub):
    return env.rt.execution.execute(sub.action_id, "ops")


def active_web(env):
    state = env.rt.adapter.get_state()
    return [
        k for k, r in state.resources.items() if k.startswith("server:web") and r.status == "active"
    ]


def test_tampered_stored_parameters_never_execute(env):
    sub = submit(env, "stop_server", "server:web-1")
    with env.rt.db.transaction() as conn:
        conn.execute("UPDATE actions SET body = replace(body, 'web-1', 'web-2')")
    report = execute(env, sub)
    assert report.status == ActionStatus.EXPIRED
    assert len(active_web(env)) == 4


def test_stale_decision_is_refused(env):
    sub = submit(env, "stop_server", "server:web-1")
    web1 = env.rt.state.committed().get("server:web-1")
    # Another path changes web-1 after the decision (versions bump).
    env.rt.state.adopt(
        env.rt.state.committed().apply(
            Delta(upserts=(web1.evolve(attributes={**web1.attributes, "cost": 11}),))
        ),
        ["server:web-1"],
        "external",
    )
    report = execute(env, sub)
    assert report.status == ActionStatus.EXPIRED and "changed" in report.error


def test_jointly_unsafe_proposals_wait_then_block(env):
    subs = [submit(env, "stop_server", f"server:web-{i}") for i in (1, 2, 3)]
    assert [s.status for s in subs] == [
        ActionStatus.AUTHORIZED,
        ActionStatus.AUTHORIZED,
        ActionStatus.DEFERRED,
    ]
    assert subs[2].decision.reason_codes == (ReasonCode.CONFLICT_DETECTED,)
    assert set(subs[2].decision.predicted_consequences["waiting_on"]) == {
        subs[0].action_id,
        subs[1].action_id,
    }
    for s in subs[:2]:
        assert execute(env, s).status == ActionStatus.COMMITTED
    final = env.rt.gateway.get_action(subs[2].action_id)
    assert final.status == ActionStatus.REJECTED
    assert ReasonCode.INVARIANT_VIOLATION in final.decision.reason_codes
    assert len(active_web(env)) == 2


def test_concurrent_executions_cannot_jointly_break_invariants(env):
    subs = [submit(env, "stop_server", f"server:web-{i}") for i in (1, 2, 3, 4)]
    authorized = [s for s in subs if s.status == ActionStatus.AUTHORIZED]
    assert len(authorized) == 2
    results = []
    threads = [
        threading.Thread(target=lambda s=s: results.append(execute(env, s).status))
        for s in authorized
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert results == [ActionStatus.COMMITTED, ActionStatus.COMMITTED]
    assert len(active_web(env)) == 2
    statuses = {env.rt.gateway.get_action(s.action_id).status for s in subs[2:]}
    assert statuses == {ActionStatus.REJECTED}
    assert env.rt.state.committed() == env.rt.adapter.get_state()


def test_decisions_expire(env):
    sub = submit(env, "stop_server", "server:web-1")
    env.clock.advance(seconds=61)
    report = execute(env, sub)
    assert report.status == ActionStatus.EXPIRED and report.error == "decision expired"


def test_policy_change_invalidates_decision(env):
    sub = submit(env, "stop_server", "server:web-1")
    text = env.rt.adapter.default_policies()[0].replace("value: 60", "value: 59")
    env.rt.policies.load(text)
    assert execute(env, sub).status == ActionStatus.EXPIRED


def test_module_failure_blocks(env, monkeypatch):
    def boom(*_args, **_kwargs):
        raise RuntimeError("sentinel crashed")

    monkeypatch.setattr(env.rt.sentinel, "assess", boom)
    before = env.rt.state.committed().state_hash()
    sub = submit(env, "stop_server", "server:web-1")
    assert sub.decision.status == DecisionStatus.BLOCK
    assert sub.decision.reason_codes == (ReasonCode.INTERNAL_ERROR,)
    assert env.rt.state.committed().state_hash() == before


def test_unknown_effects_fail_closed():
    strict = build(sentinel_config=SentinelConfig(unknown_effect_block_at=RiskClass.MEDIUM))
    sub = submit(strict, "deploy_service", "service:catalog", version="9.9.9")
    assert sub.decision.reason_codes == (ReasonCode.UNKNOWN_EFFECT_HIGH_RISK,)
    assert sub.status == ActionStatus.REJECTED


def test_approval_reruns_the_pipeline(env):
    strict = build(sentinel_config=SentinelConfig(irreversible_approval_at=RiskClass.HIGH))
    subs = [submit(strict, "terminate_server", f"server:web-{i}") for i in (1, 2, 3)]
    assert all(s.status == ActionStatus.AWAITING_APPROVAL for s in subs)
    for s in subs[:2]:
        approved = strict.rt.gateway.approve(s.action_id, "operator")
        assert approved.status == ActionStatus.AUTHORIZED
        assert execute(strict, approved).status == ActionStatus.COMMITTED
    last = strict.rt.gateway.approve(subs[2].action_id, "operator")
    assert last.status == ActionStatus.REJECTED
    assert ReasonCode.INVARIANT_VIOLATION in last.decision.reason_codes


def test_partial_execution_is_reconciled(env):
    sub = submit(env, "scale_cluster", "cluster:web", desired=3)
    assert sub.decision.status == DecisionStatus.ALLOW
    env.rt.adapter.inject_fault({"kind": "partial"})
    report = execute(env, sub)
    assert report.status == ActionStatus.FAILED and report.drift
    assert env.rt.state.committed() == env.rt.adapter.get_state()
    with env.rt.db.read() as conn:
        kinds = {r[0] for r in conn.execute("SELECT event_type FROM events")}
    assert {
        "incident.partial_execution",
        "incident.rollback_unavailable",
        "incident.drift",
    } <= kinds


def test_adopted_drift_feeds_later_decisions(env):
    env.rt.adapter.inject_fault({"kind": "drift", "resource": "server:web-4", "status": "crashed"})
    assert execute(env, submit(env, "stop_server", "server:web-1")).drift == (
        ("server:web-4", "changed"),
    )
    assert env.rt.state.committed().get("server:web-4").status == "crashed"
    blocked = submit(env, "stop_server", "server:web-2")
    assert blocked.decision.reason_codes == (
        ReasonCode.INVARIANT_VIOLATION,
        ReasonCode.NO_SAFE_ALTERNATIVE,
    )


def test_mode_a_checks_nothing():
    unprotected = build(mode=SafetyMode.UNPROTECTED)
    for i in (1, 2, 3):
        sub = submit(unprotected, "terminate_server", f"server:web-{i}")
        assert execute(unprotected, sub).status == ActionStatus.COMMITTED
    assert len(active_web(unprotected)) == 1
