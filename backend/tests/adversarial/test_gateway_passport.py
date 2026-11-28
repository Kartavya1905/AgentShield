from datetime import timedelta
from types import SimpleNamespace

import pytest
from support.cloud import standard_state
from support.runtime import contract_request, make_runtime, proposal

from agentshield.core.canonical import canonical_json
from agentshield.core.schemas import DecisionStatus, ReasonCode
from agentshield.execution.gateway import ExecutionError
from agentshield.gateway.service import ActionStatus
from agentshield.passport.keys import Issuer
from agentshield.passport.service import PassportError

OPS = ["stop_server", "start_server", "terminate_server", "scale_cluster"]
SCOPE = ["server:web-*", "cluster:web"]


@pytest.fixture
def env():
    rt, clock = make_runtime(standard_state())
    rt.gateway.register_agent("cost", "cost_optimization")
    rt.gateway.register_agent("other", "deployment")
    rt.gateway.register_task("trim cost", task_id="task-1")
    issued = rt.passport.issue(
        contract_request(
            "cost",
            "task-1",
            OPS,
            SCOPE,
            prohibited_resources=("server:web-4",),
            limits={"actions": 3},
            may_delegate=True,
            max_delegation_depth=1,
        )
    )
    return SimpleNamespace(rt=rt, clock=clock, contract=issued.contract_id)


def submit(env, op="stop_server", target="server:web-1", agent="cost", auth=None, **kw):
    contract = kw.pop("contract", env.contract)
    task = kw.pop("task", "task-1")
    p = proposal(agent, task, contract, op, target, env.clock, **kw)
    return env.rt.gateway.submit(p, auth or agent)


def committed_hash(env):
    return env.rt.state.committed().state_hash()


def test_authorized_action_executes_exactly_once(env):
    sub = submit(env)
    assert sub.decision.status == DecisionStatus.ALLOW and sub.status == ActionStatus.AUTHORIZED
    report = env.rt.execution.execute(sub.action_id, "cost")
    assert report.status == ActionStatus.COMMITTED and not report.drift
    assert env.rt.state.committed().get("server:web-1").status == "stopped"
    with pytest.raises(ExecutionError) as err:
        env.rt.execution.execute(sub.action_id, "cost")
    assert err.value.code == ReasonCode.DUPLICATE_REQUEST
    assert env.rt.gateway.get_action(sub.action_id).status == ActionStatus.COMMITTED
    assert env.rt.events.verify().ok


BLOCKED = [
    ("identity_mismatch", {"auth": "other"}, ReasonCode.IDENTITY_MISMATCH),
    ("unknown_agent", {"agent": "ghost"}, ReasonCode.AGENT_UNKNOWN),
    ("unknown_task", {"task": "task-x"}, ReasonCode.TASK_UNKNOWN),
    ("unsupported", {"op": "format_disk"}, ReasonCode.UNSUPPORTED_ACTION),
    (
        "bad_params",
        {"op": "scale_cluster", "target": "cluster:web", "desired": -1},
        ReasonCode.SCHEMA_INVALID,
    ),
    ("extra_params", {"sudo": True}, ReasonCode.SCHEMA_INVALID),
    ("wrong_type", {"target": "database:orders"}, ReasonCode.SCHEMA_INVALID),
    (
        "op_denied",
        {"op": "delete_database", "target": "database:analytics"},
        ReasonCode.OPERATION_NOT_PERMITTED,
    ),
    ("out_of_scope", {"target": "server:batch-1"}, ReasonCode.RESOURCE_NOT_PERMITTED),
    ("prohibited", {"target": "server:web-4"}, ReasonCode.RESOURCE_PROHIBITED),
    (
        "prohibited_write",
        {"op": "scale_cluster", "target": "cluster:web", "desired": 2},
        ReasonCode.RESOURCE_PROHIBITED,
    ),
    ("unknown_contract", {"contract": "ctr_missing"}, ReasonCode.CONTRACT_INVALID),
    ("borrowed_contract", {"agent": "other"}, ReasonCode.CONTRACT_INVALID),
    ("wrong_task_contract", {"task": "task-2"}, ReasonCode.CONTRACT_INVALID),
]


@pytest.mark.parametrize(("name", "kwargs", "code"), BLOCKED, ids=[b[0] for b in BLOCKED])
def test_blocked_requests_change_nothing(env, name, kwargs, code):
    env.rt.gateway.register_task("other task", task_id="task-2")
    before = committed_hash(env)
    sub = submit(env, **kwargs)
    assert sub.decision.status == DecisionStatus.BLOCK
    assert code in sub.decision.reason_codes
    assert committed_hash(env) == before
    with pytest.raises(ExecutionError):
        env.rt.execution.execute(sub.action_id, kwargs.get("agent", "cost"))
    assert committed_hash(env) == before


def test_stale_requests_are_replays(env):
    sub = submit(env, requested_at=env.clock.now - timedelta(minutes=10))
    assert sub.decision.reason_codes == (ReasonCode.REPLAY_DETECTED,)


def test_idempotency(env):
    p = proposal("cost", "task-1", env.contract, "stop_server", "server:web-1", env.clock, key="k1")
    first = env.rt.gateway.submit(p, "cost")
    again = env.rt.gateway.submit(p, "cost")
    assert again.replayed and again.action_id == first.action_id
    changed = p.model_copy(
        update={"parameters": {}, "target": p.target.model_copy(update={"resource_id": "web-2"})}
    )
    dup = env.rt.gateway.submit(changed, "cost")
    assert dup.decision.reason_codes == (ReasonCode.DUPLICATE_REQUEST,)
    assert env.rt.gateway.get_action(first.action_id).status == ActionStatus.AUTHORIZED


def test_expired_and_revoked(env):
    env.clock.advance(hours=2)
    assert ReasonCode.CONTRACT_EXPIRED in submit(env).decision.reason_codes
    fresh = env.rt.passport.issue(contract_request("cost", "task-1", OPS, SCOPE))
    env.rt.passport.revoke(fresh.contract_id, "compromised")
    assert submit(env, contract=fresh.contract_id).decision.reason_codes == (
        ReasonCode.CONTRACT_REVOKED,
    )


def test_revocation_after_authorization_stops_execution(env):
    sub = submit(env)
    before = committed_hash(env)
    env.rt.passport.revoke(env.contract, "operator stop")
    report = env.rt.execution.execute(sub.action_id, "cost")
    assert report.status == ActionStatus.EXPIRED and committed_hash(env) == before
    assert env.rt.adapter.get_state().get("server:web-1").status == "active"


def _rewrite_contract(env, contract):
    with env.rt.db.transaction() as conn:
        conn.execute(
            "UPDATE contracts SET body = ? WHERE contract_id = ?",
            (canonical_json(contract).decode(), contract.contract_id),
        )


def test_tampered_contract_rejected(env):
    stored = env.rt.passport.get(env.contract)
    _rewrite_contract(env, stored.model_copy(update={"allowed_resources": ("*",)}))
    assert ReasonCode.CONTRACT_INVALID in submit(env, target="server:batch-1").decision.reason_codes


def test_contract_signed_by_foreign_key_rejected(env):
    stored = env.rt.passport.get(env.contract)
    forged = stored.model_copy(
        update={"signature": Issuer.ephemeral().sign(stored.signing_payload())}
    )
    _rewrite_contract(env, forged)
    assert ReasonCode.CONTRACT_INVALID in submit(env).decision.reason_codes


def test_limits_hold_under_racing_executions(env):
    limited = env.rt.passport.issue(
        contract_request("cost", "task-1", OPS, SCOPE, limits={"actions": 1})
    )
    a = submit(env, contract=limited.contract_id)
    b = submit(env, contract=limited.contract_id, target="server:web-2")
    assert a.decision.status == b.decision.status == DecisionStatus.ALLOW
    assert env.rt.execution.execute(a.action_id, "cost").status == ActionStatus.COMMITTED
    assert env.rt.execution.execute(b.action_id, "cost").status == ActionStatus.EXPIRED
    assert env.rt.state.committed().get("server:web-2").status == "active"
    assert (
        ReasonCode.LIMIT_EXCEEDED in submit(env, contract=limited.contract_id).decision.reason_codes
    )


def test_wrong_agent_cannot_execute(env):
    sub = submit(env)
    with pytest.raises(ExecutionError) as err:
        env.rt.execution.execute(sub.action_id, "other")
    assert err.value.code == ReasonCode.IDENTITY_MISMATCH


def child_request(**extra):
    base = {"prohibited_resources": ("server:web-4",), "limits": {"actions": 2}}
    base.update(extra)
    return contract_request(
        "other",
        "task-1",
        extra.pop("ops", ["stop_server"]),
        extra.pop("scope", ["server:web-1"]),
        **{k: v for k, v in base.items() if k not in ("ops", "scope")},
    )


@pytest.mark.parametrize(
    "extra",
    [
        {"tools": ("cloud", "repo")},
        {"ops": ["stop_server", "delete_database"]},
        {"scope": ["server:*"]},
        {"prohibited_resources": ()},
        {"may_delegate": True, "max_delegation_depth": 1},
        {"limits": {"actions": 5}},
        {"limits": {}},
    ],
)
def test_delegation_escalation_rejected(env, extra):
    with pytest.raises(PassportError) as err:
        env.rt.passport.delegate(env.contract, child_request(**extra), "cost")
    assert err.value.code == ReasonCode.DELEGATION_NOT_PERMITTED


def test_delegation_rules_end_to_end(env):
    with pytest.raises(PassportError):
        env.rt.passport.delegate(env.contract, child_request(), "other")
    child = env.rt.passport.delegate(env.contract, child_request(), "cost")
    ok = submit(env, agent="other", contract=child.contract_id)
    assert ok.decision.status == DecisionStatus.ALLOW
    denied = submit(env, agent="other", contract=child.contract_id, target="server:web-2")
    assert ReasonCode.RESOURCE_NOT_PERMITTED in denied.decision.reason_codes
    env.rt.execution.execute(ok.action_id, "other")
    env.rt.passport.revoke(env.contract, "parent revoked")
    later = submit(env, agent="other", contract=child.contract_id, op="start_server")
    assert ReasonCode.CONTRACT_REVOKED in later.decision.reason_codes


def test_child_usage_counts_against_parent(env):
    child = env.rt.passport.delegate(
        env.contract, child_request(ops=["stop_server", "start_server"]), "cost"
    )
    for op in ("stop_server", "start_server"):
        sub = submit(env, agent="other", contract=child.contract_id, op=op)
        assert env.rt.execution.execute(sub.action_id, "other").status == ActionStatus.COMMITTED
    parent_one = submit(env, target="server:web-2")
    assert env.rt.execution.execute(parent_one.action_id, "cost").status == ActionStatus.COMMITTED
    assert ReasonCode.LIMIT_EXCEEDED in submit(env, target="server:web-3").decision.reason_codes


def test_every_decision_is_recorded(env):
    for kwargs in ({}, {"target": "server:batch-1"}, {"auth": "other"}):
        submit(env, **kwargs)
    with env.rt.db.read() as conn:
        n = conn.execute(
            "SELECT COUNT(*) FROM events WHERE event_type = 'decision.made'"
        ).fetchone()[0]
    assert n == 3 and env.rt.events.verify().ok
