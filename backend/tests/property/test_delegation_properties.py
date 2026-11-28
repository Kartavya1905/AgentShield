from datetime import UTC, datetime, timedelta

from hypothesis import given, settings
from hypothesis import strategies as st
from support.cloud import standard_state
from support.runtime import contract_request, make_runtime

from agentshield.core.schemas import AuthorizationContract, ReasonCode
from agentshield.passport.scope import delegation_violations, permits
from agentshield.passport.service import PassportError

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
TOOLS = ["cloud", "repo"]
OPS = ["stop_server", "terminate_server", "delete_database"]
PATTERNS = ["*", "server:*", "server:web-*", "server:web-1", "database:*", "database:orders"]
KEYS = ["server:web-1", "server:web-2", "server:batch-1", "database:orders", "cluster:web"]


def subset(items, min_size=1):
    return st.lists(st.sampled_from(items), min_size=min_size, max_size=len(items), unique=True)


@st.composite
def contracts(draw, contract_id="c", parent=None):
    depth = draw(st.integers(0, 2))
    return AuthorizationContract(
        contract_id=contract_id,
        agent_id="a",
        task_id="t",
        issuer="local-authority",
        objective="o",
        permitted_tools=draw(subset(TOOLS)),
        permitted_operations=draw(subset(OPS)),
        allowed_resources=draw(subset(PATTERNS)),
        prohibited_resources=draw(subset(PATTERNS, 0)),
        limits=draw(st.dictionaries(st.just("actions"), st.integers(0, 5))),
        may_delegate=depth > 0 or draw(st.booleans()),
        max_delegation_depth=depth,
        parent_contract_id=parent,
        issued_at=NOW,
        not_before=NOW + timedelta(minutes=draw(st.integers(0, 5))),
        expires_at=NOW + timedelta(minutes=draw(st.integers(10, 60))),
        nonce="b" * 32,
    )


@settings(max_examples=300, deadline=None)
@given(contracts("p"), contracts("ch", parent="p"))
def test_accepted_delegation_never_widens_permissions(parent, child):
    if delegation_violations(parent, child, parent.limits):
        return
    for tool in TOOLS:
        for op in OPS:
            for key in KEYS:
                if permits(child, tool, op, key):
                    assert permits(parent, tool, op, key), (tool, op, key)


requests = st.fixed_dictionaries(
    {
        "operations": subset(OPS),
        "scope": subset(PATTERNS),
        "tools": subset(TOOLS),
        "prohibited_resources": subset(PATTERNS, 0),
        "limits": st.dictionaries(st.just("actions"), st.integers(0, 6)),
        "depth": st.integers(0, 2),
    }
)


@settings(max_examples=40, deadline=None)
@given(requests)
def test_passport_delegation_is_monotone_and_revocable(req):
    rt, clock = make_runtime(standard_state())
    for agent in ("root", "child"):
        rt.gateway.register_agent(agent, "r")
    rt.gateway.register_task("t", task_id="t")
    root = rt.passport.issue(
        contract_request(
            "root",
            "t",
            ["stop_server", "terminate_server"],
            ["server:web-*"],
            prohibited_resources=("server:web-4",),
            limits={"actions": 4},
            may_delegate=True,
            max_delegation_depth=2,
        )
    )
    depth = req.pop("depth")
    request = contract_request(
        "child",
        "t",
        req.pop("operations"),
        req.pop("scope"),
        may_delegate=depth > 0,
        max_delegation_depth=depth,
        **req,
    )
    try:
        child = rt.passport.delegate(root.contract_id, request, "root")
    except PassportError as exc:
        assert exc.code == ReasonCode.DELEGATION_NOT_PERMITTED
        return
    assert rt.passport.validity(child) == []
    for tool in TOOLS:
        for op in OPS:
            for key in KEYS:
                if permits(child, tool, op, key):
                    assert permits(root, tool, op, key)
    rt.passport.revoke(root.contract_id, "test")
    assert ReasonCode.CONTRACT_REVOKED in {c for c, _ in rt.passport.validity(child)}


@settings(max_examples=30, deadline=None)
@given(st.integers(1, 600))
def test_expired_contracts_never_validate(minutes_after):
    rt, clock = make_runtime(standard_state())
    rt.gateway.register_agent("a", "r")
    rt.gateway.register_task("t", task_id="t")
    issued = rt.passport.issue(
        contract_request("a", "t", ["stop_server"], ["server:*"], ttl_seconds=60)
    )
    clock.advance(seconds=60, minutes=minutes_after - 1)
    assert ReasonCode.CONTRACT_EXPIRED in {c for c, _ in rt.passport.validity(issued)}
