from datetime import UTC, datetime, timedelta

import pytest

from agentshield.core.schemas import AuthorizationContract, ReasonCode
from agentshield.passport.keys import Issuer
from agentshield.passport.scope import (
    delegation_violations,
    pattern_covered,
    permits,
    scope_violations,
)

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


def contract(**overrides):
    data = {
        "contract_id": "parent",
        "agent_id": "a",
        "task_id": "t",
        "issuer": "local-authority",
        "objective": "o",
        "permitted_tools": ["cloud"],
        "permitted_operations": ["stop_server", "terminate_server"],
        "allowed_resources": ["server:web-*"],
        "prohibited_resources": ["server:web-4"],
        "limits": {"actions": 3},
        "may_delegate": True,
        "max_delegation_depth": 1,
        "issued_at": NOW,
        "not_before": NOW,
        "expires_at": NOW + timedelta(hours=1),
        "nonce": "a" * 32,
    }
    data.update(overrides)
    return AuthorizationContract.model_validate(data)


PARENT = contract()


def child(**overrides):
    base = {
        "contract_id": "child",
        "parent_contract_id": "parent",
        "allowed_resources": ["server:web-1"],
        "limits": {"actions": 2},
        "may_delegate": False,
        "max_delegation_depth": 0,
    }
    return contract(**{**base, **overrides})


def test_scope_rules():
    assert permits(PARENT, "cloud", "stop_server", "server:web-1")
    assert not permits(PARENT, "repo", "stop_server", "server:web-1")
    assert not permits(PARENT, "cloud", "delete_database", "server:web-1")
    assert not permits(PARENT, "cloud", "stop_server", "server:batch-1")
    codes = [c for c, _ in scope_violations(PARENT, "cloud", "stop_server", "server:web-4")]
    assert codes == [ReasonCode.RESOURCE_PROHIBITED]
    via_writes = scope_violations(PARENT, "cloud", "stop_server", "server:web-1", ["server:web-4"])
    assert [c for c, _ in via_writes] == [ReasonCode.RESOURCE_PROHIBITED]


@pytest.mark.parametrize(
    ("pattern", "parents", "covered"),
    [
        ("server:web-1", ["server:web-*"], True),
        ("server:web-*", ["server:web-*"], True),
        ("server:web-*x", ["server:web-*"], True),
        ("server:*", ["server:web-*"], False),
        ("*", ["server:*"], False),
        ("database:orders", ["server:*", "database:*"], True),
    ],
)
def test_pattern_coverage(pattern, parents, covered):
    assert pattern_covered(pattern, parents) is covered


def test_valid_child_has_no_violations():
    assert delegation_violations(PARENT, child(), PARENT.limits) == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"permitted_tools": ["cloud", "repo"]},
        {"permitted_operations": ["stop_server", "delete_database"]},
        {"allowed_resources": ["server:*"]},
        {"prohibited_resources": []},
        {"may_delegate": True, "max_delegation_depth": 1},
        {"limits": {"actions": 4}},
        {"limits": {}},
        {"expires_at": NOW + timedelta(hours=2)},
        {"parent_contract_id": "someone-else"},
    ],
)
def test_escalations_detected(overrides):
    assert delegation_violations(PARENT, child(**overrides), PARENT.limits)


def test_parent_without_delegation_right():
    parent = contract(may_delegate=False, max_delegation_depth=0)
    assert delegation_violations(parent, child(), parent.limits)


def test_signatures_bind_every_field():
    issuer = Issuer.ephemeral()
    sig = issuer.sign(PARENT.signing_payload())
    assert issuer.verify(PARENT.signing_payload(), sig)
    widened = PARENT.model_copy(update={"allowed_resources": ("*",)})
    assert not issuer.verify(widened.signing_payload(), sig)
    assert not Issuer.ephemeral().verify(PARENT.signing_payload(), sig)
    assert not issuer.verify(PARENT.signing_payload(), "not-base64!!")
    assert not issuer.verify(PARENT.signing_payload(), None)
