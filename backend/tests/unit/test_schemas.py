from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from agentshield.core.schemas import (
    ActionProposal,
    AuthorizationContract,
    Decision,
    DecisionStatus,
    ReasonCode,
    SafetyModule,
)

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


def proposal(**overrides):
    data = {
        "agent_id": "agent-cost-1",
        "task_id": "task-1",
        "tool": "cloud",
        "operation": "terminate_server",
        "target": {"resource_type": "server", "resource_id": "web-1"},
        "authorization_ref": "contract-1",
        "idempotency_key": "req-1",
        "requested_at": NOW,
    }
    data.update(overrides)
    return ActionProposal.model_validate(data)


def contract(**overrides):
    data = {
        "contract_id": "contract-1",
        "agent_id": "agent-cost-1",
        "task_id": "task-1",
        "issuer": "operator",
        "objective": "reduce cost",
        "permitted_tools": ["cloud"],
        "permitted_operations": ["terminate_server"],
        "allowed_resources": ["server:web-*"],
        "issued_at": NOW,
        "not_before": NOW,
        "expires_at": NOW + timedelta(hours=1),
        "nonce": "a" * 32,
    }
    data.update(overrides)
    return AuthorizationContract.model_validate(data)


def decision(**overrides):
    data = {
        "decision_id": "dec-1",
        "action_id": "act-1",
        "status": DecisionStatus.BLOCK,
        "reason_codes": [ReasonCode.INVARIANT_VIOLATION],
        "responsible_module": SafetyModule.SENTINEL,
        "decided_at": NOW,
    }
    data.update(overrides)
    return Decision.model_validate(data)


def test_valid_models():
    assert proposal().target.resource_id == "web-1"
    assert contract().signing_payload().get("signature") is None
    assert decision().status == DecisionStatus.BLOCK


def test_unknown_fields_rejected():
    with pytest.raises(ValidationError):
        proposal(run_as_root=True)


@pytest.mark.parametrize("agent_id", ["аgent", "../etc", "a b", "", "x" * 200, "a/b"])
def test_identifier_rejects_lookalikes_and_paths(agent_id):
    with pytest.raises(ValidationError):
        proposal(agent_id=agent_id)


def test_parameters_must_be_canonical_and_bounded():
    with pytest.raises(ValidationError):
        proposal(parameters={"x": float("nan")})
    with pytest.raises(ValidationError):
        proposal(parameters={"blob": "x" * 20_000})


def test_models_are_frozen():
    with pytest.raises(ValidationError):
        proposal().agent_id = "other"


def test_contract_time_rules():
    with pytest.raises(ValidationError):
        contract(issued_at=NOW.replace(tzinfo=None), not_before=NOW.replace(tzinfo=None))
    with pytest.raises(ValidationError):
        contract(expires_at=NOW)
    with pytest.raises(ValidationError):
        contract(not_before=NOW - timedelta(seconds=1))
    offset = contract(
        issued_at=NOW.astimezone(timezone(timedelta(hours=5))),
        not_before=NOW,
    )
    assert offset.issued_at.tzinfo == UTC


def test_delegation_depth_requires_permission():
    with pytest.raises(ValidationError):
        contract(max_delegation_depth=1)
    assert contract(may_delegate=True, max_delegation_depth=1).max_delegation_depth == 1


def test_decision_consistency_rules():
    with pytest.raises(ValidationError):
        decision(reason_codes=[])
    with pytest.raises(ValidationError):
        decision(status=DecisionStatus.REPLAN)
    with pytest.raises(ValidationError):
        decision(status=DecisionStatus.ALLOW, violated_constraints=["min_servers"])
    with pytest.raises(ValidationError):
        decision(expires_at=NOW)
    assert decision(status=DecisionStatus.ALLOW, reason_codes=[]).status == DecisionStatus.ALLOW
