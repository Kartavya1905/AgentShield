import pytest

from agentshield.core.schemas import DecisionStatus, ReasonCode, SafetyModule
from agentshield.decision.engine import classify, decide, decision_digest

P, S = SafetyModule.PASSPORT, SafetyModule.SENTINEL
SOFT = (S, ReasonCode.SOFT_POLICY_VIOLATION, "soft")
HARD = (S, ReasonCode.INVARIANT_VIOLATION, "hard")
CONFLICT = (SafetyModule.SYNC, ReasonCode.CONFLICT_DETECTED, "conflict")
AUTH = (P, ReasonCode.RESOURCE_NOT_PERMITTED, "scope")


def test_lattice():
    assert decide([]) == (DecisionStatus.ALLOW, (), SafetyModule.DECISION_ENGINE)
    assert decide([SOFT])[0] == DecisionStatus.APPROVAL_REQUIRED
    assert decide([SOFT, CONFLICT])[0] == DecisionStatus.DEFER
    status, codes, module = decide([SOFT, CONFLICT, AUTH, HARD])
    assert status == DecisionStatus.BLOCK and module == P
    assert codes == (
        ReasonCode.SOFT_POLICY_VIOLATION,
        ReasonCode.CONFLICT_DETECTED,
        ReasonCode.RESOURCE_NOT_PERMITTED,
        ReasonCode.INVARIANT_VIOLATION,
    )


def test_approval_lifts_only_approval_class():
    status, codes, _ = decide([SOFT], approved=True)
    assert status == DecisionStatus.ALLOW and codes == (ReasonCode.SOFT_POLICY_VIOLATION,)
    assert decide([SOFT, HARD], approved=True)[0] == DecisionStatus.BLOCK
    assert decide([CONFLICT], approved=True)[0] == DecisionStatus.DEFER


@pytest.mark.parametrize("code", [ReasonCode.INTERNAL_ERROR, ReasonCode.PRECONDITION_FAILED])
def test_unclassified_codes_block(code):
    assert classify(code) == DecisionStatus.BLOCK


BASE = {
    "action_id": "a",
    "payload_hash": "0" * 64,
    "versions": {"server:web-1": 1},
    "policy_version": "p",
    "contract_hash": "c",
    "approved": False,
}


@pytest.mark.parametrize(
    "change",
    [
        {"action_id": "b"},
        {"payload_hash": "1" * 64},
        {"versions": {"server:web-1": 2}},
        {"versions": {"server:web-1": 1, "server:web-2": 1}},
        {"policy_version": "q"},
        {"contract_hash": "d"},
        {"approved": True},
    ],
)
def test_digest_binds_every_input(change):
    assert decision_digest(**BASE) != decision_digest(**{**BASE, **change})
    assert decision_digest(**BASE) == decision_digest(**dict(BASE))
