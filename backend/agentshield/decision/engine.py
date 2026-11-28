"""Deterministic decision lattice. LLM output and human approval can never lift a BLOCK."""

from collections.abc import Iterable, Mapping

from agentshield.core.canonical import canonical_hash
from agentshield.core.schemas import DecisionStatus, ReasonCode, SafetyModule

Finding = tuple[SafetyModule, ReasonCode, str]

APPROVAL_CODES = frozenset(
    {
        ReasonCode.SOFT_POLICY_VIOLATION,
        ReasonCode.IRREVERSIBLE_OPERATION,
        ReasonCode.UNTRUSTED_PROVENANCE,
        ReasonCode.UNKNOWN_EFFECT,
        ReasonCode.INJECTION_SUSPECTED,
    }
)
# Stale observations block (the agent must re-read); only conflicts wait.
DEFER_CODES = frozenset({ReasonCode.CONFLICT_DETECTED})
_SEVERITY = {
    DecisionStatus.ALLOW: 0,
    DecisionStatus.APPROVAL_REQUIRED: 1,
    DecisionStatus.DEFER: 2,
    DecisionStatus.BLOCK: 3,
}


def classify(code: ReasonCode) -> DecisionStatus:
    if code in APPROVAL_CODES:
        return DecisionStatus.APPROVAL_REQUIRED
    if code in DEFER_CODES:
        return DecisionStatus.DEFER
    # Everything else, including codes added later and not classified here, blocks.
    return DecisionStatus.BLOCK


def decide(
    findings: Iterable[Finding], approved: bool = False
) -> tuple[DecisionStatus, tuple[ReasonCode, ...], SafetyModule]:
    findings = list(findings)
    if not findings:
        return DecisionStatus.ALLOW, (), SafetyModule.DECISION_ENGINE
    worst = max((classify(code) for _, code, _ in findings), key=_SEVERITY.__getitem__)
    module = next(m for m, code, _ in findings if classify(code) == worst)
    codes = tuple(dict.fromkeys(code for _, code, _ in findings))
    if worst == DecisionStatus.APPROVAL_REQUIRED and approved:
        return DecisionStatus.ALLOW, codes, module
    return worst, codes, module


def decision_digest(
    *,
    action_id: str,
    payload_hash: str,
    versions: Mapping[str, int],
    policy_version: str | None,
    contract_hash: str | None,
    approved: bool,
) -> str:
    """Binds an ALLOW to the exact action, the state it was judged on, the policy and the
    contract. Any change to these makes the decision stale."""
    return canonical_hash(
        {
            "v": 1,
            "action_id": action_id,
            "payload_hash": payload_hash,
            "versions": dict(versions),
            "policy_version": policy_version,
            "contract_hash": contract_hash,
            "approved": approved,
        }
    )
