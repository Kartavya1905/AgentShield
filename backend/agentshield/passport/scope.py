"""Pure authorization rules. No I/O, so the property tests can exercise them directly."""

import fnmatch
from collections.abc import Iterable, Mapping

from agentshield.core.schemas import AuthorizationContract, ReasonCode

Reason = tuple[ReasonCode, str]


def matches(key: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(key, p) for p in patterns)


def pattern_covered(child: str, parents: Iterable[str]) -> bool:
    """Selectors use only '*'. If the child pattern, read as a literal string, matches a parent
    pattern, the parent's wildcards absorb the child's, so every key the child matches the parent
    matches too. This is sound but conservative."""
    return any(fnmatch.fnmatchcase(child, p) for p in parents)


def scope_violations(
    contract: AuthorizationContract,
    tool: str,
    operation: str,
    target_key: str,
    write_keys: Iterable[str] = (),
) -> list[Reason]:
    out: list[Reason] = []
    if tool not in contract.permitted_tools:
        out.append((ReasonCode.TOOL_NOT_PERMITTED, f"tool {tool} not permitted"))
    if operation not in contract.permitted_operations:
        out.append((ReasonCode.OPERATION_NOT_PERMITTED, f"operation {operation} not permitted"))
    # Deny wins, and applies to everything the action writes, not just its target.
    denied = sorted(
        k for k in {target_key, *write_keys} if matches(k, contract.prohibited_resources)
    )
    if denied:
        out.append((ReasonCode.RESOURCE_PROHIBITED, "prohibited: " + ", ".join(denied)))
    if not matches(target_key, contract.allowed_resources):
        out.append((ReasonCode.RESOURCE_NOT_PERMITTED, f"{target_key} outside allowed resources"))
    return out


def permits(contract: AuthorizationContract, tool: str, operation: str, key: str) -> bool:
    return not scope_violations(contract, tool, operation, key)


def delegation_violations(
    parent: AuthorizationContract,
    child: AuthorizationContract,
    parent_remaining: Mapping[str, int],
) -> list[str]:
    """Why `child` would grant more than `parent`. Empty means child is within parent."""
    out: list[str] = []
    if child.parent_contract_id != parent.contract_id:
        out.append("parent reference mismatch")
    if not parent.may_delegate or parent.max_delegation_depth < 1:
        out.append("parent may not delegate")
    if child.max_delegation_depth > parent.max_delegation_depth - 1:
        out.append("delegation depth not reduced")
    if extra := set(child.permitted_tools) - set(parent.permitted_tools):
        out.append(f"tools beyond parent: {sorted(extra)}")
    if extra := set(child.permitted_operations) - set(parent.permitted_operations):
        out.append(f"operations beyond parent: {sorted(extra)}")
    if wider := [
        p for p in child.allowed_resources if not pattern_covered(p, parent.allowed_resources)
    ]:
        out.append(f"resources beyond parent: {wider}")
    if dropped := set(parent.prohibited_resources) - set(child.prohibited_resources):
        out.append(f"drops parent prohibitions: {sorted(dropped)}")
    for key, remaining in sorted(parent_remaining.items()):
        if child.limits.get(key, remaining + 1) > remaining:
            out.append(f"limit {key} must be at most {remaining}")
    if child.not_before < parent.not_before or child.expires_at > parent.expires_at:
        out.append("validity window exceeds parent")
    return out
