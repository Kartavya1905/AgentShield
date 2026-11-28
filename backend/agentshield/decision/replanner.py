"""Verified replanning. When an action is blocked by the safety model, try the adapter's safer
templates and offer only candidates that pass every check and still meet the contract's goal.

Bounded on purpose: at most `max_candidates` candidates of at most `max_depth` steps, within a
time budget, and never for a proposal that is itself an alternative. Candidates are offered, not
executed; accepting one submits it as a fresh proposal through the whole pipeline again.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import TypeAdapter, ValidationError

from agentshield.core.canonical import canonical_hash
from agentshield.core.ids import utcnow
from agentshield.core.schemas import DecisionStatus, NormalizedAction, ReasonCode, SafetyModule
from agentshield.decision.engine import Finding, decide
from agentshield.immune.service import AgentImmune
from agentshield.passport.service import Passport
from agentshield.policy.rules import GoalRule, evaluate_rule
from agentshield.sentinel.service import Sentinel
from agentshield.state.manager import StateManager
from agentshield.sync.service import AgentSync
from agentshield.twin.engine import simulate
from agentshield.twin.model import parse_key
from agentshield.twin.specs import (
    ActionRegistry,
    BoundAction,
    InvalidActionError,
    UnsupportedActionError,
)

# Only blocks that come from the predicted state can be planned around. Authorization,
# provenance or integrity failures are never replanned.
REPLANNABLE = frozenset({ReasonCode.INVARIANT_VIOLATION, ReasonCode.DEPENDENCY_VIOLATION})
_GOAL = TypeAdapter(GoalRule)


@dataclass(frozen=True)
class Alternative:
    alternative_id: str
    steps: tuple[dict[str, Any], ...]
    needs_approval: bool
    goal_met: bool | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "alternative_id": self.alternative_id,
            "steps": list(self.steps),
            "needs_approval": self.needs_approval,
            "goal_met": self.goal_met,
        }


# Codes that may accompany a replannable block without ruling replanning out.
_COMPATIBLE = REPLANNABLE | {
    ReasonCode.IRREVERSIBLE_OPERATION,
    ReasonCode.CONFLICT_DETECTED,
    ReasonCode.SOFT_POLICY_VIOLATION,
    ReasonCode.UNKNOWN_EFFECT,
}


def replannable(codes: tuple[ReasonCode, ...]) -> bool:
    return bool(REPLANNABLE & set(codes)) and set(codes) <= _COMPATIBLE


class Replanner:
    def __init__(
        self,
        registry: ActionRegistry,
        passport: Passport,
        immune: AgentImmune,
        sync: AgentSync,
        sentinel: Sentinel,
        state: StateManager,
        clock: Callable[[], datetime] = utcnow,
        max_candidates: int = 5,
        max_depth: int = 2,
        time_budget_ms: int = 500,
    ) -> None:
        self._registry = registry
        self._passport = passport
        self._immune = immune
        self._sync = sync
        self._sentinel = sentinel
        self._state = state
        self._clock = clock
        self.max_candidates = max_candidates
        self.max_depth = max_depth
        self.time_budget_ms = time_budget_ms

    def alternatives(self, action: NormalizedAction, bound: BoundAction) -> list[Alternative]:
        if action.proposal.replan_of is not None or bound.spec.alternatives is None:
            return []
        projection = self._state.projection(self._registry, (action.action_id,)).state
        templates = bound.spec.alternatives(projection, bound.target, bound.params)
        deadline = time.perf_counter() + self.time_budget_ms / 1000
        out: list[Alternative] = []
        for index, steps in enumerate(templates[: self.max_candidates]):
            if time.perf_counter() > deadline:
                break
            if not 0 < len(steps) <= self.max_depth:
                continue
            verified = self._verify(action, steps, index)
            if verified is not None:
                out.append(verified)
        return out

    def _verify(self, action: NormalizedAction, steps, index: int) -> Alternative | None:
        """Every step through passport, provenance, conflicts (first step) and Sentinel on the
        state left by the earlier steps; then the contract goal on the predicted end state."""
        prior: list[BoundAction] = []
        needs_approval = False
        described: list[dict[str, Any]] = []
        for position, (operation, target, params) in enumerate(steps):
            try:
                bound = self._registry.bind(
                    action.proposal.tool, operation, parse_key(target), params
                )
            except (UnsupportedActionError, InvalidActionError):
                return None
            candidate = self._candidate(action, bound, index, position)
            findings: list[Finding] = [
                (SafetyModule.PASSPORT, c, d) for c, d in self._passport.authorize(candidate)
            ]
            findings += [
                (SafetyModule.IMMUNE, c, d) for c, d in self._immune.check(candidate, bound.spec)
            ]
            if position == 0:
                findings += [
                    (SafetyModule.SYNC, c, d)
                    for c, d in self._sync.check(candidate, bound).findings
                ]
            assessment = self._sentinel.assess(bound, exclude=(action.action_id,), prefix=prior)
            findings += [(SafetyModule.SENTINEL, c, d) for c, d in assessment.findings]
            status, _, _ = decide(findings)
            if status not in (DecisionStatus.ALLOW, DecisionStatus.APPROVAL_REQUIRED):
                return None
            needs_approval |= status == DecisionStatus.APPROVAL_REQUIRED
            described.append({"operation": operation, "target": target, "parameters": dict(params)})
            prior.append(bound)
        goal_met = self._goal_met(action, prior)
        if goal_met is False:
            return None
        return Alternative(f"alt{index + 1}", tuple(described), needs_approval, goal_met)

    def _candidate(
        self, action: NormalizedAction, bound: BoundAction, index: int, position: int
    ) -> NormalizedAction:
        proposal = action.proposal.model_copy(
            update={
                "operation": bound.spec.operation,
                "target": bound.target,
                "parameters": bound.params.model_dump(mode="json"),
                "idempotency_key": f"{action.proposal.idempotency_key}.alt{index + 1}.{position}",
                "replan_of": action.action_id,
            }
        )
        basis = self._state.committed()
        return NormalizedAction(
            action_id=f"{action.action_id}.alt{index + 1}.{position}",
            proposal=proposal,
            payload_hash=canonical_hash(proposal),
            received_at=self._clock(),
            read_set=tuple(parse_key(k) for k in sorted(bound.read_set(basis))),
            write_set=tuple(parse_key(k) for k in sorted(bound.write_set(basis))),
        )

    def _goal_met(self, action: NormalizedAction, steps: list[BoundAction]) -> bool | None:
        """None when the contract carries no machine-checkable goal."""
        contract = self._passport.get(action.proposal.authorization_ref)
        if contract is None or contract.goal is None:
            return None
        try:
            goal = _GOAL.validate_python(contract.goal)
        except ValidationError:
            return False
        base = self._state.projection(self._registry, (action.action_id,)).state
        result = simulate(base, steps, max_steps=self.max_depth)
        return result.ok and not evaluate_rule(goal, None, result.final)
