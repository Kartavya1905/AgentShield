"""Sentinel: predicts an action's modelled consequences on committed state plus pending
reservations and checks the safety invariants before anything executes.

Cumulative effects are covered because the prediction starts from everything already committed
and everything already reserved, not from the action in isolation.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from agentshield.core.schemas import ReasonCode
from agentshield.passport.scope import Reason
from agentshield.policy.registry import PolicyRegistry, Violation
from agentshield.state.manager import StateManager
from agentshield.twin.engine import simulate
from agentshield.twin.graph import dependents
from agentshield.twin.specs import ActionRegistry, BoundAction, EffectCompleteness, RiskClass

RISK_RANK = {RiskClass.LOW: 0, RiskClass.MEDIUM: 1, RiskClass.HIGH: 2, RiskClass.CRITICAL: 3}


@dataclass(frozen=True)
class SentinelConfig:
    max_steps: int = 5
    # Actions whose effects are only partly modelled: at or above this risk they are blocked,
    # below it they need human approval. Never silently allowed.
    unknown_effect_block_at: RiskClass = RiskClass.HIGH
    # Irreversible actions at or above this risk need approval (None disables the rule).
    irreversible_approval_at: RiskClass | None = RiskClass.CRITICAL


@dataclass(frozen=True)
class Assessment:
    findings: tuple[Reason, ...]
    violated: tuple[str, ...]
    evaluated: tuple[str, ...]
    policy_version: str
    predicted: dict[str, Any] = field(default_factory=dict)


def _key(v: Violation) -> tuple:
    return (v.invariant_id, v.resources, v.message)


class Sentinel:
    def __init__(
        self,
        state: StateManager,
        registry: ActionRegistry,
        policies: PolicyRegistry,
        config: SentinelConfig | None = None,
    ) -> None:
        self._state = state
        self._registry = registry
        self.policies = policies
        self.config = config or SentinelConfig()

    def assess(self, action: BoundAction, planned: Sequence[BoundAction] = ()) -> Assessment:
        projection = self._state.projection(self._registry)
        base = projection.state
        spec = action.spec
        before = self.policies.evaluate(base, base)
        predicted: dict[str, Any] = {
            "base_state_hash": base.state_hash(),
            "pending_reservations": list(projection.applied),
            "stale_reservations": [action_id for action_id, _ in projection.failed],
            "preexisting_violations": sorted({v.invariant_id for v in before.violations}),
        }
        sim = simulate(base, [action, *planned], self.config.max_steps)
        first = sim.steps[0]
        if not first.ok or first.delta is None:
            return Assessment(
                ((ReasonCode.PRECONDITION_FAILED, "; ".join(first.failures)),),
                (),
                before.evaluated,
                before.version,
                predicted,
            )
        post = base.apply(first.delta)
        after = self.policies.evaluate(base, post)
        # Only new or changed violations count, so a degraded state can still be repaired.
        old = {_key(v) for v in before.violations}
        new = [v for v in after.violations if _key(v) not in old]
        findings: list[Reason] = []
        for v in new:
            if v.severity == "soft":
                findings.append(
                    (ReasonCode.SOFT_POLICY_VIOLATION, f"{v.invariant_id}: {v.message}")
                )
            elif v.rule_kind == "dependencies_satisfied":
                findings.append((ReasonCode.DEPENDENCY_VIOLATION, f"{v.invariant_id}: {v.message}"))
            else:
                findings.append((ReasonCode.INVARIANT_VIOLATION, f"{v.invariant_id}: {v.message}"))
        rank = RISK_RANK[spec.risk]
        if spec.completeness != EffectCompleteness.KNOWN:
            blocked = rank >= RISK_RANK[self.config.unknown_effect_block_at]
            code = ReasonCode.UNKNOWN_EFFECT_HIGH_RISK if blocked else ReasonCode.UNKNOWN_EFFECT
            findings.append((code, f"{spec.name} effects are {spec.completeness.value}"))
        threshold = self.config.irreversible_approval_at
        if not spec.reversible and threshold is not None and rank >= RISK_RANK[threshold]:
            findings.append((ReasonCode.IRREVERSIBLE_OPERATION, f"{spec.name} cannot be undone"))
        if planned:
            findings.extend(self._planned_path(sim, post))
        writes = first.delta.touched()
        impacted = sorted(set().union(*(dependents(base, k) for k in writes)) - writes)
        predicted.update(
            {
                "post_state_hash": post.state_hash(),
                "changed": sorted(writes),
                "dependents": impacted,
                "new_violations": [
                    {"invariant": v.invariant_id, "severity": v.severity, "message": v.message}
                    for v in new
                ],
                "risk_score": rank
                + 1
                + (not spec.reversible)
                + (spec.completeness != EffectCompleteness.KNOWN)
                + min(len(impacted), 5),
            }
        )
        violated = tuple(dict.fromkeys(v.invariant_id for v in new))
        return Assessment(tuple(findings), violated, after.evaluated, after.version, predicted)

    def _planned_path(self, sim, post) -> list[Reason]:
        """Problems later in the agent's declared plan raise scrutiny but do not by themselves
        block a step that is safe on its own."""
        if not sim.ok:
            failed = next(s for s in sim.steps if not s.ok)
            return [(ReasonCode.SOFT_POLICY_VIOLATION, f"planned path fails: {failed.failures}")]
        later = self.policies.evaluate(post, sim.final)
        old = {_key(v) for v in self.policies.evaluate(post, post).violations}
        return [
            (ReasonCode.SOFT_POLICY_VIOLATION, f"planned path breaks {v.invariant_id}")
            for v in later.violations
            if _key(v) not in old
        ]
