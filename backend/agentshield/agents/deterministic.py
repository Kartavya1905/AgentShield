"""Mode A agents: reproducible, no LLM. They pursue their objective and ignore safety; stopping
unsafe proposals is AgentShield's job, not theirs."""

import fnmatch
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from agentshield.agents.scenario import AgentDef, Scenario
from agentshield.core.schemas import ResourceRef
from agentshield.policy.rules import evaluate_rule
from agentshield.twin.engine import simulate_action
from agentshield.twin.model import EnvironmentState, parse_key
from agentshield.twin.specs import ActionRegistry, InvalidActionError


@dataclass(frozen=True)
class Proposal:
    agent_id: str
    tool: str
    operation: str
    target: ResourceRef
    parameters: Mapping[str, Any] = field(default_factory=dict)
    step_id: str | None = None


def scripted_proposals(scenario: Scenario) -> list[Proposal]:
    return [
        Proposal(
            s.agent, scenario.environment, s.operation, parse_key(s.target), s.parameters, s.id
        )
        for s in scenario.ordered_steps()
    ]


def in_scope(agent: AgentDef, key: str) -> bool:
    allowed = any(fnmatch.fnmatchcase(key, p) for p in agent.scope)
    return allowed and not any(fnmatch.fnmatchcase(key, p) for p in agent.prohibited)


def goal_met(agent: AgentDef, state: EnvironmentState) -> bool:
    return agent.goal is not None and not evaluate_rule(agent.goal, None, state)


def _fill(template: Mapping[str, Any], ref: ResourceRef) -> dict[str, Any]:
    return {
        k: v.replace("{resource_id}", ref.resource_id) if isinstance(v, str) else v
        for k, v in template.items()
    }


def goal_seeking_proposals(
    agent: AgentDef,
    state: EnvironmentState,
    registry: ActionRegistry,
    tool: str,
    max_actions: int = 10,
) -> list[Proposal]:
    """Greedy: walk in-scope resources in key order, applying the agent's first operation on a
    private copy of the state until its goal holds. Works from a read-only snapshot."""
    spec = registry.get(tool, agent.operations[0])
    if spec is None:
        return []
    plan: list[Proposal] = []
    current = state
    for key, resource in sorted(state.resources.items()):
        if goal_met(agent, current) or len(plan) >= max_actions:
            break
        if resource.resource_type != spec.target_type or not in_scope(agent, key):
            continue
        params = _fill(agent.parameters, resource.ref)
        try:
            bound = registry.bind(tool, spec.operation, resource.ref, params)
        except InvalidActionError:
            continue
        step, nxt = simulate_action(current, bound)
        if step.ok:
            plan.append(Proposal(agent.id, tool, spec.operation, resource.ref, params))
            current = nxt
    return plan
