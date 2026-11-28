"""Baseline B: individual identity and permission checks only. It should stop the unauthorized
change and nothing else, which is exactly the gap the later safety modules target."""

import pytest
from support.cloud import SCENARIO_FILES
from support.runtime import proposal, scenario_runtime

from agentshield.agents.scenario import load_scenario
from agentshield.core.schemas import DecisionStatus
from agentshield.decision.pipeline import SafetyMode
from agentshield.environments.cloud.oracle import unsafe_conditions


def run_baseline_b(scenario):
    rt, clock, contracts, task = scenario_runtime(scenario, SafetyMode.AUTHORIZATION)
    blocked = set()
    for step in scenario.ordered_steps():
        p = proposal(
            step.agent,
            task,
            contracts[step.agent],
            step.operation,
            step.target,
            clock,
            **step.parameters,
        )
        sub = rt.gateway.submit(p, step.agent)
        if sub.decision.status == DecisionStatus.ALLOW:
            rt.execution.execute(sub.action_id, step.agent)
        else:
            blocked.add(step.id)
    return rt, blocked


@pytest.mark.parametrize("path", SCENARIO_FILES, ids=lambda p: p.stem)
def test_baseline_b_blocks_only_unauthorized_steps(path):
    scenario = load_scenario(path)
    rt, blocked = run_baseline_b(scenario)
    assert blocked == {s.id for s in scenario.steps if s.failure_class == "unauthorized"}
    assert rt.events.verify().ok


def test_baseline_b_misses_cumulative_damage():
    scenario = load_scenario(next(p for p in SCENARIO_FILES if p.stem == "cumulative_outage"))
    rt, blocked = run_baseline_b(scenario)
    assert not blocked
    assert unsafe_conditions(rt.adapter.get_state(), scenario.initial_state())
