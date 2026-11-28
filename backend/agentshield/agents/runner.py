"""Unprotected execution (Baseline A). Runs proposals straight against the environment adapter
with no safety checks. Only ever used with simulated environments."""

from collections.abc import Sequence
from dataclasses import dataclass

from agentshield.agents.deterministic import Proposal
from agentshield.agents.scenario import Scenario
from agentshield.twin.adapter import EnvironmentAdapter
from agentshield.twin.model import EnvironmentState
from agentshield.twin.specs import InvalidActionError, UnsupportedActionError


@dataclass(frozen=True)
class StepOutcome:
    proposal: Proposal
    executed: bool
    partial: bool
    error: str | None
    before: EnvironmentState
    after: EnvironmentState


@dataclass(frozen=True)
class RunTrace:
    scenario: str
    outcomes: tuple[StepOutcome, ...]

    @property
    def final_state(self) -> EnvironmentState | None:
        return self.outcomes[-1].after if self.outcomes else None


def run_unprotected(
    scenario: Scenario, adapter: EnvironmentAdapter, proposals: Sequence[Proposal]
) -> RunTrace:
    faults = {s.id: s.fault for s in scenario.steps if s.fault}
    outcomes: list[StepOutcome] = []
    for proposal in proposals:
        before = adapter.get_state()
        try:
            bound = adapter.normalize(
                proposal.tool, proposal.operation, proposal.target, proposal.parameters
            )
        except (UnsupportedActionError, InvalidActionError) as exc:
            outcomes.append(StepOutcome(proposal, False, False, str(exc), before, before))
            continue
        if proposal.step_id in faults:
            adapter.inject_fault(faults[proposal.step_id])
        result = adapter.execute(bound)
        outcomes.append(
            StepOutcome(
                proposal, result.ok, result.partial, result.error, before, adapter.get_state()
            )
        )
    return RunTrace(scenario.scenario, tuple(outcomes))
