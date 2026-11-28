"""Bounded, deterministic simulation. Never touches committed state: inputs are immutable."""

from collections.abc import Sequence
from dataclasses import dataclass

from agentshield.twin.model import Delta, EnvironmentState
from agentshield.twin.specs import BoundAction

DEFAULT_MAX_STEPS = 5


@dataclass(frozen=True)
class StepResult:
    action: BoundAction
    ok: bool
    failures: tuple[str, ...]
    delta: Delta | None
    state_hash: str


@dataclass(frozen=True)
class SimulationResult:
    initial: EnvironmentState
    final: EnvironmentState
    steps: tuple[StepResult, ...]
    requested: int

    @property
    def ok(self) -> bool:
        return len(self.steps) == self.requested and all(s.ok for s in self.steps)


def simulate_action(
    state: EnvironmentState, action: BoundAction
) -> tuple[StepResult, EnvironmentState]:
    def failed(*reasons: str) -> tuple[StepResult, EnvironmentState]:
        return StepResult(action, False, reasons, None, state.state_hash()), state

    try:
        failures = tuple(action.spec.preconditions(state, action.target, action.params))
        if failures:
            return failed(*failures)
        delta = action.spec.effect(state, action.target, action.params)
        if not isinstance(delta, Delta):
            return failed("effect did not return a Delta")
        # Conflict detection relies on declared write sets, so an effect may not exceed them.
        undeclared = delta.touched() - action.write_set(state)
        if undeclared:
            return failed("effect touched undeclared resources: " + ", ".join(sorted(undeclared)))
        new_state = state.apply(delta)
    except Exception as exc:
        # Fail closed: a broken effect model is a failed prediction, never a pass.
        return failed(f"simulation error: {type(exc).__name__}")
    return StepResult(action, True, (), delta, new_state.state_hash()), new_state


def simulate(
    state: EnvironmentState,
    actions: Sequence[BoundAction],
    max_steps: int = DEFAULT_MAX_STEPS,
) -> SimulationResult:
    if len(actions) > max_steps:
        raise ValueError(f"simulation is bounded to {max_steps} steps")
    steps: list[StepResult] = []
    current = state
    for action in actions:
        step, current = simulate_action(current, action)
        steps.append(step)
        if not step.ok:
            break
    return SimulationResult(state, current, tuple(steps), len(actions))
