"""Stand-in for real cloud infrastructure. It applies the declared action semantics plus injected
faults, so its state can diverge from what the twin predicted. No real cloud is ever contacted."""

from typing import Literal

from pydantic import model_validator

from agentshield.core.schemas import Identifier, ResourceKey, StrictModel
from agentshield.twin.adapter import ExecutionResult
from agentshield.twin.engine import simulate_action
from agentshield.twin.model import Delta, EnvironmentState
from agentshield.twin.specs import BoundAction


class Fault(StrictModel):
    kind: Literal["fail", "partial", "drift"]
    resource: ResourceKey | None = None
    status: Identifier | None = None

    @model_validator(mode="after")
    def _drift_target(self) -> "Fault":
        if (self.kind == "drift") != (self.resource is not None and self.status is not None):
            raise ValueError("drift faults need resource and status; other faults take neither")
        return self


def _first_half(delta: Delta) -> Delta:
    changes = [("u", r) for r in delta.upserts] + [("d", k) for k in delta.deletes]
    kept = changes[: len(changes) // 2]
    return Delta(
        upserts=tuple(r for kind, r in kept if kind == "u"),
        deletes=tuple(k for kind, k in kept if kind == "d"),
    )


class CloudSimulator:
    def __init__(self, state: EnvironmentState) -> None:
        self._state = state
        self._armed: Fault | None = None

    @property
    def state(self) -> EnvironmentState:
        return self._state

    def arm(self, fault: Fault) -> None:
        self._armed = fault

    def execute(self, action: BoundAction) -> ExecutionResult:
        fault, self._armed = self._armed, None
        if fault and fault.kind == "fail":
            return ExecutionResult(False, self._state, error="injected failure")
        step, new_state = simulate_action(self._state, action)
        if not step.ok or step.delta is None:
            return ExecutionResult(False, self._state, error="; ".join(step.failures))
        if fault and fault.kind == "partial":
            self._state = self._state.apply(_first_half(step.delta))
            return ExecutionResult(False, self._state, partial=True, error="injected partial run")
        if fault and fault.kind == "drift":
            drifted = new_state.get(fault.resource)
            if drifted is None:
                raise ValueError(f"drift target {fault.resource} does not exist")
            new_state = new_state.apply(Delta(upserts=(drifted.evolve(status=fault.status),)))
        self._state = new_state
        return ExecutionResult(True, new_state)
