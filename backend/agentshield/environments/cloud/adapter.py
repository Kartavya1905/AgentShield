from collections.abc import Mapping
from importlib.resources import files
from typing import Any

from agentshield.environments.cloud.simulator import CloudSimulator, Fault
from agentshield.environments.cloud.specs import SPECS
from agentshield.twin.adapter import EnvironmentAdapter, ExecutionResult
from agentshield.twin.model import EnvironmentState
from agentshield.twin.specs import ActionSpec, BoundAction


class CloudAdapter(EnvironmentAdapter):
    name = "cloud"

    def __init__(self, initial: EnvironmentState) -> None:
        self._initial = initial
        self.simulator = CloudSimulator(initial)
        super().__init__()

    def action_specs(self) -> tuple[ActionSpec, ...]:
        return SPECS

    def discover(self) -> EnvironmentState:
        return self._initial

    def get_state(self) -> EnvironmentState:
        return self.simulator.state

    def execute(self, action: BoundAction) -> ExecutionResult:
        return self.simulator.execute(action)

    def default_policies(self) -> tuple[str, ...]:
        text = files("agentshield.environments.cloud").joinpath("policy.yaml")
        return (text.read_text(encoding="utf-8"),)

    def reset(self, state: EnvironmentState) -> None:
        self._initial = state
        self.simulator = CloudSimulator(state)

    def inject_fault(self, fault: Mapping[str, Any]) -> None:
        self.simulator.arm(Fault.model_validate(dict(fault)))
