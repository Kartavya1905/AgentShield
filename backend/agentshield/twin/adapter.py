"""Common environment adapter interface. Environment-specific code lives in environments/."""

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from agentshield.core.schemas import ResourceRef
from agentshield.twin.engine import StepResult, simulate_action
from agentshield.twin.model import EnvironmentState
from agentshield.twin.specs import ActionRegistry, ActionSpec, BoundAction


@dataclass(frozen=True)
class ExecutionResult:
    ok: bool
    observed: EnvironmentState | None = None
    partial: bool = False
    error: str | None = None


class RollbackNotSupportedError(NotImplementedError):
    pass


class EnvironmentAdapter(ABC):
    name: str

    def __init__(self) -> None:
        self.registry = ActionRegistry(self.action_specs())

    @abstractmethod
    def action_specs(self) -> Iterable[ActionSpec]: ...

    @abstractmethod
    def discover(self) -> EnvironmentState:
        """Initial resources and relationships of the protected environment."""

    @abstractmethod
    def get_state(self) -> EnvironmentState:
        """Current state as the environment itself reports it (observed state)."""

    @abstractmethod
    def execute(self, action: BoundAction) -> ExecutionResult:
        """Perform a validated action. Only the protected execution gateway may call this."""

    def normalize(
        self,
        tool: str,
        operation: str,
        target: ResourceRef | Mapping[str, Any],
        parameters: Mapping[str, Any] | None = None,
    ) -> BoundAction:
        return self.registry.bind(tool, operation, target, parameters)

    def validate_preconditions(
        self, state: EnvironmentState, action: BoundAction
    ) -> tuple[str, ...]:
        return tuple(action.spec.preconditions(state, action.target, action.params))

    def simulate(self, state: EnvironmentState, action: BoundAction) -> StepResult:
        return simulate_action(state, action)[0]

    def rollback(self, action: BoundAction) -> ExecutionResult:
        raise RollbackNotSupportedError(action.spec.name)

    def default_policies(self) -> tuple[str, ...]:
        """Policy YAML documents that ship with the environment."""
        return ()

    def reset(self, state: EnvironmentState) -> None:
        """Replace the environment with `state`. Only simulated environments support this."""
        raise NotImplementedError(f"{self.name} cannot be reset")

    def inject_fault(self, fault: Mapping[str, Any]) -> None:
        """Arm a fault for the next execute(). Only simulated environments support this."""
        raise NotImplementedError(f"{self.name} does not support fault injection")
