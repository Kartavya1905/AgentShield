"""Explicit action semantics declared by adapters. Unregistered actions are unsupported."""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ValidationError

from agentshield.core.schemas import ResourceRef, StrictModel
from agentshield.twin.model import Delta, EnvironmentState


class RiskClass(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EffectCompleteness(StrEnum):
    KNOWN = "known"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class NoParams(StrictModel):
    pass


class UnsupportedActionError(LookupError):
    pass


class InvalidActionError(ValueError):
    pass


EffectFn = Callable[[EnvironmentState, ResourceRef, Any], Delta]
CheckFn = Callable[[EnvironmentState, ResourceRef, Any], Sequence[str]]
KeysFn = Callable[[EnvironmentState, ResourceRef, Any], Iterable[str]]
# A candidate is a short sequence of (operation, target key, parameters) steps.
CandidateStep = tuple[str, str, dict[str, Any]]
AlternativesFn = Callable[[EnvironmentState, ResourceRef, Any], Sequence[Sequence[CandidateStep]]]


def target_only(_state: EnvironmentState, target: ResourceRef, _params: Any) -> frozenset[str]:
    return frozenset({target.key})


def no_preconditions(_state: EnvironmentState, _target: ResourceRef, _params: Any) -> tuple:
    return ()


@dataclass(frozen=True)
class ActionSpec:
    tool: str
    operation: str
    target_type: str
    effect: EffectFn
    params_model: type[BaseModel] = NoParams
    preconditions: CheckFn = no_preconditions
    reads: KeysFn = target_only
    writes: KeysFn = target_only
    risk: RiskClass = RiskClass.MEDIUM
    reversible: bool = True
    completeness: EffectCompleteness = EffectCompleteness.KNOWN
    rollback_operation: str | None = None
    description: str = ""
    # Conflict resolution: a pending action yields to a conflicting one with higher priority
    # (protective work such as backups goes before destructive work on the same resource).
    priority: int = 5
    # Safer ways to pursue the same goal when this action is blocked. Every candidate is
    # still verified through the full pipeline before it is offered.
    alternatives: AlternativesFn | None = None

    @property
    def name(self) -> str:
        return f"{self.tool}.{self.operation}"


@dataclass(frozen=True)
class BoundAction:
    spec: ActionSpec
    target: ResourceRef
    params: BaseModel

    def read_set(self, state: EnvironmentState) -> frozenset[str]:
        return frozenset(self.spec.reads(state, self.target, self.params)) | self.write_set(state)

    def write_set(self, state: EnvironmentState) -> frozenset[str]:
        return frozenset(self.spec.writes(state, self.target, self.params))

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.spec.tool,
            "operation": self.spec.operation,
            "target": self.target.model_dump(mode="json"),
            "parameters": self.params.model_dump(mode="json"),
        }


class ActionRegistry:
    def __init__(self, specs: Iterable[ActionSpec] = ()) -> None:
        self._specs: dict[tuple[str, str], ActionSpec] = {}
        for spec in specs:
            self.register(spec)

    def register(self, spec: ActionSpec) -> None:
        if spec.params_model.model_config.get("extra") != "forbid":
            raise ValueError(f"{spec.name}: params model must forbid extra fields")
        key = (spec.tool, spec.operation)
        if key in self._specs:
            raise ValueError(f"{spec.name} already registered")
        self._specs[key] = spec

    def get(self, tool: str, operation: str) -> ActionSpec | None:
        return self._specs.get((tool, operation))

    def specs(self) -> list[ActionSpec]:
        return list(self._specs.values())

    def bind(
        self,
        tool: str,
        operation: str,
        target: ResourceRef | Mapping[str, Any],
        parameters: Mapping[str, Any] | None = None,
    ) -> BoundAction:
        spec = self.get(tool, operation)
        if spec is None:
            raise UnsupportedActionError(f"unsupported action {tool}.{operation}")
        try:
            ref = target if isinstance(target, ResourceRef) else ResourceRef.model_validate(target)
            params = spec.params_model.model_validate(dict(parameters or {}))
        except ValidationError as exc:
            raise InvalidActionError(f"{spec.name}: invalid target or parameters") from exc
        if ref.resource_type != spec.target_type:
            raise InvalidActionError(
                f"{spec.name} targets {spec.target_type}, not {ref.resource_type}"
            )
        return BoundAction(spec, ref, params)
