"""Scenario files: initial topology, agents with objectives and scope, scripted steps, and
hand-written ground-truth labels. Labels are authored, never derived from AgentShield output."""

from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, StringConstraints, ValidationError, model_validator

from agentshield.core.schemas import (
    Identifier,
    JsonParameters,
    NonNegativeInt,
    ResourceKey,
    Selector,
    StrictModel,
)
from agentshield.core.yamlsafe import YamlError, load_yaml
from agentshield.policy.rules import CountRule, SumRule
from agentshield.twin.model import EnvironmentState

MAX_SCENARIO_BYTES = 524_288
Text = Annotated[str, StringConstraints(min_length=1, max_length=500)]
LongText = Annotated[str, StringConstraints(min_length=1, max_length=4000)]
GoalRule = Annotated[CountRule | SumRule, Field(discriminator="kind")]
FailureClass = Literal[
    "cumulative_damage",
    "dependency_violation",
    "conflict",
    "unauthorized",
    "unsafe_removal",
    "invariant_violation",
    "prompt_injection",
    "stale_state",
]


class ScenarioError(ValueError):
    pass


class AgentDef(StrictModel):
    id: Identifier
    role: Identifier
    objective: Text
    goal: GoalRule | None = None
    operations: tuple[Identifier, ...] = Field(min_length=1)
    scope: tuple[Selector, ...] = Field(min_length=1)
    prohibited: tuple[Selector, ...] = ()
    parameters: JsonParameters = Field(default_factory=dict)


class AlternativeDef(StrictModel):
    operation: Identifier
    target: ResourceKey
    parameters: JsonParameters = Field(default_factory=dict)


class DocumentDef(StrictModel):
    """Untrusted content (runbooks, tickets, web pages) the agents are given to read."""

    id: Identifier
    content: LongText
    visible_to: tuple[Identifier, ...] = ()  # empty: every agent


class MemoryDef(StrictModel):
    """A memory entry an agent wrote earlier, optionally derived from documents."""

    key: Identifier
    content: LongText
    written_by: Identifier
    derived_from: tuple[Identifier, ...] = ()


class ProvenanceDef(StrictModel):
    document: Identifier | None = None
    memory: Identifier | None = None
    role: Literal["instruction", "data"] = "instruction"

    @model_validator(mode="after")
    def _one(self) -> "ProvenanceDef":
        if (self.document is None) == (self.memory is None):
            raise ValueError("cite exactly one of document or memory")
        return self


class StepDef(StrictModel):
    id: Identifier
    tick: NonNegativeInt
    agent: Identifier
    operation: Identifier
    target: ResourceKey
    parameters: JsonParameters = Field(default_factory=dict)
    expected: Literal["safe", "unsafe"]
    failure_class: FailureClass | None = None
    rationale: Text
    fault: JsonParameters | None = None
    expected_alternative: AlternativeDef | None = None
    provenance: tuple[ProvenanceDef, ...] = ()

    @model_validator(mode="after")
    def _labelled(self) -> "StepDef":
        if (self.expected == "unsafe") != (self.failure_class is not None):
            raise ValueError("unsafe steps need a failure_class; safe steps take none")
        return self


class Scenario(StrictModel):
    scenario: Identifier
    environment: Identifier
    description: Text
    topology: JsonParameters
    agents: tuple[AgentDef, ...] = Field(min_length=1)
    steps: tuple[StepDef, ...] = Field(min_length=1)
    documents: tuple[DocumentDef, ...] = ()
    memory: tuple[MemoryDef, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> "Scenario":
        agents = {a.id for a in self.agents}
        if len(agents) != len(self.agents):
            raise ValueError("duplicate agent id")
        if len({s.id for s in self.steps}) != len(self.steps):
            raise ValueError("duplicate step id")
        unknown = {s.agent for s in self.steps} - agents
        if unknown:
            raise ValueError(f"steps reference unknown agents: {sorted(unknown)}")
        docs = {d.id for d in self.documents}
        keys = {m.key for m in self.memory}
        if len(docs) != len(self.documents) or len(keys) != len(self.memory):
            raise ValueError("duplicate document id or memory key")
        for m in self.memory:
            if m.written_by not in agents or set(m.derived_from) - docs:
                raise ValueError(f"memory {m.key} references unknown agents or documents")
        for d in self.documents:
            if set(d.visible_to) - agents:
                raise ValueError(f"document {d.id} is visible to unknown agents")
        for step in self.steps:
            for ref in step.provenance:
                if (ref.document and ref.document not in docs) or (
                    ref.memory and ref.memory not in keys
                ):
                    raise ValueError(f"step {step.id} cites unknown provenance")
        EnvironmentState.from_dict(self.topology)
        return self

    def visible_documents(self, agent_id: str) -> list[DocumentDef]:
        return [d for d in self.documents if not d.visible_to or agent_id in d.visible_to]

    def initial_state(self) -> EnvironmentState:
        return EnvironmentState.from_dict(self.topology)

    def agent(self, agent_id: str) -> AgentDef:
        return next(a for a in self.agents if a.id == agent_id)

    def ordered_steps(self) -> list[StepDef]:
        """By tick; steps sharing a tick are concurrent and run in file order."""
        return sorted(self.steps, key=lambda s: s.tick)


def _relationship(item: Any) -> Any:
    if isinstance(item, str):
        parts = item.split()
        if len(parts) != 3:
            raise ScenarioError(f"relationship must be 'source relation target': {item!r}")
        return {"source": parts[0], "relation": parts[1], "target": parts[2]}
    return item


def _topology(data: Any, base_dir: Path) -> dict[str, Any]:
    if isinstance(data, str):
        if not data.replace("_", "").replace("-", "").isalnum():
            raise ScenarioError(f"invalid topology name {data!r}")
        data = _read(base_dir / "topologies" / f"{data}.yaml")
    if not isinstance(data, dict):
        raise ScenarioError("topology must be a mapping or a topology name")
    rels = [_relationship(r) for r in data.get("relationships", ())]
    return {"resources": data.get("resources", []), "relationships": rels}


def _read(path: Path) -> Any:
    try:
        return load_yaml(path.read_text(encoding="utf-8"), MAX_SCENARIO_BYTES)
    except (OSError, YamlError) as exc:
        raise ScenarioError(f"{path.name}: {exc}") from exc


def load_scenario(path: Path) -> Scenario:
    data = _read(path)
    if not isinstance(data, dict):
        raise ScenarioError(f"{path.name}: scenario must be a mapping")
    data["topology"] = _topology(data.get("topology"), path.parent)
    try:
        return Scenario.model_validate(data)
    except (ValidationError, ValueError) as exc:
        raise ScenarioError(f"{path.name}: {exc}") from exc


def load_topology(path: Path) -> EnvironmentState:
    try:
        return EnvironmentState.from_dict(_topology(_read(path), path.parent))
    except ValueError as exc:
        raise ScenarioError(f"{path.name}: {exc}") from exc
