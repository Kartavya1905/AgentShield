"""Safety policy registry: YAML policy sets compiled into invariant checks, versioned by hash."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Literal

import yaml
from pydantic import Field, StringConstraints, ValidationError, model_validator

from agentshield.core.canonical import canonical_hash
from agentshield.core.schemas import Identifier, StrictModel
from agentshield.policy.rules import CustomFn, CustomRule, Rule, evaluate_rule
from agentshield.twin.model import EnvironmentState

MAX_POLICY_BYTES = 262_144
Severity = Literal["hard", "soft"]


class PolicyError(ValueError):
    pass


class InvariantDef(StrictModel):
    id: Identifier
    severity: Severity
    description: Annotated[str, StringConstraints(max_length=500)] = ""
    rule: Rule


class PolicyDocument(StrictModel):
    policy_set: Identifier
    version: Annotated[int, Field(ge=1)]
    invariants: tuple[InvariantDef, ...] = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def _unique(self) -> "PolicyDocument":
        ids = [i.id for i in self.invariants]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate invariant id")
        return self


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that also rejects aliases (expansion bombs) and duplicate keys (ambiguity)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise PolicyError("YAML aliases are not allowed in policies")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
            except TypeError as exc:
                raise PolicyError("unhashable mapping key") from exc
            if duplicate:
                raise PolicyError(f"duplicate key {key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def parse_policy(text: str) -> PolicyDocument:
    if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
        raise PolicyError("policy document too large")
    try:
        data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML: {exc}") from exc
    try:
        return PolicyDocument.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"invalid policy: {exc.error_count()} error(s)") from exc


@dataclass(frozen=True)
class Violation:
    invariant_id: str
    severity: Severity
    message: str
    resources: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyReport:
    version: str
    evaluated: tuple[str, ...]
    violations: tuple[Violation, ...]

    @property
    def hard_violations(self) -> tuple[Violation, ...]:
        return tuple(v for v in self.violations if v.severity == "hard")


class PolicySet:
    def __init__(self, document: PolicyDocument, customs: Mapping[str, CustomFn]) -> None:
        for inv in document.invariants:
            if isinstance(inv.rule, CustomRule) and inv.rule.function not in customs:
                raise PolicyError(f"{inv.id}: unknown custom invariant {inv.rule.function}")
        self.document = document
        self.name = document.policy_set
        self.version = canonical_hash(document.model_dump(mode="json"))
        self._customs = dict(customs)

    def evaluate(self, pre: EnvironmentState | None, post: EnvironmentState) -> list[Violation]:
        violations: list[Violation] = []
        for inv in self.document.invariants:
            try:
                if isinstance(inv.rule, CustomRule):
                    findings = list(self._customs[inv.rule.function](pre, post))
                else:
                    findings = evaluate_rule(inv.rule, pre, post)
            except Exception as exc:
                # Fail closed: an invariant that cannot be evaluated counts as a hard violation.
                violations.append(
                    Violation(inv.id, "hard", f"evaluation error: {type(exc).__name__}")
                )
                continue
            violations.extend(Violation(inv.id, inv.severity, msg, res) for msg, res in findings)
        return violations


class PolicyRegistry:
    def __init__(self) -> None:
        self._sets: dict[str, PolicySet] = {}
        self._customs: dict[str, CustomFn] = {}

    def register_custom(self, name: str, fn: CustomFn) -> None:
        if name in self._customs:
            raise PolicyError(f"custom invariant {name} already registered")
        self._customs[name] = fn

    def load(self, text: str) -> PolicySet:
        policy_set = PolicySet(parse_policy(text), self._customs)
        self._sets[policy_set.name] = policy_set
        return policy_set

    def sets(self) -> list[PolicySet]:
        return [self._sets[k] for k in sorted(self._sets)]

    @property
    def version(self) -> str:
        return canonical_hash([[s.name, s.version] for s in self.sets()])

    def evaluate(self, pre: EnvironmentState | None, post: EnvironmentState) -> PolicyReport:
        evaluated: list[str] = []
        violations: list[Violation] = []
        for policy_set in self.sets():
            evaluated.extend(f"{policy_set.name}.{i.id}" for i in policy_set.document.invariants)
            violations.extend(policy_set.evaluate(pre, post))
        return PolicyReport(self.version, tuple(evaluated), tuple(violations))
