"""Declarative invariant language. Rules are data interpreted here; nothing is ever eval'd."""

import fnmatch
import operator
from collections.abc import Callable, Iterable
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator, model_validator

from agentshield.core.schemas import Identifier, StrictModel, TypeName
from agentshield.twin.model import EnvironmentState, Resource

Op = Literal[">=", ">", "<=", "<", "==", "!="]
_OPS: dict[str, Callable[[float, float], bool]] = {
    ">=": operator.ge,
    ">": operator.gt,
    "<=": operator.le,
    "<": operator.lt,
    "==": operator.eq,
    "!=": operator.ne,
}
IdGlob = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9*?][A-Za-z0-9_.:*?\-]{0,127}$")]
Finding = tuple[str, tuple[str, ...]]


class ResourceSelector(StrictModel):
    type: TypeName | None = None
    id: IdGlob | None = None
    status: tuple[Identifier, ...] | None = None
    attributes: dict[Identifier, str | int | bool] = Field(default_factory=dict)

    @field_validator("status", mode="before")
    @classmethod
    def _wrap(cls, value: object) -> object:
        return (value,) if isinstance(value, str) else value

    def matches(self, r: Resource) -> bool:
        if self.type is not None and r.resource_type != self.type:
            return False
        if self.id is not None and not fnmatch.fnmatchcase(r.resource_id, self.id):
            return False
        if self.status is not None and r.status not in self.status:
            return False
        return all(
            k in r.attributes and type(r.attributes[k]) is type(v) and r.attributes[k] == v
            for k, v in self.attributes.items()
        )

    def select(self, state: EnvironmentState) -> list[Resource]:
        return [r for _, r in sorted(state.resources.items()) if self.matches(r)]


class Relation(StrictModel):
    name: Identifier
    direction: Literal["to_each", "from_each"] = "to_each"


class CountRule(StrictModel):
    kind: Literal["count"]
    select: ResourceSelector
    op: Op
    value: Annotated[int, Field(ge=0)]
    for_each: ResourceSelector | None = None
    relation: Relation | None = None

    @model_validator(mode="after")
    def _paired(self) -> "CountRule":
        if (self.for_each is None) != (self.relation is None):
            raise ValueError("for_each and relation must be given together")
        return self


class SumRule(StrictModel):
    kind: Literal["sum"]
    select: ResourceSelector
    attribute: Identifier
    op: Op
    value: int | float


class DependenciesRule(StrictModel):
    kind: Literal["dependencies_satisfied"]
    relation: Identifier = "depends_on"
    select: ResourceSelector = Field(default_factory=ResourceSelector)
    require_status: tuple[Identifier, ...] = ("active",)


class UnchangedRule(StrictModel):
    kind: Literal["unchanged"]
    select: ResourceSelector


class CustomRule(StrictModel):
    kind: Literal["custom"]
    function: Identifier


Rule = Annotated[
    CountRule | SumRule | DependenciesRule | UnchangedRule | CustomRule,
    Field(discriminator="kind"),
]
GoalRule = Annotated[CountRule | SumRule, Field(discriminator="kind")]
CustomFn = Callable[[EnvironmentState | None, EnvironmentState], Iterable[Finding]]


def _count(rule: CountRule, post: EnvironmentState) -> list[Finding]:
    cmp = _OPS[rule.op]
    matched = rule.select.select(post)
    if rule.for_each is None or rule.relation is None:
        n = len(matched)
        return [] if cmp(n, rule.value) else [(f"count {n} {rule.op} {rule.value} fails", ())]
    edges = post.edges(rule.relation.name)
    findings: list[Finding] = []
    for each in rule.for_each.select(post):
        if rule.relation.direction == "to_each":
            n = sum((r.key, each.key) in edges for r in matched)
        else:
            n = sum((each.key, r.key) in edges for r in matched)
        if not cmp(n, rule.value):
            findings.append((f"{each.key}: count {n} {rule.op} {rule.value} fails", (each.key,)))
    return findings


def _sum(rule: SumRule, post: EnvironmentState) -> list[Finding]:
    total: float = 0
    for r in rule.select.select(post):
        value = r.attributes.get(rule.attribute)
        # Fail closed: a resource the rule cannot measure is a violation, not a zero.
        if isinstance(value, bool) or not isinstance(value, int | float):
            return [(f"{r.key}: attribute {rule.attribute} missing or not numeric", (r.key,))]
        total += value
    if _OPS[rule.op](total, rule.value):
        return []
    return [(f"sum of {rule.attribute} {total} {rule.op} {rule.value} fails", ())]


def _dependencies(rule: DependenciesRule, post: EnvironmentState) -> list[Finding]:
    findings: list[Finding] = []
    for source, target in sorted(post.edges(rule.relation)):
        src = post.get(source)
        if src is None or not rule.select.matches(src) or src.status not in rule.require_status:
            continue
        dep = post.get(target)
        if dep is None:
            findings.append((f"{source} depends on missing {target}", (source, target)))
        elif dep.status not in rule.require_status:
            findings.append((f"{source} depends on {target} ({dep.status})", (source, target)))
    return findings


def _unchanged(rule: UnchangedRule, pre: EnvironmentState | None, post: EnvironmentState):
    if pre is None:
        return []
    return [
        (f"protected resource {r.key} changed", (r.key,))
        for r in rule.select.select(pre)
        if post.get(r.key) != r
    ]


def evaluate_rule(
    rule: CountRule | SumRule | DependenciesRule | UnchangedRule,
    pre: EnvironmentState | None,
    post: EnvironmentState,
) -> list[Finding]:
    if isinstance(rule, CountRule):
        return _count(rule, post)
    if isinstance(rule, SumRule):
        return _sum(rule, post)
    if isinstance(rule, DependenciesRule):
        return _dependencies(rule, post)
    return _unchanged(rule, pre, post)
