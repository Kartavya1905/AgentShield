"""Immutable environment state. Every change produces a new state; nothing is edited in place."""

from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Any

from pydantic import Field, model_validator

from agentshield.core.canonical import canonical_hash
from agentshield.core.schemas import (
    Identifier,
    JsonParameters,
    ResourceKey,
    ResourceRef,
    StrictModel,
    TypeName,
)


class StateError(ValueError):
    pass


def parse_key(key: str) -> ResourceRef:
    resource_type, _, resource_id = key.partition(":")
    return ResourceRef(resource_type=resource_type, resource_id=resource_id)


class Resource(StrictModel):
    resource_type: TypeName
    resource_id: Identifier
    status: Identifier = "active"
    attributes: JsonParameters = Field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.resource_type}:{self.resource_id}"

    @property
    def ref(self) -> ResourceRef:
        return ResourceRef(resource_type=self.resource_type, resource_id=self.resource_id)

    def evolve(self, **changes: Any) -> "Resource":
        """Validated copy with changes applied."""
        return Resource.model_validate({**self.model_dump(), **changes})


class Relationship(StrictModel):
    source: ResourceKey
    relation: Identifier
    target: ResourceKey


class Delta(StrictModel):
    upserts: tuple[Resource, ...] = ()
    deletes: tuple[ResourceKey, ...] = ()
    link: tuple[Relationship, ...] = ()
    unlink: tuple[Relationship, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> "Delta":
        keys = [r.key for r in self.upserts]
        if len(keys) != len(set(keys)) or len(self.deletes) != len(set(self.deletes)):
            raise ValueError("duplicate resource in delta")
        if set(keys) & set(self.deletes):
            raise ValueError("resource both upserted and deleted")
        return self

    def touched(self) -> frozenset[str]:
        return frozenset(
            [r.key for r in self.upserts]
            + list(self.deletes)
            + [rel.source for rel in (*self.link, *self.unlink)]
        )


class EnvironmentState:
    __slots__ = ("_relationships", "_resources")

    def __init__(
        self, resources: Iterable[Resource] = (), relationships: Iterable[Relationship] = ()
    ) -> None:
        index: dict[str, Resource] = {}
        for resource in resources:
            if resource.key in index:
                raise StateError(f"duplicate resource {resource.key}")
            index[resource.key] = resource
        rels = frozenset(relationships)
        for rel in rels:
            # Targets may dangle (that is what dependency invariants detect); sources may not.
            if rel.source not in index:
                raise StateError(f"relationship source {rel.source} does not exist")
        self._resources: Mapping[str, Resource] = MappingProxyType(index)
        self._relationships = rels

    @property
    def resources(self) -> Mapping[str, Resource]:
        return self._resources

    @property
    def relationships(self) -> frozenset[Relationship]:
        return self._relationships

    def get(self, key: str) -> Resource | None:
        return self._resources.get(key)

    def edges(self, relation: str) -> frozenset[tuple[str, str]]:
        return frozenset(
            (r.source, r.target) for r in self._relationships if r.relation == relation
        )

    def apply(self, delta: Delta) -> "EnvironmentState":
        index = dict(self._resources)
        for key in delta.deletes:
            if key not in index:
                raise StateError(f"cannot delete missing resource {key}")
            del index[key]
        for resource in delta.upserts:
            index[resource.key] = resource
        deleted = set(delta.deletes)
        rels = {r for r in self._relationships if r.source not in deleted}
        rels.difference_update(delta.unlink)
        rels.update(delta.link)
        return EnvironmentState(index.values(), rels)

    def to_dict(self) -> dict[str, Any]:
        return {
            "resources": [
                self._resources[k].model_dump(mode="json") for k in sorted(self._resources)
            ],
            "relationships": [
                r.model_dump(mode="json")
                for r in sorted(self._relationships, key=lambda r: (r.source, r.relation, r.target))
            ],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EnvironmentState":
        if set(data) - {"resources", "relationships"}:
            raise StateError("unknown state fields")
        return cls(
            (Resource.model_validate(r) for r in data.get("resources", ())),
            (Relationship.model_validate(r) for r in data.get("relationships", ())),
        )

    def state_hash(self) -> str:
        return canonical_hash(self.to_dict())

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, EnvironmentState):
            return NotImplemented
        return self._resources == other._resources and self._relationships == other._relationships

    def __hash__(self) -> int:
        return hash(self.state_hash())
