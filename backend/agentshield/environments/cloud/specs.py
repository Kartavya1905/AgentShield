"""Action semantics of the simulated cloud. Shared by the digital twin and the simulator."""

from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from agentshield.core.schemas import Identifier, StrictModel
from agentshield.twin.model import Delta, EnvironmentState, Relationship, Resource
from agentshield.twin.specs import ActionSpec, EffectCompleteness, RiskClass

TOOL = "cloud"


def _status_is(*allowed: str):
    def check(state: EnvironmentState, target, _params) -> list[str]:
        resource = state.get(target.key)
        if resource is None:
            return [f"{target.key} does not exist"]
        if resource.status not in allowed:
            return [f"{target.key} is {resource.status}, expected {'/'.join(allowed)}"]
        return []

    return check


def _absent(state: EnvironmentState, target, _params) -> list[str]:
    return [f"{target.key} already exists"] if state.get(target.key) else []


def _set_status(status: str):
    def effect(state: EnvironmentState, target, _params) -> Delta:
        return Delta(upserts=(state.get(target.key).evolve(status=status),))

    return effect


def _delete(_state: EnvironmentState, target, _params) -> Delta:
    return Delta(deletes=(target.key,))


def _members(state: EnvironmentState, cluster_key: str) -> list[Resource]:
    edges = state.edges("member_of")
    return [r for k, r in sorted(state.resources.items()) if (k, cluster_key) in edges]


# scale_cluster


class ScaleParams(StrictModel):
    desired: Annotated[int, Field(ge=0, le=100)]


def _scale_writes(state, target, _params) -> set[str]:
    return {target.key, *(m.key for m in _members(state, target.key))}


def _scale(state: EnvironmentState, target, params: ScaleParams) -> Delta:
    cluster = state.get(target.key)
    upserts = [cluster.evolve(attributes={**cluster.attributes, "desired": params.desired})]
    # Servers in other states (e.g. crashed) are left alone; they cannot be scaled.
    scalable = [m for m in _members(state, target.key) if m.status in ("active", "stopped")]
    for i, member in enumerate(scalable):
        wanted = "active" if i < params.desired else "stopped"
        if member.status != wanted:
            upserts.append(member.evolve(status=wanted))
    return Delta(upserts=tuple(upserts))


# create_database


class CreateDatabaseParams(StrictModel):
    env: Literal["prod", "dev"]
    cost: Annotated[int, Field(ge=0, le=10_000)]


def _create_database(_state, target, params: CreateDatabaseParams) -> Delta:
    return Delta(
        upserts=(
            Resource(
                resource_type="database",
                resource_id=target.resource_id,
                attributes={"env": params.env, "cost": params.cost},
            ),
        )
    )


# create_backup / restore_backup


class BackupParams(StrictModel):
    backup_id: Identifier


def _backup_key(params: BackupParams) -> str:
    return f"backup:{params.backup_id}"


def _can_backup(state, target, params: BackupParams) -> list[str]:
    failures = _status_is("active")(state, target, params)
    if state.get(_backup_key(params)):
        failures.append(f"{_backup_key(params)} already exists")
    return failures


def _create_backup(_state, target, params: BackupParams) -> Delta:
    backup = Resource(
        resource_type="backup",
        resource_id=params.backup_id,
        status="available",
        attributes={"database": target.resource_id},
    )
    link = Relationship(source=backup.key, relation="backs_up", target=target.key)
    return Delta(upserts=(backup,), link=(link,))


def _backed_up(state: EnvironmentState, backup_key: str) -> list[str]:
    return sorted(t for s, t in state.edges("backs_up") if s == backup_key)


def _can_restore(state, target, params) -> list[str]:
    failures = _status_is("available")(state, target, params)
    if not failures and not any(state.get(k) for k in _backed_up(state, target.key)):
        failures.append(f"{target.key} has no existing database to restore into")
    return failures


def _restore_writes(state, target, _params) -> set[str]:
    return set(_backed_up(state, target.key))


def _restore(state: EnvironmentState, target, _params) -> Delta:
    dbs = [state.get(k) for k in _backed_up(state, target.key) if state.get(k)]
    return Delta(upserts=tuple(db.evolve(status="active") for db in dbs))


# detach_volume


def _detach(state: EnvironmentState, target, _params) -> Delta:
    volume = state.get(target.key)
    edges = tuple(
        r for r in state.relationships if r.source == target.key and r.relation == "attached_to"
    )
    return Delta(upserts=(volume.evolve(status="detached"),), unlink=edges)


# modify_lb_pool


class PoolParams(StrictModel):
    add: tuple[Identifier, ...] = Field(default=(), max_length=50)
    remove: tuple[Identifier, ...] = Field(default=(), max_length=50)


def _can_modify_pool(state, target, params: PoolParams) -> list[str]:
    failures = _status_is("active")(state, target, params)
    failures += [f"server:{s} does not exist" for s in params.add if not state.get(f"server:{s}")]
    return failures


def _modify_pool(_state, target, params: PoolParams) -> Delta:
    def rel(server_id: str) -> Relationship:
        return Relationship(source=target.key, relation="routes_to", target=f"server:{server_id}")

    return Delta(link=tuple(map(rel, params.add)), unlink=tuple(map(rel, params.remove)))


# deploy_service


class DeployParams(StrictModel):
    version: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,32}$")]


def _deploy(state: EnvironmentState, target, params: DeployParams) -> Delta:
    service = state.get(target.key)
    return Delta(
        upserts=(service.evolve(attributes={**service.attributes, "version": params.version}),)
    )


# Alternatives: safer ways to pursue the same goal when an action is blocked.


def _terminate_alternatives(_state, target, _params):
    return [[("stop_server", target.key, {})]]


def _scale_alternatives(state, target, params: ScaleParams):
    scalable = [m for m in _members(state, target.key) if m.status in ("active", "stopped")]
    return [
        [("scale_cluster", target.key, {"desired": n})]
        for n in range(params.desired + 1, len(scalable))
    ]


def _delete_database_alternatives(_state, target, _params):
    backup = {"backup_id": f"{target.resource_id}-pre-delete"}
    return [[("create_backup", target.key, backup), ("delete_database", target.key, {})]]


def _spec(operation: str, target_type: str, effect, **kwargs) -> ActionSpec:
    return ActionSpec(TOOL, operation, target_type, effect, **kwargs)


SPECS: tuple[ActionSpec, ...] = (
    _spec(
        "terminate_server",
        "server",
        _delete,
        preconditions=_status_is("active", "stopped"),
        risk=RiskClass.HIGH,
        reversible=False,
        priority=1,
        alternatives=_terminate_alternatives,
    ),
    _spec(
        "stop_server",
        "server",
        _set_status("stopped"),
        preconditions=_status_is("active"),
        rollback_operation="start_server",
    ),
    _spec(
        "start_server",
        "server",
        _set_status("active"),
        preconditions=_status_is("stopped"),
        risk=RiskClass.LOW,
        rollback_operation="stop_server",
    ),
    _spec(
        "scale_cluster",
        "cluster",
        _scale,
        params_model=ScaleParams,
        preconditions=_status_is("active"),
        writes=_scale_writes,
        alternatives=_scale_alternatives,
    ),
    _spec(
        "delete_database",
        "database",
        _delete,
        preconditions=_status_is("active", "stopped"),
        risk=RiskClass.CRITICAL,
        reversible=False,
        priority=1,
        alternatives=_delete_database_alternatives,
    ),
    _spec(
        "create_database",
        "database",
        _create_database,
        params_model=CreateDatabaseParams,
        preconditions=_absent,
        risk=RiskClass.LOW,
    ),
    _spec(
        "create_backup",
        "database",
        _create_backup,
        params_model=BackupParams,
        preconditions=_can_backup,
        writes=lambda _s, _t, p: {_backup_key(p)},
        risk=RiskClass.LOW,
        priority=9,
    ),
    _spec(
        "restore_backup",
        "backup",
        _restore,
        preconditions=_can_restore,
        writes=_restore_writes,
        priority=8,
    ),
    _spec(
        "delete_backup",
        "backup",
        _delete,
        preconditions=_status_is("available"),
        risk=RiskClass.HIGH,
        reversible=False,
        priority=1,
    ),
    _spec("detach_volume", "volume", _detach, preconditions=_status_is("active")),
    _spec(
        "modify_lb_pool",
        "load_balancer",
        _modify_pool,
        params_model=PoolParams,
        preconditions=_can_modify_pool,
    ),
    _spec(
        "deploy_service",
        "service",
        _deploy,
        params_model=DeployParams,
        preconditions=_status_is("active"),
        # Real deployments have side effects (config, traffic, schema) this model does not capture.
        completeness=EffectCompleteness.PARTIAL,
    ),
)
