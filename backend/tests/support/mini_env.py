"""Tiny test environment: one critical service, three servers, a database and a backup."""

from typing import Annotated

from pydantic import Field

from agentshield.core.schemas import StrictModel
from agentshield.twin.adapter import EnvironmentAdapter, ExecutionResult
from agentshield.twin.engine import simulate_action
from agentshield.twin.model import Delta, EnvironmentState, Relationship, Resource
from agentshield.twin.specs import ActionSpec, BoundAction, RiskClass

MINI_POLICY = """
policy_set: mini
version: 1
invariants:
  - id: critical_service_min_servers
    severity: hard
    rule:
      kind: count
      for_each: {type: service, attributes: {criticality: critical}}
      relation: {name: serves}
      select: {type: server, status: active}
      op: ">="
      value: 2
  - id: dependencies_satisfied
    severity: hard
    rule: {kind: dependencies_satisfied}
  - id: db_has_backup
    severity: soft
    rule:
      kind: count
      for_each: {type: db}
      relation: {name: backs_up}
      select: {type: backup, status: available}
      op: ">="
      value: 1
  - id: cost_budget
    severity: hard
    rule: {kind: sum, select: {type: server, status: active}, attribute: cost, op: "<=", value: 30}
  - id: service_protected
    severity: hard
    rule: {kind: unchanged, select: {type: service}}
"""


def initial_state() -> EnvironmentState:
    servers = [
        Resource(resource_type="server", resource_id=f"s{i}", attributes={"cost": 10})
        for i in (1, 2, 3)
    ]
    return EnvironmentState(
        [
            Resource(
                resource_type="service", resource_id="api", attributes={"criticality": "critical"}
            ),
            Resource(resource_type="db", resource_id="main"),
            Resource(resource_type="backup", resource_id="b1", status="available"),
            *servers,
        ],
        [
            *(Relationship(source=s.key, relation="serves", target="service:api") for s in servers),
            Relationship(source="service:api", relation="depends_on", target="db:main"),
            Relationship(source="backup:b1", relation="backs_up", target="db:main"),
        ],
    )


def _requires(status: str):
    def check(state, target, _params):
        resource = state.get(target.key)
        if resource is None:
            return ["target does not exist"]
        return [] if resource.status == status else [f"expected {status}, found {resource.status}"]

    return check


def _exists(state, target, _params):
    return [] if state.get(target.key) else ["target does not exist"]


def _set_status(status: str):
    def effect(state, target, _params):
        return Delta(upserts=(state.get(target.key).evolve(status=status),))

    return effect


def _delete(_state, target, _params):
    return Delta(deletes=(target.key,))


class SetCost(StrictModel):
    cost: Annotated[int, Field(ge=0, le=1000)]


def _set_cost(state, target, params: SetCost):
    resource = state.get(target.key)
    return Delta(
        upserts=(resource.evolve(attributes={**resource.attributes, "cost": params.cost}),)
    )


def _leaky(state, target, _params):
    return Delta(upserts=(state.get("service:api").evolve(status="degraded"),))


def _broken(_state, _target, _params):
    raise RuntimeError("model bug")


SPECS = (
    ActionSpec(
        "mini", "stop_server", "server", _set_status("stopped"), preconditions=_requires("active")
    ),
    ActionSpec(
        "mini", "start_server", "server", _set_status("active"), preconditions=_requires("stopped")
    ),
    ActionSpec(
        "mini",
        "delete_db",
        "db",
        _delete,
        preconditions=_exists,
        risk=RiskClass.HIGH,
        reversible=False,
    ),
    ActionSpec("mini", "delete_backup", "backup", _delete, preconditions=_exists, reversible=False),
    ActionSpec(
        "mini", "set_cost", "server", _set_cost, params_model=SetCost, preconditions=_exists
    ),
    ActionSpec("mini", "leaky", "server", _leaky),
    ActionSpec("mini", "broken", "server", _broken),
)


class MiniAdapter(EnvironmentAdapter):
    name = "mini"

    def __init__(self) -> None:
        self._state = initial_state()
        super().__init__()

    def action_specs(self):
        return SPECS

    def discover(self) -> EnvironmentState:
        return initial_state()

    def get_state(self) -> EnvironmentState:
        return self._state

    def execute(self, action: BoundAction) -> ExecutionResult:
        step, new_state = simulate_action(self._state, action)
        if not step.ok:
            return ExecutionResult(False, self._state, error="; ".join(step.failures))
        self._state = new_state
        return ExecutionResult(True, new_state)
