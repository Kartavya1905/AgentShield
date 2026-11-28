import uuid
from datetime import UTC, datetime, timedelta

from agentshield.core.db import Database
from agentshield.core.schemas import ActionProposal
from agentshield.decision.pipeline import SafetyMode
from agentshield.environments.cloud.adapter import CloudAdapter
from agentshield.passport.keys import Issuer
from agentshield.passport.service import ContractRequest
from agentshield.runtime import Runtime


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta) -> None:
        self.now += timedelta(**delta)


def make_runtime(state, clock=None, mode=SafetyMode.FULL, **kwargs):
    clock = clock or Clock()
    adapter = CloudAdapter(state)
    rt = Runtime.create(Database(":memory:"), adapter, Issuer.ephemeral(), clock, mode, **kwargs)
    return rt, clock


def proposal(
    agent, task, contract, operation, target, clock, key=None, requested_at=None, **params
):
    resource_type, _, resource_id = target.partition(":")
    return ActionProposal(
        agent_id=agent,
        task_id=task,
        tool="cloud",
        operation=operation,
        target={"resource_type": resource_type, "resource_id": resource_id},
        parameters=params,
        authorization_ref=contract,
        idempotency_key=key or uuid.uuid4().hex,
        requested_at=requested_at or clock.now,
    )


def contract_request(agent, task, operations, scope, **extra):
    return ContractRequest(
        agent_id=agent,
        task_id=task,
        objective="test objective",
        permitted_tools=extra.pop("tools", ("cloud",)),
        permitted_operations=tuple(operations),
        allowed_resources=tuple(scope),
        **extra,
    )


def scenario_runtime(scenario, mode=SafetyMode.FULL):
    """Runtime with every scenario agent registered and holding a contract for its scope."""
    rt, clock = make_runtime(scenario.initial_state(), mode=mode)
    task = rt.gateway.register_task(scenario.description, task_id=f"task-{scenario.scenario}")
    contracts = {}
    for agent in scenario.agents:
        rt.gateway.register_agent(agent.id, agent.role)
        issued = rt.passport.issue(
            contract_request(
                agent.id,
                task,
                agent.operations,
                agent.scope,
                tools=(scenario.environment,),
                prohibited_resources=agent.prohibited,
                goal=agent.goal.model_dump(mode="json") if agent.goal else None,
            )
        )
        contracts[agent.id] = issued.contract_id
    return rt, clock, contracts, task
