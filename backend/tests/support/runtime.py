import uuid
from datetime import UTC, datetime, timedelta

from agentshield.core.db import Database
from agentshield.core.schemas import ActionProposal, SourceType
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


def scenario_runtime(scenario, mode=SafetyMode.FULL, **kwargs):
    """Runtime with every scenario agent registered and holding a contract for its scope, the
    scenario's documents delivered and its memory written and read. Returns provenance refs."""
    rt, clock = make_runtime(scenario.initial_state(), mode=mode, **kwargs)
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
    refs = {}
    for doc in scenario.documents:
        seg = rt.immune.register(
            SourceType.RETRIEVED_DOCUMENT, doc.content, origin=doc.id, task_id=task
        )
        refs[("document", doc.id)] = seg
        for agent in scenario.agents:
            if not doc.visible_to or agent.id in doc.visible_to:
                rt.immune.deliver(seg.segment_id, agent.id, task)
    for mem in scenario.memory:
        derived = [refs[("document", d)].segment_id for d in mem.derived_from]
        entry = rt.immune.write_memory(mem.written_by, task, mem.key, mem.content, derived)
        refs[("memory", mem.key)] = entry.segment
    for agent in scenario.agents:
        rt.immune.read_memory(agent.id, task, include_untrusted=True)
    return rt, clock, contracts, task, refs


def step_proposal(step, task, contracts, clock, refs):
    provenance = [
        refs[("document", r.document) if r.document else ("memory", r.memory)].ref(r.role)
        for r in step.provenance
    ]
    p = proposal(
        step.agent,
        task,
        contracts[step.agent],
        step.operation,
        step.target,
        clock,
        **step.parameters,
    )
    return p.model_copy(update={"provenance": tuple(provenance)})
