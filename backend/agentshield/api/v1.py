"""Versioned REST API (v1). Operators manage agents, tasks and contracts; agents propose and
execute actions only through these endpoints."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from pydantic import Field, StringConstraints

from agentshield.api.auth import require_agent, require_operator, require_viewer
from agentshield.api.errors import ApiError
from agentshield.blackbox.counterfactual import counterfactual
from agentshield.blackbox.replay import replay
from agentshield.blackbox.service import Anchor
from agentshield.core.schemas import ActionProposal, Identifier, SourceType, StrictModel
from agentshield.decision.pipeline import SafetyMode
from agentshield.execution.gateway import ExecutionError
from agentshield.gateway.service import GatewayError, Submission
from agentshield.immune.service import ImmuneError
from agentshield.passport.service import ContractRequest, PassportError
from agentshield.runtime import Runtime

router = APIRouter()
Text = Annotated[str, StringConstraints(min_length=1, max_length=1000)]


class AgentRegistrationRequest(StrictModel):
    agent_id: Identifier
    role: Identifier


class TaskRequest(StrictModel):
    objective: Text
    task_id: Identifier | None = None
    parent_task_id: Identifier | None = None


class RevokeRequest(StrictModel):
    reason: Annotated[str, StringConstraints(min_length=1, max_length=500)]


def _rt(request: Request) -> Runtime:
    return request.app.state.runtime


def _forbidden(exc: PassportError) -> ApiError:
    return ApiError(403, exc.code.value, str(exc))


def _submission(s: Submission) -> dict[str, Any]:
    return {
        "action_id": s.action_id,
        "status": s.status.value,
        "decision": s.decision.model_dump(mode="json"),
        "details": list(s.details),
        "replayed": s.replayed,
    }


@router.post("/agents", status_code=201)
def register_agent(
    body: AgentRegistrationRequest, request: Request, _: str = Depends(require_operator)
) -> dict:
    try:
        reg = _rt(request).gateway.register_agent(body.agent_id, body.role)
    except GatewayError as exc:
        raise ApiError(409, exc.code, str(exc)) from exc
    return {"agent_id": reg.agent_id, "role": reg.role, "credential": reg.credential}


@router.post("/tasks", status_code=201)
def register_task(body: TaskRequest, request: Request, _: str = Depends(require_operator)) -> dict:
    try:
        task_id = _rt(request).gateway.register_task(
            body.objective, body.task_id, body.parent_task_id
        )
    except GatewayError as exc:
        raise ApiError(409, exc.code, str(exc)) from exc
    return {"task_id": task_id}


@router.post("/contracts", status_code=201)
def issue_contract(
    body: ContractRequest, request: Request, _: str = Depends(require_operator)
) -> dict:
    try:
        return _rt(request).passport.issue(body).model_dump(mode="json")
    except PassportError as exc:
        raise _forbidden(exc) from exc


@router.get("/contracts/{contract_id}")
def get_contract(contract_id: str, request: Request, _: str = Depends(require_viewer)) -> dict:
    passport = _rt(request).passport
    contract = passport.get(contract_id)
    if contract is None:
        raise ApiError(404, "NOT_FOUND", "unknown contract")
    problems = [{"code": c.value, "detail": d} for c, d in passport.validity(contract)]
    return {"contract": contract.model_dump(mode="json"), "problems": problems}


@router.post("/contracts/{contract_id}/delegate", status_code=201)
def delegate_contract(
    contract_id: str, body: ContractRequest, request: Request, agent: str = Depends(require_agent)
) -> dict:
    try:
        return _rt(request).passport.delegate(contract_id, body, agent).model_dump(mode="json")
    except PassportError as exc:
        raise _forbidden(exc) from exc


@router.post("/contracts/{contract_id}/revoke")
def revoke_contract(
    contract_id: str, body: RevokeRequest, request: Request, _: str = Depends(require_operator)
) -> dict:
    return {"revoked": _rt(request).passport.revoke(contract_id, body.reason)}


@router.post("/actions")
def propose_action(
    body: ActionProposal, request: Request, agent: str = Depends(require_agent)
) -> dict:
    return _submission(_rt(request).gateway.submit(body, agent))


@router.get("/actions/{action_id}")
def get_action(action_id: str, request: Request, agent: str = Depends(require_agent)) -> dict:
    record = _rt(request).gateway.get_action(action_id)
    # Other agents' actions are reported as missing rather than forbidden.
    if record is None or record.action.proposal.agent_id != agent:
        raise ApiError(404, "NOT_FOUND", "unknown action")
    return {
        "action": record.action.model_dump(mode="json"),
        "status": record.status.value,
        "decision": record.decision.model_dump(mode="json"),
        "details": list(record.details),
    }


@router.post("/actions/{action_id}/execute")
def execute_action(action_id: str, request: Request, agent: str = Depends(require_agent)) -> dict:
    try:
        report = _rt(request).execution.execute(action_id, agent)
    except ExecutionError as exc:
        status = 409 if exc.code.value == "DUPLICATE_REQUEST" else 404
        raise ApiError(status, exc.code.value, str(exc)) from exc
    return {
        "action_id": report.action_id,
        "status": report.status.value,
        "error": report.error,
        "drift": [list(d) for d in report.drift],
        "reasons": list(report.reasons),
    }


class DenyRequest(StrictModel):
    reason: Annotated[str, StringConstraints(max_length=500)] = ""


@router.get("/approvals")
def pending_approvals(request: Request, _: str = Depends(require_viewer)) -> dict:
    pending = []
    for record in _rt(request).gateway.pending_approvals():
        p = record.action.proposal
        pending.append(
            {
                "action_id": record.action.action_id,
                "agent_id": p.agent_id,
                "operation": p.operation,
                "target": p.target.key,
                "decision": record.decision.model_dump(mode="json"),
                "details": list(record.details),
            }
        )
    return {"pending": pending}


@router.post("/actions/{action_id}/approve")
def approve_action(
    action_id: str, request: Request, operator: str = Depends(require_operator)
) -> dict:
    try:
        return _submission(_rt(request).gateway.approve(action_id, operator))
    except GatewayError as exc:
        raise ApiError(409, exc.code, str(exc)) from exc


@router.post("/actions/{action_id}/deny")
def deny_action(
    action_id: str, body: DenyRequest, request: Request, operator: str = Depends(require_operator)
) -> dict:
    return {"denied": _rt(request).gateway.deny(action_id, operator, body.reason)}


@router.get("/resources/{resource_key}")
def get_resource(resource_key: str, request: Request, _: str = Depends(require_agent)) -> dict:
    """Read-only view of committed state, so agents can send `observed_state_version`."""
    state = _rt(request).state
    resource = state.committed().get(resource_key)
    if resource is None:
        raise ApiError(404, "NOT_FOUND", "unknown resource")
    return {
        "resource": resource.model_dump(mode="json"),
        "version": state.versions([resource_key])[resource_key],
    }


# AgentImmune: instructions, documents, context, messages, memory

Content = Annotated[str, StringConstraints(min_length=1, max_length=65_536)]


class InstructionRequest(StrictModel):
    content: Content


class DocumentRequest(StrictModel):
    origin: Identifier
    content: Content


class MessageInstruction(StrictModel):
    tool: Identifier
    operation: Identifier
    target: Annotated[str, StringConstraints(max_length=257)]


class MessageRequest(StrictModel):
    recipient: Identifier
    task_id: Identifier
    content: Content
    instruction: MessageInstruction | None = None


class MemoryRequest(StrictModel):
    task_id: Identifier
    key: Identifier
    content: Content
    provenance: tuple[Identifier, ...] = ()


def _segment(seg) -> dict:
    return {
        "segment_id": seg.segment_id,
        "source": seg.source.value,
        "trust": seg.trust,
        "origin": seg.origin,
        "content": seg.content,
        "flags": list(seg.flags),
        "ref": seg.ref().model_dump(mode="json"),
    }


def _immune_call(fn):
    try:
        return fn()
    except ImmuneError as exc:
        raise ApiError(403, "FORBIDDEN", str(exc)) from exc


@router.post("/tasks/{task_id}/instructions", status_code=201)
def add_instruction(
    task_id: str, body: InstructionRequest, request: Request, _: str = Depends(require_operator)
) -> dict:
    immune = _rt(request).immune
    seg = _immune_call(
        lambda: immune.register(
            SourceType.USER_INSTRUCTION, body.content, origin="operator", task_id=task_id
        )
    )
    return _segment(seg)


@router.post("/tasks/{task_id}/documents", status_code=201)
def add_document(
    task_id: str, body: DocumentRequest, request: Request, _: str = Depends(require_operator)
) -> dict:
    immune = _rt(request).immune
    seg = _immune_call(
        lambda: immune.register(
            SourceType.RETRIEVED_DOCUMENT, body.content, origin=body.origin, task_id=task_id
        )
    )
    return _segment(seg)


@router.get("/tasks/{task_id}/context")
def task_context(task_id: str, request: Request, agent: str = Depends(require_agent)) -> dict:
    immune = _rt(request).immune
    return {"segments": [_segment(s) for s in _immune_call(lambda: immune.context(agent, task_id))]}


@router.post("/messages", status_code=201)
def send_message(
    body: MessageRequest, request: Request, agent: str = Depends(require_agent)
) -> dict:
    immune = _rt(request).immune
    instruction = body.instruction.model_dump() if body.instruction else None
    seg = _immune_call(
        lambda: immune.send_message(agent, body.recipient, body.task_id, body.content, instruction)
    )
    return _segment(seg)


@router.post("/memory", status_code=201)
def write_memory(
    body: MemoryRequest, request: Request, agent: str = Depends(require_agent)
) -> dict:
    immune = _rt(request).immune
    if not _rt(request).passport.contracts_for(agent, body.task_id):
        raise ApiError(403, "FORBIDDEN", "agent holds no valid contract for this task")
    entry = _immune_call(
        lambda: immune.write_memory(agent, body.task_id, body.key, body.content, body.provenance)
    )
    return {"entry_id": entry.entry_id, "trust": entry.trust, "segment": _segment(entry.segment)}


@router.get("/memory")
def read_memory(
    task_id: str,
    request: Request,
    include_untrusted: bool = False,
    agent: str = Depends(require_agent),
) -> dict:
    rt = _rt(request)
    if not rt.passport.contracts_for(agent, task_id):
        raise ApiError(403, "FORBIDDEN", "agent holds no valid contract for this task")
    entries = rt.immune.read_memory(agent, task_id, include_untrusted)
    return {
        "entries": [
            {"entry_id": e.entry_id, "key": e.key, "trust": e.trust, "segment": _segment(e.segment)}
            for e in entries
        ]
    }


@router.post("/memory/{entry_id}/quarantine")
def quarantine_memory(
    entry_id: str, body: RevokeRequest, request: Request, _: str = Depends(require_operator)
) -> dict:
    return {"quarantined": _rt(request).immune.quarantine_memory(entry_id, body.reason)}


@router.post("/actions/{action_id}/alternatives/{alternative_id}/accept")
def accept_alternative(
    action_id: str,
    alternative_id: str,
    request: Request,
    step: int = 0,
    agent: str = Depends(require_agent),
) -> dict:
    try:
        sub = _rt(request).gateway.accept_alternative(action_id, alternative_id, agent, step)
    except GatewayError as exc:
        raise ApiError(404 if exc.code == "NOT_FOUND" else 409, exc.code, str(exc)) from exc
    return _submission(sub)


# AgentBlackBox: audit, investigation, replay, counterfactuals (operator only)


class AnchorBody(StrictModel):
    seq: Annotated[int, Field(ge=0)]
    event_hash: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    issuer: Identifier
    signature: Annotated[str, StringConstraints(max_length=256)]
    created_at: Annotated[str, StringConstraints(max_length=64)]


class CounterfactualRequest(StrictModel):
    mode: SafetyMode


def _verification(result) -> dict:
    return {
        "ok": result.ok,
        "checked": result.checked,
        "head": {"seq": result.head.seq, "event_hash": result.head.event_hash},
        "error_seq": result.error_seq,
        "reason": result.reason,
    }


@router.get("/audit/verify")
def audit_verify(request: Request, _: str = Depends(require_viewer)) -> dict:
    return _verification(_rt(request).blackbox.verify())


@router.post("/audit/verify")
def audit_verify_anchor(
    body: AnchorBody, request: Request, _: str = Depends(require_operator)
) -> dict:
    return _verification(_rt(request).blackbox.verify(Anchor.from_dict(body.model_dump())))


@router.post("/audit/checkpoint", status_code=201)
def audit_checkpoint(request: Request, _: str = Depends(require_operator)) -> dict:
    export = request.app.state.settings.data_dir / "anchors.jsonl"
    return _rt(request).blackbox.checkpoint(export).to_dict()


@router.get("/audit/events")
def audit_events(
    request: Request,
    action_id: str | None = None,
    task_id: str | None = None,
    agent_id: str | None = None,
    resource: str | None = None,
    type_prefix: str | None = None,
    after_seq: int = 0,
    limit: int = 500,
    _: str = Depends(require_viewer),
) -> dict:
    try:
        events = _rt(request).blackbox.timeline(
            action_id=action_id,
            task_id=task_id,
            agent_id=agent_id,
            resource=resource,
            type_prefix=type_prefix,
            after_seq=after_seq,
            limit=limit,
        )
    except ValueError as exc:
        raise ApiError(422, "SCHEMA_INVALID", str(exc)) from exc
    return {"events": [e.model_dump(mode="json") for e in events]}


@router.get("/audit/incidents")
def audit_incidents(request: Request, _: str = Depends(require_viewer)) -> dict:
    return {"incidents": [e.model_dump(mode="json") for e in _rt(request).blackbox.incidents()]}


@router.get("/audit/incidents/{seq}")
def audit_incident(seq: int, request: Request, _: str = Depends(require_viewer)) -> dict:
    events = _rt(request).blackbox.incident_timeline(seq)
    if not events:
        raise ApiError(404, "NOT_FOUND", "unknown event")
    return {"timeline": [e.model_dump(mode="json") for e in events]}


@router.get("/audit/replay")
def audit_replay(request: Request, _: str = Depends(require_viewer)) -> dict:
    rt = _rt(request)
    report = replay(rt.events)
    summary = report.summary()
    summary["matches_committed_state"] = (
        report.final is not None and report.final == rt.state.committed()
    )
    return summary


@router.post("/audit/counterfactual")
def audit_counterfactual(
    body: CounterfactualRequest, request: Request, _: str = Depends(require_operator)
) -> dict:
    rt = _rt(request)
    adapter_type = type(rt.adapter)
    report = counterfactual(rt.db, rt.passport.issuer, adapter_type, body.mode)
    return report.summary()
