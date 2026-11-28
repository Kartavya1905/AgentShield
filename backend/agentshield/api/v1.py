"""Versioned REST API (v1). Operators manage agents, tasks and contracts; agents propose and
execute actions only through these endpoints."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from pydantic import StringConstraints

from agentshield.api.auth import require_agent, require_operator
from agentshield.api.errors import ApiError
from agentshield.core.schemas import ActionProposal, Identifier, StrictModel
from agentshield.execution.gateway import ExecutionError
from agentshield.gateway.service import GatewayError, Submission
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
def get_contract(contract_id: str, request: Request, _: str = Depends(require_operator)) -> dict:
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
def pending_approvals(request: Request, _: str = Depends(require_operator)) -> dict:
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
