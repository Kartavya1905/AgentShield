"""Read models for the Safety Command Center, policy management and the live event stream.
Viewers may read everything here; only operators may change policies."""

import functools
import json
import time
from typing import Annotated

import anyio
from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from pydantic import StringConstraints

from agentshield.api.auth import require_operator, require_viewer
from agentshield.api.errors import ApiError
from agentshield.core.schemas import Correlation, StrictModel
from agentshield.policy.registry import PolicyError
from agentshield.runtime import Runtime

router = APIRouter()
STREAM_BATCH = 200
HEARTBEAT_S = 15.0


def _rt(request: Request) -> Runtime:
    return request.app.state.runtime


def _rows(rt: Runtime, sql: str, params: tuple = ()) -> list[tuple]:
    with rt.db.read() as conn:
        return conn.execute(sql, params).fetchall()


@router.get("/overview")
def overview(request: Request, _: str = Depends(require_viewer)) -> dict:
    rt = _rt(request)
    statuses = dict(_rows(rt, "SELECT status, COUNT(*) FROM actions GROUP BY status"))
    decisions: dict[str, int] = {}
    for (body,) in _rows(rt, "SELECT decision FROM actions"):
        status = json.loads(body)["decision"]["status"]
        decisions[status] = decisions.get(status, 0) + 1
    incidents = _rows(
        rt, "SELECT COUNT(*) FROM events WHERE substr(event_type, 1, 9) = 'incident.'"
    )
    head = rt.events.head()
    return {
        "agents": _rows(rt, "SELECT COUNT(*) FROM agents")[0][0],
        "tasks": _rows(rt, "SELECT COUNT(*) FROM tasks")[0][0],
        "contracts": _rows(rt, "SELECT COUNT(*) FROM contracts")[0][0],
        "actions_by_status": statuses,
        "decisions_by_status": decisions,
        "pending_approvals": statuses.get("AWAITING_APPROVAL", 0),
        "deferred": statuses.get("DEFERRED", 0),
        "incidents": incidents[0][0],
        "events": {"head_seq": head.seq, "head_hash": head.event_hash},
        "policy_version": rt.policies.version,
        "mode": rt.pipeline.mode.value,
        "environment": rt.adapter.name,
        "resources": len(rt.state.committed().resources),
    }


@router.get("/agents")
def list_agents(request: Request, _: str = Depends(require_viewer)) -> dict:
    rt = _rt(request)
    rows = _rows(
        rt,
        "SELECT a.agent_id, a.role, a.status, a.created_at, "
        "(SELECT COUNT(*) FROM contracts c WHERE c.agent_id = a.agent_id), "
        "(SELECT COUNT(*) FROM actions x WHERE x.agent_id = a.agent_id) "
        "FROM agents a ORDER BY a.created_at, a.agent_id",
    )
    keys = ("agent_id", "role", "status", "created_at", "contracts", "actions")
    return {"agents": [dict(zip(keys, r, strict=True)) for r in rows]}


@router.get("/tasks")
def list_tasks(request: Request, _: str = Depends(require_viewer)) -> dict:
    rows = _rows(
        _rt(request),
        "SELECT t.task_id, t.parent_task_id, t.objective, t.created_at, "
        "(SELECT COUNT(*) FROM actions x "
        "WHERE json_extract(x.body, '$.proposal.task_id') = t.task_id) "
        "FROM tasks t ORDER BY t.created_at, t.task_id",
    )
    keys = ("task_id", "parent_task_id", "objective", "created_at", "actions")
    return {"tasks": [dict(zip(keys, r, strict=True)) for r in rows]}


@router.get("/contracts")
def list_contracts(request: Request, _: str = Depends(require_viewer)) -> dict:
    rt = _rt(request)
    out = []
    for contract_id, revoked_at, reason in _rows(
        rt, "SELECT contract_id, revoked_at, revoked_reason FROM contracts ORDER BY rowid"
    ):
        contract = rt.passport.get(contract_id)
        if contract is None:
            continue
        problems = [{"code": c.value, "detail": d} for c, d in rt.passport.validity(contract)]
        out.append(
            {
                "contract": contract.model_dump(mode="json"),
                "revoked_at": revoked_at,
                "revoked_reason": reason,
                "valid": not problems,
                "problems": problems,
            }
        )
    return {"contracts": out}


@router.get("/actions")
def list_actions(
    request: Request,
    status: str | None = None,
    agent_id: str | None = None,
    limit: int = 200,
    _: str = Depends(require_viewer),
) -> dict:
    clauses, params = ["1 = 1"], []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if agent_id:
        clauses.append("agent_id = ?")
        params.append(agent_id)
    rows = _rows(
        _rt(request),
        "SELECT action_id, agent_id, status, body, decision, created_at, updated_at FROM actions "  # noqa: S608 - placeholders only
        f"WHERE {' AND '.join(clauses)} ORDER BY rowid DESC LIMIT ?",
        (*params, max(1, min(limit, 1000))),
    )
    actions = []
    for action_id, agent, state, body, decision, created, updated in rows:
        proposal = json.loads(body)["proposal"]
        stored = json.loads(decision)["decision"]
        actions.append(
            {
                "action_id": action_id,
                "agent_id": agent,
                "status": state,
                "operation": proposal["operation"],
                "target": "{resource_type}:{resource_id}".format(**proposal["target"]),
                "task_id": proposal["task_id"],
                "replan_of": proposal.get("replan_of"),
                "decision_status": stored["status"],
                "reason_codes": stored["reason_codes"],
                "responsible_module": stored["responsible_module"],
                "created_at": created,
                "updated_at": updated,
            }
        )
    return {"actions": actions}


@router.get("/actions/{action_id}/record")
def action_record(action_id: str, request: Request, _: str = Depends(require_viewer)) -> dict:
    record = _rt(request).gateway.get_action(action_id)
    if record is None:
        raise ApiError(404, "NOT_FOUND", "unknown action")
    return {
        "action": record.action.model_dump(mode="json"),
        "status": record.status.value,
        "decision": record.decision.model_dump(mode="json"),
        "details": list(record.details),
        "approved": record.approved,
        "waiting_on": list(record.waiting_on),
        "deferrals": record.deferrals,
    }


@router.get("/policies")
def list_policies(request: Request, _: str = Depends(require_viewer)) -> dict:
    rt = _rt(request)
    sets = [
        {
            "policy_set": ps.name,
            "version": ps.version,
            "document_version": ps.document.version,
            "invariants": [
                {
                    "id": inv.id,
                    "severity": inv.severity,
                    "description": inv.description,
                    "kind": inv.rule.kind,
                    "rule": inv.rule.model_dump(mode="json"),
                }
                for inv in ps.document.invariants
            ],
        }
        for ps in rt.policies.sets()
    ]
    return {"version": rt.policies.version, "sets": sets}


class PolicyUpload(StrictModel):
    document: Annotated[str, StringConstraints(min_length=1, max_length=262_144)]


@router.post("/policies", status_code=201)
def upload_policy(
    body: PolicyUpload, request: Request, operator: str = Depends(require_operator)
) -> dict:
    """Validate and activate a policy set. Replacing a set changes the policy version, so every
    outstanding decision bound to the old version goes stale."""
    rt = _rt(request)
    try:
        policy_set = rt.policies.load(body.document)
    except PolicyError as exc:
        raise ApiError(422, "POLICY_INVALID", str(exc)) from exc
    rt.state.record_policy_version(
        policy_set.name, policy_set.version, policy_set.document.model_dump(mode="json")
    )
    rt.events.append(
        "policy.loaded",
        {"policy_set": policy_set.name, "version": policy_set.version, "by": operator},
        Correlation(),
    )
    return {
        "policy_set": policy_set.name,
        "version": policy_set.version,
        "registry": rt.policies.version,
    }


@router.get("/state")
def committed_state(request: Request, _: str = Depends(require_viewer)) -> dict:
    rt = _rt(request)
    state = rt.state.committed()
    versions = rt.state.versions(state.resources)
    data = state.to_dict()
    for resource in data["resources"]:
        resource["version"] = versions[f"{resource['resource_type']}:{resource['resource_id']}"]
    return {**data, "state_hash": state.state_hash(), "global_version": rt.state.global_version()}


@router.get("/stream")
async def stream(
    request: Request,
    after: int | None = None,
    timeout_s: float = 0,
    _: str = Depends(require_viewer),
) -> StreamingResponse:
    """Server-sent events, one per recorded event, resuming after `Last-Event-ID`. Clients that
    must send an Authorization header read it with fetch rather than EventSource."""
    rt = _rt(request)
    resume = request.headers.get("last-event-id")
    last = (
        after
        if after is not None
        else int(resume)
        if resume and resume.isdigit()
        else rt.events.head().seq
    )

    async def events():
        nonlocal last
        started = beat = time.monotonic()
        while True:
            if await request.is_disconnected():
                return
            batch = await anyio.to_thread.run_sync(
                functools.partial(rt.events.query, "seq > ?", (last,), STREAM_BATCH)
            )
            for event in batch:
                last = event.seq
                data = json.dumps(event.model_dump(mode="json"), separators=(",", ":"))
                yield f"id: {event.seq}\nevent: {event.event_type}\ndata: {data}\n\n"
            now = time.monotonic()
            if timeout_s and now - started >= timeout_s:
                return
            if now - beat >= HEARTBEAT_S:
                beat = now
                yield ": keep-alive\n\n"
            await anyio.sleep(0.25)

    headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    return StreamingResponse(events(), media_type="text/event-stream", headers=headers)
