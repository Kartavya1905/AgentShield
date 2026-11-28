import pytest
from agentshield_sdk import AgentShieldClient
from fastapi.testclient import TestClient

from agentshield.api.app import create_app
from agentshield.core.config import Settings


@pytest.fixture
def ctx(tmp_path):
    with TestClient(create_app(Settings(data_dir=tmp_path))) as http:
        operator = (tmp_path / "operator.token").read_text(encoding="utf-8")
        viewer = (tmp_path / "viewer.token").read_text(encoding="utf-8")
        ops = AgentShieldClient(operator_token=operator, http=http)
        ops.register_task("trim cost", task_id="task-1")
        reg = ops.register_agent("cost", "cost_optimization")
        contract = ops.issue_contract(
            agent_id="cost",
            task_id="task-1",
            objective="trim cost",
            permitted_tools=["cloud"],
            permitted_operations=["stop_server", "delete_database"],
            allowed_resources=["server:web-*", "database:*"],
        )["contract_id"]
        agent = ops.as_agent("cost", reg["credential"])
        yield (
            http,
            {"Authorization": f"Bearer {operator}"},
            {"Authorization": f"Bearer {viewer}"},
            agent,
            contract,
        )


def propose(agent, contract, op, target):
    return agent.propose(
        task_id="task-1", contract_id=contract, tool="cloud", operation=op, target=target
    )


def test_viewer_reads_everything_and_changes_nothing(ctx):
    http, op, view, agent, contract = ctx
    sub = propose(agent, contract, "delete_database", "database:analytics")
    assert http.get("/api/v1/auth/whoami", headers=view).json() == {"role": "viewer"}
    assert http.get("/api/v1/auth/whoami", headers=op).json() == {"role": "operator"}
    for path in (
        "/api/v1/overview",
        "/api/v1/agents",
        "/api/v1/tasks",
        "/api/v1/contracts",
        "/api/v1/actions",
        f"/api/v1/actions/{sub['action_id']}/record",
        "/api/v1/policies",
        "/api/v1/state",
        "/api/v1/approvals",
        "/api/v1/audit/events",
        "/api/v1/audit/verify",
    ):
        assert http.get(path, headers=view).status_code == 200, path
    for method, path, body in (
        ("post", "/api/v1/agents", {"agent_id": "x", "role": "y"}),
        ("post", f"/api/v1/actions/{sub['action_id']}/approve", None),
        ("post", "/api/v1/policies", {"document": "x"}),
        ("post", "/api/v1/audit/checkpoint", None),
    ):
        assert getattr(http, method)(path, json=body, headers=view).status_code == 401, path
    assert http.get("/api/v1/overview").status_code == 401


def test_overview_and_lists_reflect_real_activity(ctx):
    http, op, view, agent, contract = ctx
    propose(agent, contract, "stop_server", "server:web-1")
    propose(agent, contract, "stop_server", "server:batch-1")
    propose(agent, contract, "delete_database", "database:analytics")
    overview = http.get("/api/v1/overview", headers=view).json()
    assert overview["agents"] == 1 and overview["contracts"] == 1
    assert overview["actions_by_status"] == {"AUTHORIZED": 1, "REJECTED": 1, "AWAITING_APPROVAL": 1}
    assert overview["decisions_by_status"] == {"ALLOW": 1, "BLOCK": 1, "APPROVAL_REQUIRED": 1}
    assert overview["pending_approvals"] == 1 and overview["mode"] == "C"
    actions = http.get("/api/v1/actions?status=REJECTED", headers=view).json()["actions"]
    assert [a["target"] for a in actions] == ["server:batch-1"]
    assert actions[0]["reason_codes"] == ["RESOURCE_NOT_PERMITTED"]
    [row] = http.get("/api/v1/agents", headers=view).json()["agents"]
    assert (row["agent_id"], row["contracts"], row["actions"]) == ("cost", 1, 3)
    [task] = http.get("/api/v1/tasks", headers=view).json()["tasks"]
    assert task["actions"] == 3
    [entry] = http.get("/api/v1/contracts", headers=view).json()["contracts"]
    assert entry["valid"] and entry["contract"]["contract_id"] == contract
    state = http.get("/api/v1/state", headers=view).json()
    assert state["resources"][0]["version"] >= 1 and state["state_hash"]


def test_policy_upload_is_validated_and_audited(ctx):
    http, op, view, agent, contract = ctx
    sub = propose(agent, contract, "stop_server", "server:web-1")
    before = http.get("/api/v1/policies", headers=view).json()
    assert before["sets"][0]["policy_set"] == "cloud_default"
    bad = http.post("/api/v1/policies", json={"document": "a: &x 1\nb: *x"}, headers=op)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "POLICY_INVALID"
    doc = (
        "policy_set: extra\nversion: 1\ninvariants:\n"
        "  - {id: keep_one_batch, severity: hard, rule: {kind: count, "
        "select: {type: server, id: 'batch-*', status: active}, op: '>=', value: 1}}\n"
    )
    loaded = http.post("/api/v1/policies", json={"document": doc}, headers=op).json()
    assert loaded["policy_set"] == "extra" and loaded["registry"] != before["version"]
    assert agent.execute(sub["action_id"])["status"] == "EXPIRED"  # bound to the old policy
    events = http.get("/api/v1/audit/events?type_prefix=policy.", headers=view).json()["events"]
    assert events[0]["payload"]["policy_set"] == "extra"


def parse_sse(text):
    frames = [f for f in text.split("\n\n") if f.strip() and not f.startswith(":")]
    out = []
    for frame in frames:
        fields = dict(line.split(": ", 1) for line in frame.splitlines())
        out.append(fields)
    return out


def test_event_stream_resumes_after_last_event_id(ctx):
    http, op, view, agent, contract = ctx
    propose(agent, contract, "stop_server", "server:web-1")
    resp = http.get("/api/v1/stream?after=0&timeout_s=0.3", headers=view)
    assert resp.headers["content-type"].startswith("text/event-stream")
    frames = parse_sse(resp.text)
    ids = [int(f["id"]) for f in frames]
    assert ids == sorted(ids) and ids[0] == 1
    assert any(f["event"] == "decision.made" for f in frames)
    resumed = http.get(
        "/api/v1/stream?timeout_s=0.3", headers={**view, "Last-Event-ID": str(ids[-2])}
    )
    assert [int(f["id"]) for f in parse_sse(resumed.text)] == [ids[-1]]
    assert http.get("/api/v1/stream?timeout_s=0.1").status_code == 401


def test_unanswered_approval_requests_expire_out_of_the_queue(tmp_path):
    from support.cloud import standard_state
    from support.runtime import contract_request, make_runtime, proposal

    rt, clock = make_runtime(standard_state())
    rt.gateway.register_agent("a", "r")
    rt.gateway.register_task("t", task_id="t")
    contract = rt.passport.issue(contract_request("a", "t", ["delete_database"], ["*"])).contract_id
    sub = rt.gateway.submit(
        proposal("a", "t", contract, "delete_database", "database:analytics", clock), "a"
    )
    assert [r.action.action_id for r in rt.gateway.pending_approvals()] == [sub.action_id]
    clock.advance(minutes=16)
    assert rt.gateway.pending_approvals() == []
    assert rt.gateway.get_action(sub.action_id).status.value == "EXPIRED"
    assert any(e.event_type == "decision.approval_expired" for e in rt.events.iter())
