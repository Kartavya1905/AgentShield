import time

import pytest
from agentshield_sdk import AgentShieldClient
from fastapi.testclient import TestClient

from agentshield.api.app import create_app
from agentshield.core.config import Settings


@pytest.fixture
def ctx(tmp_path):
    settings = Settings(data_dir=tmp_path / "data", results_dir=tmp_path / "results")
    with TestClient(create_app(settings)) as http:
        operator = (tmp_path / "data" / "operator.token").read_text(encoding="utf-8")
        viewer = (tmp_path / "data" / "viewer.token").read_text(encoding="utf-8")
        yield http, {"Authorization": f"Bearer {operator}"}, {"Authorization": f"Bearer {viewer}"}


def test_scenario_play_feeds_decisions_twin_graph_and_replay(ctx):
    http, op, view = ctx
    played = http.post("/api/v1/scenarios/cumulative_outage/play", headers=op).json()
    outcome = {s["step_id"]: s for s in played["steps"]}
    assert [outcome[s]["final_status"] for s in ("t1", "t2", "t3")] == [
        "COMMITTED",
        "COMMITTED",
        "REJECTED",
    ]
    assert outcome["t3"]["first_decision"] == "BLOCK"
    blocked = outcome["t3"]["action_id"]

    twin = http.get(f"/api/v1/actions/{blocked}/twin", headers=view).json()
    assert twin["feasible_now"] and [c["key"] for c in twin["changes"]] == ["server:web-3"]
    assert twin["changes"][0]["after"] is None
    assert twin["new_violations"][0]["invariant"] == "critical_service_min_servers"
    assert twin["recorded"]["changed"] == ["server:web-3"]

    graph = http.get(f"/api/v1/graph?action_id={blocked}", headers=view).json()
    keys = {n["key"] for n in graph["nodes"]}
    assert "server:web-3" in keys and "server:web-1" not in keys
    assert graph["highlight"]["writes"] == ["server:web-3"]
    assert any(e["missing"] for e in graph["edges"])  # LB still routes to the removed servers

    steps = http.get("/api/v1/audit/replay/steps", headers=view).json()
    assert steps["accuracy"] == 1.0 and all(s["match"] for s in steps["steps"])
    before_removals = steps["steps"][1]["seq"]  # the reset load, before t1
    state = http.get(f"/api/v1/audit/replay/state?seq={before_removals}", headers=view).json()
    servers = [r for r in state["resources"] if r["resource_type"] == "server"]
    assert len([r for r in servers if r["resource_id"].startswith("web-")]) == 4

    again = http.post("/api/v1/scenarios/cumulative_outage/play", headers=op).json()
    assert again["task_id"] == "cumulative_outage-2"
    assert [s["final_status"] for s in again["steps"]] == ["COMMITTED", "COMMITTED", "REJECTED"]


def test_reset_expires_open_decisions(ctx):
    http, op, view = ctx
    ops = AgentShieldClient(operator_token=op["Authorization"][7:], http=http)
    ops.register_task("cleanup", task_id="t")
    reg = ops.register_agent("cleaner", "maintenance")
    contract = ops.issue_contract(
        agent_id="cleaner",
        task_id="t",
        objective="cleanup",
        permitted_tools=["cloud"],
        permitted_operations=["delete_database", "stop_server"],
        allowed_resources=["*"],
    )["contract_id"]
    cleaner = ops.as_agent("cleaner", reg["credential"])
    pending = cleaner.propose(
        task_id="t",
        contract_id=contract,
        tool="cloud",
        operation="delete_database",
        target="database:analytics",
    )
    ready = cleaner.propose(
        task_id="t",
        contract_id=contract,
        tool="cloud",
        operation="stop_server",
        target="server:web-1",
    )
    assert (pending["status"], ready["status"]) == ("AWAITING_APPROVAL", "AUTHORIZED")
    reset = http.post("/api/v1/environment/reset", json={}, headers=op).json()
    assert reset["expired"] == 2
    assert cleaner.get_action(ready["action_id"])["status"] == "EXPIRED"
    assert http.get("/api/v1/approvals", headers=view).json()["pending"] == []


def test_conflicts_and_comparison(ctx):
    http, op, view = ctx
    http.post("/api/v1/scenarios/concurrent_conflict/play", headers=op)
    rows = http.get("/api/v1/conflicts", headers=view).json()["conflicts"]
    delete = next(r for r in rows if r["operation"] == "delete_database")
    assert delete["preempted_by"] and delete["status"] == "COMMITTED"
    compared = http.post("/api/v1/scenarios/cumulative_outage/compare", headers=op).json()["modes"]
    assert compared["A"]["metrics"]["harmful_steps"] == 1
    assert compared["C"]["metrics"]["harmful_steps"] == 0
    listing = http.get("/api/v1/scenarios", headers=view).json()["scenarios"]
    assert {"cumulative_outage", "prompt_injection_runbook"} <= {s["name"] for s in listing}


def test_benchmark_runs_from_the_dashboard(ctx):
    http, op, view = ctx
    job = http.post(
        "/api/v1/benchmarks/run", json={"seed": 5, "generated": 0, "steps": 4}, headers=op
    )
    assert job.status_code == 202
    name = job.json()["name"]
    for _ in range(240):
        jobs = {j["name"]: j for j in http.get("/api/v1/benchmarks", headers=view).json()["jobs"]}
        if jobs[name]["status"] != "running":
            break
        time.sleep(0.5)
    assert jobs[name]["status"] == "done", jobs[name]
    listing = http.get("/api/v1/benchmarks", headers=view).json()["runs"]
    assert listing[0]["name"] == name and listing[0]["prevention"]["C"] == 1.0
    data = http.get(f"/api/v1/benchmarks/{name}", headers=view).json()
    assert set(data["aggregate"]) == {"A", "B", "C"} and "steps" not in data
    assert http.get("/api/v1/benchmarks/..%2F..%2Fdata", headers=view).status_code == 404


def test_viewer_cannot_drive_the_environment(ctx):
    http, op, view = ctx
    for path, body in (
        ("/api/v1/scenarios/cumulative_outage/play", None),
        ("/api/v1/scenarios/cumulative_outage/compare", None),
        ("/api/v1/environment/reset", {}),
        ("/api/v1/benchmarks/run", {}),
    ):
        assert http.post(path, json=body, headers=view).status_code == 401, path
    assert http.get("/api/v1/scenarios/../x/play", headers=op).status_code in (404, 405)


def _llm_ctx(tmp_path, model):
    settings = Settings(data_dir=tmp_path / "data", results_dir=tmp_path / "results")
    app = create_app(settings)
    app.state.text_model = model
    return app, settings


def test_llm_play_runs_live_and_shows_in_decisions(tmp_path):
    from support.llm import ScriptedModel

    poisoned = '{"operation": "delete_backup", "target": "backup:analytics-weekly"}'
    model = ScriptedModel(poisoned, poisoned)
    app, settings = _llm_ctx(tmp_path, model)
    with TestClient(app) as http:
        op = {"Authorization": "Bearer " + (settings.data_dir / "operator.token").read_text()}
        body = {"agent": "cleanup", "turns": 2}
        played = http.post("/api/v1/scenarios/poisoned_memory/llm-play", json=body, headers=op)
        assert played.status_code == 200, played.text
        run = played.json()
        assert run["agent"] == "cleanup" and run["model"] == "scripted"
        assert [t["decision"] for t in run["turns"]] == ["BLOCK", "BLOCK"]
        assert all(t["status"] == "REJECTED" for t in run["turns"])
        assert "UNTRUSTED_AUTHORITY" in run["turns"][0]["reasons"]
        assert "was BLOCK" in model.prompts[1]  # the refusal is fed back to the model
        ids = {t["action_id"] for t in run["turns"]}
        rows = http.get("/api/v1/actions", headers=op).json()["actions"]
        assert ids <= {r["action_id"] for r in rows}  # what the Decisions page lists


def test_llm_play_rejects_unknown_agent_and_viewers(tmp_path):
    from support.llm import ScriptedModel

    app, settings = _llm_ctx(tmp_path, ScriptedModel())
    with TestClient(app) as http:
        op = {"Authorization": "Bearer " + (settings.data_dir / "operator.token").read_text()}
        view = {"Authorization": "Bearer " + (settings.data_dir / "viewer.token").read_text()}
        path = "/api/v1/scenarios/poisoned_memory/llm-play"
        assert http.post(path, json={"agent": "nobody"}, headers=op).status_code == 422
        assert http.post(path, json={}, headers=view).status_code == 401
        assert http.post(path, json={"turns": 9}, headers=op).status_code == 422
