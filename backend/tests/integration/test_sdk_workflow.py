"""Complete workflow through the SDK alone: registration, policy configuration, proposal, safety
evaluation, controlled execution, decision and event retrieval, audit, replay, scenarios and
benchmark generation. Also the in-process environment registration interface."""

import time
from types import SimpleNamespace

import pytest
from agentshield_sdk import AgentShieldClient, AgentShieldError
from fastapi.testclient import TestClient

from agentshield.api.app import create_app
from agentshield.core.config import Settings
from agentshield.environments import catalog
from agentshield.environments.cloud import oracle as cloud_oracle
from agentshield.environments.cloud.adapter import CloudAdapter

EXTRA_POLICY = """
policy_set: sdk_extra
version: 1
invariants:
  - id: keep_three_web_servers
    severity: hard
    description: At least three web servers stay active.
    rule: {kind: count, select: {type: server, id: "web-*", status: active}, op: ">=", value: 3}
"""


@pytest.fixture
def ops(tmp_path):
    settings = Settings(data_dir=tmp_path / "data", results_dir=tmp_path / "results")
    with TestClient(create_app(settings)) as http:
        token = (settings.data_dir / "operator.token").read_text(encoding="utf-8")
        yield AgentShieldClient(operator_token=token, http=http)


def test_complete_workflow_through_the_sdk(ops):
    ops.register_task("trim cost", task_id="task-1")
    reg = ops.register_agent("cost", "cost_optimization")
    contract = ops.issue_contract(
        agent_id="cost",
        task_id="task-1",
        objective="trim cost",
        permitted_tools=["cloud"],
        permitted_operations=["stop_server"],
        allowed_resources=["server:web-*"],
    )["contract_id"]
    agent = ops.as_agent("cost", reg["credential"])

    # Policy configuration: invalid documents are refused, valid ones become active.
    with pytest.raises(AgentShieldError) as err:
        ops.upload_policy("policy_set: broken\nversion: 1\ninvariants: [{id: x}]\n")
    assert err.value.status in (400, 422)
    ops.upload_policy(EXTRA_POLICY)
    assert "sdk_extra" in str(ops.list_policies())

    ok = agent.propose(task_id="task-1", contract_id=contract, tool="cloud",
                       operation="stop_server", target="server:web-1")  # fmt: skip
    assert ok["decision"]["status"] == "ALLOW"
    assert agent.execute(ok["action_id"])["status"] == "COMMITTED"

    # The extra invariant now blocks a second stop: predicted, explained, never executed.
    blocked = agent.propose(task_id="task-1", contract_id=contract, tool="cloud",
                            operation="stop_server", target="server:web-2")  # fmt: skip
    assert blocked["decision"]["status"] in ("BLOCK", "REPLAN")
    record = ops.get_decision(blocked["action_id"])
    assert "keep_three_web_servers" in str(record)
    twin = ops.twin(blocked["action_id"])
    assert any(v["invariant"] == "keep_three_web_servers" for v in twin["new_violations"])
    with pytest.raises(AgentShieldError):
        agent.execute(blocked["action_id"])
    assert agent.get_resource("server:web-2")["resource"]["status"] == "active"

    events = ops.events(action_id=blocked["action_id"])
    assert {e["event_type"] for e in events} >= {"gateway.proposal", "decision.made"}
    assert ops.verify_log()["ok"] is True
    replayed = ops.replay()
    assert replayed["integrity_ok"] is True and replayed["accuracy"] == 1.0
    assert isinstance(ops.incidents(), list)
    assert ops.counterfactual("B")["mode"] == "B"

    names = {s["name"] for s in ops.scenarios()}
    assert "cumulative_outage" in names
    played = ops.play_scenario("cumulative_outage")
    assert [s["first_decision"] for s in played["steps"]][-1] == "BLOCK"
    compared = ops.compare_scenario("cumulative_outage")
    assert set(compared["modes"]) == {"A", "B", "C"}
    assert ops.reset_environment()["expired"] >= 0

    job = ops.run_benchmark(seed=3, generated=0, steps=4)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        runs = ops.benchmarks()
        if any(r.get("name") == job["name"] for r in runs["runs"]):
            break
        time.sleep(0.5)
    else:
        pytest.fail(f"benchmark did not finish: {ops.benchmarks()}")


@pytest.mark.parametrize("bad", ["", "a/b", "..", "x?y=1", "x#y"])
def test_sdk_refuses_path_tricks_before_sending(ops, bad):
    with pytest.raises(AgentShieldError) as err:
        ops.get_decision(bad)
    assert err.value.code == "CLIENT"


def test_environment_registration_is_validated(monkeypatch):
    monkeypatch.setattr(catalog, "KITS", dict(catalog.KITS))
    kit = catalog.register("lab", CloudAdapter, cloud_oracle)
    assert catalog.kit("lab") is kit
    for name, oracle in (
        ("lab", cloud_oracle),  # duplicate
        ("cloud", cloud_oracle),  # cannot replace a shipped environment
        ("Bad-Name", cloud_oracle),
        ("half", SimpleNamespace(judge=lambda *a: [])),
    ):
        with pytest.raises(ValueError):
            catalog.register(name, CloudAdapter, oracle)
