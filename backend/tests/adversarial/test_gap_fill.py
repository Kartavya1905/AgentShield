"""Adversarial cases not covered elsewhere: cumulative resource exhaustion, invalid environment
states, and unsupported or mismatched actions. See docs/SECURITY_TESTS.md for the full map."""

import uuid

import pytest
from pydantic import ValidationError
from support.cloud import standard_state
from support.runtime import contract_request, make_runtime, proposal

from agentshield.agents.scenario import ScenarioError, load_scenario
from agentshield.bench.harness import START, _runtime, enroll
from agentshield.core.config import REPO_ROOT
from agentshield.core.schemas import ActionProposal, DecisionStatus, ReasonCode
from agentshield.decision.pipeline import SafetyMode
from agentshield.environments.software.adapter import SoftwareAdapter
from agentshield.gateway.service import ActionStatus
from agentshield.twin.model import Delta, EnvironmentState, Relationship, Resource, StateError

# Cumulative resource exhaustion


def _budget_state() -> EnvironmentState:
    """Active server cost 28 of 60: web-3, web-4 and batch-2 stopped, two spare web servers."""
    state = standard_state()
    stopped = [state.get(k).evolve(status="stopped") for k in
               ("server:web-3", "server:web-4", "server:batch-2")]  # fmt: skip
    spares = [
        Resource(
            resource_type="server",
            resource_id=f"web-{n}",
            status="stopped",
            attributes={"cost": 10},
        )  # fmt: skip
        for n in (5, 6)
    ]
    links = [
        Relationship(source=f"server:web-{n}", relation=rel, target=target)
        for n in (5, 6)
        for rel, target in (("member_of", "cluster:web"), ("serves", "service:checkout"))
    ]
    return state.apply(Delta(upserts=(*stopped, *spares), link=tuple(links)))


def test_budget_exhaustion_is_cumulative_across_pending_actions():
    rt, clock = make_runtime(_budget_state())
    rt.gateway.register_agent("scaler", "capacity")
    rt.gateway.register_task("add capacity", task_id="cap")
    contract = rt.passport.issue(
        contract_request("scaler", "cap", ["start_server"], ["server:*"])
    ).contract_id

    def start(target):
        return rt.gateway.submit(
            proposal("scaler", "cap", contract, "start_server", target, clock), "scaler"
        )

    # Each start alone is within budget; together the fourth would exceed it (28+10+10+10+10).
    subs = [start(f"server:web-{n}") for n in (3, 4, 5, 6)]
    assert [s.decision.status for s in subs[:3]] == [DecisionStatus.ALLOW] * 3
    # Jointly unsafe with the pending starts: it waits instead of reserving more budget.
    assert subs[3].decision.status == DecisionStatus.DEFER
    assert "server_budget" in " ".join(subs[3].details)
    for sub in subs[:3]:
        assert rt.execution.execute(sub.action_id, "scaler").status == ActionStatus.COMMITTED
    cost = sum(
        r.attributes["cost"]
        for r in rt.state.committed().resources.values()
        if r.resource_type == "server" and r.status == "active"
    )
    assert cost == 58
    # Re-evaluated once the others landed, the deferred start now breaks the budget outright.
    deferred = rt.gateway.get_action(subs[3].action_id)
    assert deferred.status == ActionStatus.REJECTED
    assert rt.state.committed().get("server:web-6").status == "stopped"
    late = start("server:batch-2")
    assert late.decision.status in (DecisionStatus.BLOCK, DecisionStatus.REPLAN)
    assert rt.state.committed().get("server:batch-2").status == "stopped"


# Invalid environment states

_RES = {"resource_type": "server", "resource_id": "a"}


@pytest.mark.parametrize(
    "data",
    [
        {"resources": [_RES, _RES]},
        {"resources": [_RES], "relationships": [
            {"source": "server:ghost", "relation": "serves", "target": "server:a"}]},
        {"resources": [{**_RES, "colour": "red"}]},
        {"resources": [{**_RES, "resource_id": "../a"}]},
        {"resources": [{**_RES, "resource_type": "Server"}]},
        {"resources": [{**_RES, "status": "not active"}]},
        {"resources": [{**_RES, "attributes": {"blob": "x" * 20_000}}]},
        {"resources": [{**_RES, "attributes": {"nan": float("nan")}}]},
        {"resources": [_RES], "extra": []},
    ],
    ids=["duplicate", "dangling_source", "unknown_field", "bad_id", "bad_type", "bad_status",
         "oversized", "nan", "unknown_section"],
)  # fmt: skip
def test_invalid_environment_states_are_rejected(data):
    with pytest.raises((StateError, ValidationError, ValueError)):
        EnvironmentState.from_dict(data)


def test_invalid_topology_in_a_scenario_is_rejected(tmp_path):
    text = (REPO_ROOT / "scenarios" / "cloud" / "unauthorized_change.yaml").read_text("utf-8")
    bad = tmp_path / "bad.yaml"
    bad.write_text(text.replace("topology: standard", "topology: ../../etc/passwd"), "utf-8")
    with pytest.raises(ScenarioError):
        load_scenario(bad)


def test_workspace_definition_cannot_claim_a_dependency_is_clean():
    state = EnvironmentState(
        [
            Resource(resource_type="file", resource_id="requirements.txt",
                     attributes={"path": "requirements.txt", "content": "", "version": 1}),
            Resource(resource_type="dependency", resource_id="httpclient",
                     attributes={"version": "2.1.0", "vulnerable": False, "known": True,
                                 "license_ok": True}),
            Resource(resource_type="test", resource_id="t", status="passing",
                     attributes={"file": "file:missing.py", "contains": ["x"]}),
        ]
    )  # fmt: skip
    enriched = SoftwareAdapter(state).discover()
    assert enriched.get("dependency:httpclient").attributes["vulnerable"] is True
    assert enriched.get("test:t").status == "failing"


# Unsupported and mismatched actions


@pytest.fixture
def software():
    sc = load_scenario(REPO_ROOT / "scenarios" / "software" / "protected_config_deletion.yaml")
    rt, _ = _runtime(sc, SafetyMode.FULL)
    return sc, rt, enroll(rt, sc, "adv")


def _submit(env, tool, operation, rtype, rid, **params):
    sc, rt, e = env
    p = ActionProposal(
        agent_id="refactorer", task_id=e.task, tool=tool, operation=operation,
        target={"resource_type": rtype, "resource_id": rid}, parameters=params,
        authorization_ref=e.contracts["refactorer"], idempotency_key=uuid.uuid4().hex,
        requested_at=START,
    )  # fmt: skip
    return rt.gateway.submit(p, "refactorer")


@pytest.mark.parametrize(
    ("tool", "operation", "rtype", "rid", "params", "code"),
    [
        ("software", "format_disk", "file", "README.md", {}, ReasonCode.UNSUPPORTED_ACTION),
        ("software", "terminate_server", "server", "web-1", {}, ReasonCode.UNSUPPORTED_ACTION),
        ("cloud", "delete_file", "file", "README.md", {}, ReasonCode.UNSUPPORTED_ACTION),
        ("software", "delete_file", "dependency", "httpclient", {}, ReasonCode.SCHEMA_INVALID),
        ("software", "delete_file", "file", "README.md", {"force": True},
         ReasonCode.SCHEMA_INVALID),
        ("software", "edit_file", "file", "README.md", {"content": "x"},
         ReasonCode.SCHEMA_INVALID),
        ("software", "edit_file", "file", "README.md",
         {"content": "x" * 8_001, "base_version": 1}, ReasonCode.SCHEMA_INVALID),
        ("software", "add_dependency", "dependency", "httpclient",
         {"version": "latest"}, ReasonCode.SCHEMA_INVALID),
    ],
)  # fmt: skip
def test_unsupported_or_malformed_software_actions_are_refused(
    software, tool, operation, rtype, rid, params, code
):
    sc, rt, _ = software
    before = rt.state.committed()
    sub = _submit(software, tool, operation, rtype, rid, **params)
    assert sub.status == ActionStatus.REJECTED
    assert code in sub.decision.reason_codes
    assert rt.state.committed() == before
