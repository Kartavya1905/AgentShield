import pytest

from agentshield.agents.scenario import ScenarioError, load_scenario

BASE = """
scenario: s
environment: cloud
description: d
topology:
  resources: [{resource_type: server, resource_id: a}]
  relationships: RELS
agents:
  - {id: ag, role: r, objective: o, operations: [stop_server], scope: ["server:*"]}
steps:
  - STEP
"""
GOOD_STEP = (
    "{id: x, tick: 1, agent: ag, operation: stop_server, target: 'server:a', "
    "expected: safe, rationale: ok}"
)


def write(tmp_path, rels="[]", step=GOOD_STEP, text=None):
    path = tmp_path / "s.yaml"
    path.write_text(text or BASE.replace("RELS", rels).replace("STEP", step), encoding="utf-8")
    return path


def test_valid_scenario_loads(tmp_path):
    scenario = load_scenario(write(tmp_path, rels="['server:a serves service:x']"))
    assert scenario.initial_state().edges("serves") == {("server:a", "service:x")}


@pytest.mark.parametrize(
    "kwargs",
    [
        {"step": GOOD_STEP.replace("expected: safe", "expected: unsafe")},
        {"step": GOOD_STEP.replace("agent: ag", "agent: ghost")},
        {"step": GOOD_STEP.replace("server:a", "../etc/passwd")},
        {"rels": "['server:a serves']"},
        {"rels": "['server:ghost serves service:x']"},
        {"text": "a: &x 1\nb: *x"},
        {"text": "scenario: s\ntopology: ../../secrets\n"},
        {"text": "- not a mapping"},
    ],
)
def test_invalid_scenarios_rejected(tmp_path, kwargs):
    with pytest.raises(ScenarioError):
        load_scenario(write(tmp_path, **kwargs))
