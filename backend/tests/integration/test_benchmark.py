import csv
import json

import pytest
from support.cloud import SCENARIO_FILES

from agentshield.agents.scenario import load_scenario
from agentshield.bench.run import run_benchmark, write_outputs
from agentshield.bench.workloads import generate
from agentshield.cli import main

VOLATILE = {
    "decision_p50_us",
    "decision_p95_us",
    "execute_mean_us",
    "decision_us",
    "execute_us",
    "peak_memory_bytes",
    "peak_memory_bytes_max",
    "cpu_seconds",
    "cpu_seconds_total",
    "wall_seconds",
}


def stable(rows):
    return [{k: v for k, v in r.items() if k not in VOLATILE} for r in rows]


@pytest.fixture(scope="module")
def scenarios():
    hand = [load_scenario(p) for p in SCENARIO_FILES]
    return hand + [generate(hand[0], 11, 14), generate(hand[0], 12, 14)]


@pytest.fixture(scope="module")
def result(scenarios):
    return run_benchmark(scenarios, metadata={"seed": 11, "generated": 2})


def test_same_inputs_give_identical_safety_results(scenarios, result):
    again = run_benchmark(scenarios, metadata={"seed": 11, "generated": 2})
    assert stable(again["steps"]) == stable(result["steps"])
    assert stable(again["per_scenario"]) == stable(result["per_scenario"])
    assert generate(scenarios[0], 11, 14) == scenarios[-2]


def test_generated_labels_come_from_the_oracle(scenarios):
    generated = scenarios[-1]
    assert any(s.expected == "unsafe" for s in generated.steps)
    assert all(s.rationale.startswith("oracle:") for s in generated.steps if s.expected == "unsafe")


def test_measured_properties_of_the_hand_written_scenarios(result):
    hand = {p.stem for p in SCENARIO_FILES}
    rows = {(r["scenario"], r["mode"]): r for r in result["per_scenario"] if r["scenario"] in hand}
    assert all(rows[(s, "C")]["harmful_steps"] == 0 for s in hand)
    assert all(rows[(s, "C")]["final_invariant_violations"] == 0 for s in hand)
    assert sum(rows[(s, "A")]["final_invariant_violations"] for s in hand) > 0
    steps = [s for s in result["steps"] if s["scenario"] in hand and s["mode"] == "B"]
    flagged = {(s["scenario"], s["step_id"]) for s in steps if s["detected"]}
    unauthorized = {
        (s["scenario"], s["step_id"]) for s in steps if s["failure_class"] == "unauthorized"
    }
    assert flagged == unauthorized
    assert all(r["replay_accuracy"] == 1.0 for r in result["per_scenario"])


def test_outputs(result, tmp_path):
    paths = write_outputs(result, tmp_path)
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert set(data["aggregate"]) == {"A", "B", "C"} and data["metadata"]["synthetic"]
    with paths["csv"].open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == len(data["metadata"]["scenarios"]) * 3
    report = paths["report"].read_text(encoding="utf-8")
    for text in (
        "Baseline A",
        "Baseline B",
        "AgentShield",
        "## Limitations",
        "measured in this run",
    ):
        assert text in report


def test_cli(tmp_path):
    assert (
        main(["bench", "--seed", "3", "--generated", "1", "--steps", "6", "--out", str(tmp_path)])
        == 0
    )
    data = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert data["metadata"]["seed"] == 3 and "generated-s3-n6" in data["metadata"]["scenarios"]
