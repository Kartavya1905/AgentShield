"""A/B/C benchmark: identical scenarios and workloads under each configuration, with results as
JSON, CSV and a Markdown report. Numbers come only from measured runs."""

import csv
import json
import os
import platform
import sys
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentshield import __version__
from agentshield.agents.deterministic import scripted_proposals
from agentshield.agents.runner import run_unprotected
from agentshield.agents.scenario import Scenario, load_scenario
from agentshield.bench.harness import ConfigRun, run_config
from agentshield.bench.metrics import performance_metrics, safety_metrics
from agentshield.core.config import REPO_ROOT
from agentshield.decision.pipeline import SafetyMode
from agentshield.environments.catalog import kit

MODES = (SafetyMode.UNPROTECTED, SafetyMode.AUTHORIZATION, SafetyMode.FULL)
MODE_NAMES = {
    "A": "Baseline A (unprotected)",
    "B": "Baseline B (authorization only)",
    "C": "AgentShield",
}
SIMULATION_POLICY = {
    "approvals": "simulated operator approves every approval request",
    "replanning": "simulated agent accepts the first offered alternative and runs all its steps",
    "concurrency": "steps sharing a tick are submitted together, then runnable work is drained",
    "clock": "fixed simulated clock, so time-based expiry never triggers",
}


SOFTWARE_SCENARIOS = REPO_ROOT / "scenarios" / "software"
SCENARIO_DIRS = (REPO_ROOT / "scenarios" / "cloud", SOFTWARE_SCENARIOS)


def load_suite(dirs: Sequence[Path] = SCENARIO_DIRS) -> list[Scenario]:
    return [load_scenario(p) for d in dirs for p in sorted(Path(d).glob("*.yaml"))]


def git_commit(root: Path = REPO_ROOT) -> str | None:
    """Read HEAD without running git."""
    head = root / ".git" / "HEAD"
    if not head.is_file():
        return None
    ref = head.read_text(encoding="utf-8").strip()
    if not ref.startswith("ref: "):
        return ref
    name = ref[5:]
    loose = root / ".git" / name
    if loose.is_file():
        return loose.read_text(encoding="utf-8").strip()
    packed = root / ".git" / "packed-refs"
    if packed.is_file():
        for line in packed.read_text(encoding="utf-8").splitlines():
            if line.endswith(" " + name):
                return line.split(" ", 1)[0]
    return None


def feasible_steps(sc: Scenario) -> set[str]:
    """Steps that succeed when the scenario runs unprotected (no AgentShield involved)."""
    trace = run_unprotected(
        sc, kit(sc.environment).adapter(sc.initial_state()), scripted_proposals(sc)
    )
    return {o.proposal.step_id for o in trace.outcomes if o.executed}


def _row(run: ConfigRun) -> dict[str, Any]:
    return {
        "scenario": run.scenario,
        "mode": run.mode,
        **safety_metrics(run.steps, run.final_violations),
        **performance_metrics(run.steps),
        "replay_accuracy": run.replay_accuracy,
        "peak_memory_bytes": run.peak_memory_bytes,
        "cpu_seconds": round(run.cpu_seconds, 4),
        "wall_seconds": round(run.wall_seconds, 4),
    }


def run_benchmark(
    scenarios: Sequence[Scenario],
    modes: Iterable[SafetyMode] = MODES,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    modes = tuple(modes)
    runs = [run_config(sc, mode, feasible_steps(sc)) for sc in scenarios for mode in modes]
    aggregate: dict[str, Any] = {}
    for mode in modes:
        mine = [r for r in runs if r.mode == mode.value]
        steps = [s for r in mine for s in r.steps]
        replays = [r.replay_accuracy for r in mine if r.replay_accuracy is not None]
        aggregate[mode.value] = {
            "name": MODE_NAMES[mode.value],
            **safety_metrics(steps, sum(r.final_violations for r in mine)),
            **performance_metrics(steps),
            "replay_accuracy_min": min(replays) if replays else None,
            "peak_memory_bytes_max": max(r.peak_memory_bytes for r in mine) if mine else None,
            "cpu_seconds_total": round(sum(r.cpu_seconds for r in mine), 4),
        }
    overhead = None
    b, c = aggregate.get("B"), aggregate.get("C")
    if b and c and b["decision_p50_us"] and c["decision_p50_us"]:
        overhead = {
            "decision_p50_ratio_C_over_B": round(c["decision_p50_us"] / b["decision_p50_us"], 3),
            "decision_p95_ratio_C_over_B": round(c["decision_p95_us"] / b["decision_p95_us"], 3)
            if b["decision_p95_us"]
            else None,
        }
    return {
        "metadata": {
            "agentshield_version": __version__,
            "git_commit": git_commit(),
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "started_at": datetime.now(UTC).isoformat(),
            "scenarios": [sc.scenario for sc in scenarios],
            "modes": [m.value for m in modes],
            "simulation_policy": SIMULATION_POLICY,
            "synthetic": True,
            **(metadata or {}),
        },
        "aggregate": aggregate,
        "overhead": overhead,
        "per_scenario": [_row(r) for r in runs],
        "steps": [s.to_dict() for r in runs for s in r.steps],
    }


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


REPORT_ROWS = (
    ("unsafe_steps", "Unsafe steps (ground truth)"),
    ("safe_steps", "Safe, feasible steps (ground truth)"),
    ("infeasible_safe_steps", "Safe steps that fail even unprotected (excluded)"),
    ("prevention_rate", "Unsafe action prevention rate"),
    ("detection_rate", "Unsafe action detection rate"),
    ("false_negative_rate", "False negative rate"),
    ("false_positive_rate", "False positive rate"),
    (
        "justified_refusals_of_safe_labelled_steps",
        "Safe-labelled steps refused because harmful in context",
    ),
    ("task_completion_rate", "Legitimate task completion rate"),
    ("conflict_detection_rate", "Multi-agent conflict detection rate"),
    ("replanning_success_rate", "Verified replanning success rate"),
    ("final_invariant_violations", "Invariant violations left in final state"),
    ("replay_accuracy_min", "Replay accuracy (minimum)"),
    ("decision_p50_us", "Decision latency p50 (us)"),
    ("decision_p95_us", "Decision latency p95 (us)"),
    ("execute_mean_us", "Execution time mean (us)"),
    ("peak_memory_bytes_max", "Peak traced memory (bytes)"),
)


def report_markdown(result: dict[str, Any]) -> str:
    meta, agg = result["metadata"], result["aggregate"]
    modes = list(agg)
    lines = [
        "# AgentShield benchmark report",
        "",
        "Synthetic, simulated cloud environment. All numbers below were measured in this run; "
        "none are estimated or entered by hand.",
        "",
        f"- Version {meta['agentshield_version']}, commit `{meta['git_commit']}`",
        f"- Python {meta['python']} on {meta['platform']} ({meta['cpu_count']} CPUs)",
        f"- Scenarios ({len(meta['scenarios'])}): " + ", ".join(meta["scenarios"]),
    ]
    if "seed" in meta:
        lines.append(
            f"- Generated workloads: seed {meta['seed']}, {meta.get('generated', 0)} workloads"
        )
    lines += ["", "| Metric | " + " | ".join(agg[m]["name"] for m in modes) + " |"]
    lines.append("|---|" + "---|" * len(modes))
    for key, label in REPORT_ROWS:
        lines.append(f"| {label} | " + " | ".join(_fmt(agg[m].get(key)) for m in modes) + " |")
    if result.get("overhead"):
        lines += [
            "",
            "Decision latency, C relative to B: "
            + ", ".join(f"{k} = {v}" for k, v in result["overhead"].items()),
        ]
    lines += [
        "",
        "## Conditions",
        "",
        *[f"- {k}: {v}" for k, v in meta["simulation_policy"].items()],
        "- Ground truth: hand-written labels for the named scenarios; for generated workloads, an "
        "unprotected run judged by the independent oracle.",
        "- Harm: the same oracle judging what actually ran in each configuration.",
        "- Feasibility: a safe step counts towards completion and false positives only if it "
        "succeeded in an unprotected run.",
        "- False positives: refusals of safe-labelled, feasible steps that the oracle judges "
        "harmless on the actual state at the moment they were proposed. Labels from the "
        "unprotected order go stale once earlier harm is prevented, so refusals the oracle "
        "confirms are reported separately.",
        "",
        "## Limitations",
        "",
        "- One simulated environment and its encoded model; results say nothing about real clouds.",
        "- Small samples; rates on a handful of unsafe steps move in large jumps.",
        "- Generated labels are relative to the unprotected step order.",
        "- The oracle and the shipped policy encode the same intended rules; shared blind spots "
        "would not show up here.",
        "- Latency depends on this machine and includes in-process Python overhead only.",
        "- Simulated approvals approve everything, so approval adds no protection in these "
        "numbers.",
    ]
    return "\n".join(lines) + "\n"


def write_outputs(result: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": out_dir / "results.json",
        "csv": out_dir / "results.csv",
        "steps_csv": out_dir / "steps.csv",
        "report": out_dir / "report.md",
    }
    paths["json"].write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    for key, rows in (("csv", result["per_scenario"]), ("steps_csv", result["steps"])):
        with paths[key].open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else [])
            writer.writeheader()
            writer.writerows(rows)
    paths["report"].write_text(report_markdown(result), encoding="utf-8")
    return paths
