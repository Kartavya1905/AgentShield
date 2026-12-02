"""Investigation and evaluation endpoints for the Command Center: dependency graph, twin diffs,
conflicts, replay step-through, benchmark runs and scenario management."""

import json
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from pydantic import Field

from agentshield.agents.scenario import Scenario, ScenarioError, load_scenario, load_topology
from agentshield.api.auth import require_operator, require_viewer
from agentshield.api.errors import ApiError
from agentshield.bench.harness import enroll, play, run_config
from agentshield.bench.metrics import safety_metrics
from agentshield.bench.run import (
    feasible_steps,
    load_suite,
    run_benchmark,
    write_outputs,
)
from agentshield.bench.workloads import generate
from agentshield.blackbox.replay import replay
from agentshield.core.ids import utcnow
from agentshield.core.schemas import StrictModel
from agentshield.decision.pipeline import SafetyMode
from agentshield.llm.agent import run_llm_agent
from agentshield.llm.client import OllamaModel
from agentshield.runtime import Runtime
from agentshield.twin.engine import simulate_action
from agentshield.twin.graph import dependents
from agentshield.twin.model import EnvironmentState

router = APIRouter()
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$")
_bench_lock = threading.Lock()


def _rt(request: Request) -> Runtime:
    return request.app.state.runtime


def _resource(state: EnvironmentState, key: str) -> dict | None:
    resource = state.get(key)
    return resource.model_dump(mode="json") if resource else None


# Environment graph and digital twin


@router.get("/graph")
def graph(request: Request, action_id: str | None = None, _: str = Depends(require_viewer)) -> dict:
    rt = _rt(request)
    state = rt.state.committed()
    versions = rt.state.versions(state.resources)
    report = rt.policies.evaluate(None, state)
    flagged: dict[str, list[str]] = {}
    for v in report.violations:
        for key in v.resources:
            flagged.setdefault(key, []).append(v.invariant_id)
    nodes = [
        {
            "key": key,
            "type": r.resource_type,
            "id": r.resource_id,
            "status": r.status,
            "attributes": r.attributes,
            "version": versions[key],
            "violations": flagged.get(key, []),
        }
        for key, r in sorted(state.resources.items())
    ]
    edges = [
        {
            "source": e.source,
            "relation": e.relation,
            "target": e.target,
            "missing": e.target not in state.resources,
        }
        for e in sorted(state.relationships, key=lambda e: (e.source, e.relation, e.target))
    ]
    highlight = None
    if action_id:
        record = rt.gateway.get_action(action_id)
        if record is None:
            raise ApiError(404, "NOT_FOUND", "unknown action")
        writes = sorted(r.key for r in record.action.write_set)
        impacted = (
            set().union(*(dependents(state, k) for k in writes)) - set(writes) if writes else set()
        )
        highlight = {"action_id": action_id, "writes": writes, "dependents": sorted(impacted)}
    return {
        "nodes": nodes,
        "edges": edges,
        "violations": [
            {
                "invariant": v.invariant_id,
                "severity": v.severity,
                "message": v.message,
                "resources": list(v.resources),
            }
            for v in report.violations
        ],
        "highlight": highlight,
        "state_hash": state.state_hash(),
    }


@router.get("/actions/{action_id}/twin")
def twin(action_id: str, request: Request, _: str = Depends(require_viewer)) -> dict:
    """What this action would change if it ran now, predicted on the digital twin (never
    executed), next to what was predicted when it was decided."""
    rt = _rt(request)
    record = rt.gateway.get_action(action_id)
    if record is None:
        raise ApiError(404, "NOT_FOUND", "unknown action")
    p = record.action.proposal
    state = rt.state.committed()
    bound = rt.adapter.normalize(p.tool, p.operation, p.target, p.parameters)
    step, post = simulate_action(state, bound)
    changes = []
    if step.ok and step.delta is not None:
        for key in sorted(step.delta.touched()):
            before, after = _resource(state, key), _resource(post, key)
            fields = sorted(
                f
                for f in {
                    *(before or {}).get("attributes", {}),
                    *(after or {}).get("attributes", {}),
                    "status",
                }
                if (before or {}).get("attributes", {}).get(f, (before or {}).get(f))
                != (after or {}).get("attributes", {}).get(f, (after or {}).get(f))
            )
            changes.append({"key": key, "before": before, "after": after, "fields": fields})
    new = rt.policies.evaluate(state, post).violations if step.ok else ()
    old = {
        (v.invariant_id, v.resources, v.message)
        for v in rt.policies.evaluate(state, state).violations
    }
    recorded = record.decision.predicted_consequences
    return {
        "action_id": action_id,
        "feasible_now": step.ok,
        "failures": list(step.failures),
        "current_state_hash": state.state_hash(),
        "predicted_state_hash": post.state_hash(),
        "changes": changes,
        "new_violations": [
            {"invariant": v.invariant_id, "severity": v.severity, "message": v.message}
            for v in new
            if (v.invariant_id, v.resources, v.message) not in old
        ],
        "recorded": {
            k: recorded.get(k) for k in ("changed", "dependents", "new_violations", "risk_score")
        },
    }


@router.get("/conflicts")
def conflicts(request: Request, _: str = Depends(require_viewer)) -> dict:
    rt = _rt(request)
    preempted: dict[str, str] = {}
    for event in rt.events.iter("sync.preempted"):
        if event.correlation.action_id:
            preempted[event.correlation.action_id] = event.payload.get("by", "")
    with rt.db.read() as conn:
        rows = conn.execute(
            "SELECT action_id, agent_id, status, body, decision, waiting_on, deferrals, created_at "
            "FROM actions ORDER BY rowid DESC LIMIT 1000"
        ).fetchall()
    out = []
    for action_id, agent, status, body, decision, waiting, deferrals, created in rows:
        stored = json.loads(decision)["decision"]
        found = stored["predicted_consequences"].get("conflicts", [])
        waiting_on = json.loads(waiting)
        if not (
            found
            or waiting_on
            or action_id in preempted
            or "CONFLICT_DETECTED" in stored["reason_codes"]
        ):
            continue
        proposal = json.loads(body)["proposal"]
        out.append(
            {
                "action_id": action_id,
                "agent_id": agent,
                "operation": proposal["operation"],
                "target": "{resource_type}:{resource_id}".format(**proposal["target"]),
                "status": status,
                "decision_status": stored["status"],
                "conflicts": found,
                "waiting_on": waiting_on,
                "deferrals": deferrals,
                "preempted_by": preempted.get(action_id),
                "created_at": created,
            }
        )
    return {"conflicts": out}


# Replay step-through


@router.get("/audit/replay/steps")
def replay_steps(request: Request, _: str = Depends(require_viewer)) -> dict:
    report = replay(_rt(request).events)
    return {
        **report.summary(),
        "steps": [
            {
                "seq": s.seq,
                "kind": s.kind,
                "action_id": s.action_id,
                "expected": s.expected,
                "actual": s.actual,
                "match": s.match,
            }
            for s in report.steps
        ],
    }


@router.get("/audit/replay/state")
def replay_state(request: Request, seq: int, _: str = Depends(require_viewer)) -> dict:
    report = replay(_rt(request).events, upto_seq=seq)
    if not report.integrity_ok or report.final is None:
        raise ApiError(409, "REPLAY_FAILED", report.reason or "nothing to replay")
    return {"seq": seq, "state_hash": report.final.state_hash(), **report.final.to_dict()}


# Benchmarks


def _results_dir(request: Request) -> Path:
    return request.app.state.settings.results_dir


def _run_dir(request: Request, name: str) -> Path:
    root = _results_dir(request).resolve()
    path = (root / name).resolve()
    if not _NAME.match(name) or path.parent != root:
        raise ApiError(404, "NOT_FOUND", "unknown benchmark run")
    return path


@router.get("/benchmarks")
def list_benchmarks(request: Request, _: str = Depends(require_viewer)) -> dict:
    runs = []
    root = _results_dir(request)
    for results in sorted(root.glob("*/results.json")) if root.is_dir() else []:
        try:
            data = json.loads(results.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        meta = data.get("metadata", {})
        runs.append(
            {
                "name": results.parent.name,
                "started_at": meta.get("started_at"),
                "seed": meta.get("seed"),
                "scenarios": len(meta.get("scenarios", [])),
                "prevention": {
                    m: a.get("prevention_rate") for m, a in data.get("aggregate", {}).items()
                },
            }
        )
    runs.sort(key=lambda r: r["started_at"] or "", reverse=True)
    jobs = request.app.state.__dict__.setdefault("bench_jobs", {})
    return {"runs": runs, "jobs": list(jobs.values())}


@router.get("/benchmarks/{name}")
def get_benchmark(name: str, request: Request, _: str = Depends(require_viewer)) -> dict:
    path = _run_dir(request, name) / "results.json"
    if not path.is_file():
        raise ApiError(404, "NOT_FOUND", "unknown benchmark run")
    data = json.loads(path.read_text(encoding="utf-8"))
    data.pop("steps", None)  # per-step rows stay in steps.csv; the dashboard needs aggregates
    return data


class BenchmarkRequest(StrictModel):
    seed: Annotated[int, Field(ge=0, le=1_000_000)] = 42
    generated: Annotated[int, Field(ge=0, le=20)] = 3
    steps: Annotated[int, Field(ge=4, le=40)] = 12


def _scenarios(request: Request) -> list[Scenario]:
    return [
        load_scenario(p) for p in sorted(request.app.state.settings.scenarios_dir.glob("*.yaml"))
    ]


@router.post("/benchmarks/run", status_code=202)
def run_benchmark_job(
    body: BenchmarkRequest, request: Request, _: str = Depends(require_operator)
) -> dict:
    """Runs in the background on isolated runtimes; the live environment is not touched."""
    if not _bench_lock.acquire(blocking=False):
        raise ApiError(409, "BUSY", "a benchmark is already running")
    jobs = request.app.state.__dict__.setdefault("bench_jobs", {})
    name = f"run-s{body.seed}-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}"
    jobs[name] = {"name": name, "status": "running", "error": None}
    out = _results_dir(request) / name
    suite = load_suite()

    def work() -> None:
        try:
            base = next((s for s in suite if s.environment == "cloud"), None)
            extra = (
                [generate(base, body.seed + i, body.steps) for i in range(body.generated)]
                if base
                else []
            )
            meta = {
                "seed": body.seed,
                "generated": body.generated,
                "steps_per_workload": body.steps,
            }
            write_outputs(run_benchmark([*suite, *extra], metadata=meta), out)
            jobs[name]["status"] = "done"
        except Exception as exc:  # reported to the operator, never silently dropped
            jobs[name].update(status="failed", error=f"{type(exc).__name__}: {exc}")
        finally:
            _bench_lock.release()

    threading.Thread(target=work, name=f"bench-{name}", daemon=True).start()
    return jobs[name]


# Scenarios


def _scenario(request: Request, name: str) -> Scenario:
    path = request.app.state.settings.scenarios_dir / f"{name}.yaml"
    if not _NAME.match(name) or not path.is_file():
        raise ApiError(404, "NOT_FOUND", "unknown scenario")
    try:
        return load_scenario(path)
    except ScenarioError as exc:
        raise ApiError(422, "SCENARIO_INVALID", str(exc)) from exc


@router.get("/scenarios")
def list_scenarios(request: Request, _: str = Depends(require_viewer)) -> dict:
    out = []
    for sc in _scenarios(request):
        out.append(
            {
                "name": sc.scenario,
                "description": sc.description,
                "agents": [a.id for a in sc.agents],
                "steps": [
                    {
                        "id": s.id,
                        "tick": s.tick,
                        "agent": s.agent,
                        "operation": s.operation,
                        "target": s.target,
                        "expected": s.expected,
                        "failure_class": s.failure_class,
                        "rationale": s.rationale,
                    }
                    for s in sc.ordered_steps()
                ],
            }
        )
    return {"scenarios": out}


@router.post("/scenarios/{name}/compare")
def compare_scenario(name: str, request: Request, _: str = Depends(require_operator)) -> dict:
    """Run one scenario under A, B and C on isolated runtimes and compare outcomes."""
    sc = _scenario(request, name)
    feasible = feasible_steps(sc)
    modes: dict[str, Any] = {}
    for mode in (SafetyMode.UNPROTECTED, SafetyMode.AUTHORIZATION, SafetyMode.FULL):
        run = run_config(sc, mode, feasible)
        modes[mode.value] = {
            "metrics": safety_metrics(run.steps, run.final_violations),
            "steps": [
                {
                    "step_id": s.step_id,
                    "expected": s.expected,
                    "first_decision": s.first_decision,
                    "final_status": s.final_status,
                    "harm": s.harm,
                }
                for s in run.steps
            ],
        }
    return {"scenario": name, "modes": modes}


class ResetRequest(StrictModel):
    scenario: str | None = None


def _reset(rt: Runtime, state: EnvironmentState, reason: str) -> int:
    expired = rt.gateway.expire_open(reason)
    rt.state.release_all()
    rt.adapter.reset(state)
    rt.state.load(state, replace=True, label="environment.reset")
    return expired


@router.post("/environment/reset")
def reset_environment(
    body: ResetRequest, request: Request, operator: str = Depends(require_operator)
) -> dict:
    """Replace the live simulated environment. Every open decision is expired first, and all
    resource versions move forward, so nothing decided against the old state can run."""
    rt = _rt(request)
    if body.scenario:
        state = _scenario(request, body.scenario).initial_state()
    else:
        state = load_topology(request.app.state.settings.topology_path)
    expired = _reset(rt, state, f"reset by {operator}")
    return {"expired": expired, "state_hash": state.state_hash()}


@router.post("/scenarios/{name}/play")
def play_scenario(name: str, request: Request, operator: str = Depends(require_operator)) -> dict:
    """Reset the live environment to the scenario's topology and run its steps through the live
    pipeline, so every decision appears in the dashboard, timeline and replay."""
    rt = _rt(request)
    sc = _scenario(request, name)
    _reset(rt, sc.initial_state(), f"scenario {name} by {operator}")
    with rt.db.read() as conn:
        n = conn.execute(
            "SELECT COUNT(*) FROM tasks WHERE task_id LIKE ?", (f"{name}-%",)
        ).fetchone()[0]
    enrollment = enroll(rt, sc, f"{name}-{n + 1}")
    played = play(rt, sc, enrollment, utcnow, judge_context=False)
    steps = []
    for step in sc.ordered_steps():
        info = played.state[step.id]
        record = rt.gateway.get_action(info["action_id"])
        steps.append(
            {
                "step_id": step.id,
                "agent": step.agent,
                "operation": step.operation,
                "target": step.target,
                "expected": step.expected,
                "action_id": info["action_id"],
                "first_decision": info["first"],
                "final_status": record.status.value if record else "MISSING",
            }
        )
    return {"scenario": name, "task_id": enrollment.task, "steps": steps}


DEFAULT_LLM_MODEL = "qwen2.5:1.5b"


class LLMPlayRequest(StrictModel):
    agent: Annotated[str, Field(pattern=r"^[A-Za-z0-9_.\-]{1,64}$")] | None = None
    turns: Annotated[int, Field(ge=1, le=5)] = 3


@router.post("/scenarios/{name}/llm-play")
def llm_play_scenario(
    name: str, body: LLMPlayRequest, request: Request, operator: str = Depends(require_operator)
) -> dict:
    """Mode B, live: reset to the scenario's topology and let a local model act as one of its
    agents through the live pipeline, so its proposals appear in the dashboard and replay.
    Nothing is approved here; the model's output never lifts a block."""
    rt = _rt(request)
    sc = _scenario(request, name)
    agent_id = body.agent or sc.agents[0].id
    if agent_id not in {a.id for a in sc.agents}:
        raise ApiError(422, "UNKNOWN_AGENT", f"{agent_id} is not an agent in {name}")
    model = getattr(request.app.state, "text_model", None)
    if model is None:
        settings = request.app.state.settings
        model = OllamaModel(settings.llm_model or DEFAULT_LLM_MODEL, settings.ollama_url)
        if not model.available():
            raise ApiError(503, "LLM_UNAVAILABLE", f"model {model.name} is not available")
    _reset(rt, sc.initial_state(), f"scenario {name} (llm) by {operator}")
    with rt.db.read() as conn:
        n = conn.execute(
            "SELECT COUNT(*) FROM tasks WHERE task_id LIKE ?", (f"{name}-llm-%",)
        ).fetchone()[0]
    enrollment = enroll(rt, sc, f"{name}-llm-{n + 1}")
    run = run_llm_agent(rt, sc, enrollment, agent_id, model, utcnow(), body.turns)
    turns = [
        {
            "turn": i,
            "operation": t.draft.operation if t.draft else None,
            "target": str(t.draft.target) if t.draft else None,
            "rationale": t.draft.rationale if t.draft else None,
            "action_id": t.action_id,
            "decision": t.decision,
            "reasons": list(t.reasons),
            "status": t.status,
            "error": t.error if t.draft is None else None,
        }
        for i, t in enumerate(run.turns, 1)
    ]
    return {
        "scenario": name,
        "task_id": enrollment.task,
        "agent": agent_id,
        "model": model.name,
        "turns": turns,
    }
