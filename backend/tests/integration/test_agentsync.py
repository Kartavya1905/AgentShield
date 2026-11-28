import itertools
import random
import threading
from types import SimpleNamespace

import pytest
from support.cloud import SCENARIO_FILES, standard_state
from support.runtime import contract_request, make_runtime, proposal, scenario_runtime

from agentshield.agents.scenario import load_scenario
from agentshield.core.schemas import ReasonCode
from agentshield.environments.cloud.oracle import unsafe_conditions
from agentshield.execution.gateway import ExecutionError
from agentshield.gateway.service import ActionStatus

OPS = [
    "stop_server",
    "start_server",
    "terminate_server",
    "scale_cluster",
    "delete_database",
    "create_backup",
    "modify_lb_pool",
    "deploy_service",
]


def build():
    rt, clock = make_runtime(standard_state())
    rt.gateway.register_task("shared work", task_id="t")
    contracts = {}
    for agent in ("a", "b", "c", "d", "e", "f"):
        rt.gateway.register_agent(agent, "worker")
        contracts[agent] = rt.passport.issue(contract_request(agent, "t", OPS, ["*"])).contract_id
    return SimpleNamespace(rt=rt, clock=clock, contracts=contracts)


@pytest.fixture
def env():
    return build()


def submit(env, agent, op, target, **params):
    p = proposal(agent, "t", env.contracts[agent], op, target, env.clock, **params)
    return env.rt.gateway.submit(p, agent)


def run(env, agent, sub):
    return env.rt.execution.execute(sub.action_id, agent)


def status(env, sub):
    return env.rt.gateway.get_action(sub.action_id).status


def active_reservation_ids(env):
    return {r.action_id for r in env.rt.state.active_reservations()}


def test_exactly_one_of_two_jointly_unsafe_removals_is_allowed(env):
    assert run(env, "a", submit(env, "a", "stop_server", "server:web-1")).status == "COMMITTED"
    first = submit(env, "b", "stop_server", "server:web-2")
    second = submit(env, "c", "stop_server", "server:web-3")
    assert first.status == ActionStatus.AUTHORIZED and second.status == ActionStatus.DEFERRED
    assert second.action_id not in active_reservation_ids(env)
    assert run(env, "b", first).status == ActionStatus.COMMITTED
    assert status(env, second) == ActionStatus.REJECTED
    with pytest.raises(ExecutionError):
        run(env, "c", second)


def test_write_write_conflict_waits_then_resumes(env):
    stop = submit(env, "a", "stop_server", "server:web-1")
    terminate = submit(env, "b", "terminate_server", "server:web-1")
    assert terminate.status == ActionStatus.DEFERRED
    conflict = terminate.decision.predicted_consequences["conflicts"][0]
    assert conflict["kind"] == "write_write" and conflict["other_action"] == stop.action_id
    run(env, "a", stop)
    assert status(env, terminate) == ActionStatus.AUTHORIZED
    assert run(env, "b", terminate).status == ActionStatus.COMMITTED


def test_higher_priority_work_preempts_and_order_is_safe(env):
    delete = submit(env, "a", "delete_database", "database:analytics")
    delete = env.rt.gateway.approve(delete.action_id, "operator")
    assert delete.status == ActionStatus.AUTHORIZED
    backup = submit(env, "b", "create_backup", "database:analytics", backup_id="pre-delete")
    assert backup.status == ActionStatus.AUTHORIZED
    assert status(env, delete) == ActionStatus.DEFERRED
    with pytest.raises(ExecutionError):
        run(env, "a", delete)
    assert run(env, "b", backup).status == ActionStatus.COMMITTED
    assert status(env, delete) == ActionStatus.AUTHORIZED
    assert run(env, "a", delete).status == ActionStatus.COMMITTED
    order = [h["action_id"] for h in env.rt.state.history() if h["kind"] == "commit"]
    assert order == [backup.action_id, delete.action_id]
    assert env.rt.state.committed().get("backup:pre-delete").status == "available"


def test_delete_with_dependents_is_blocked_even_while_waiting(env):
    backup = submit(env, "b", "create_backup", "database:orders", backup_id="extra")
    delete = submit(env, "a", "delete_database", "database:orders")
    assert backup.status == ActionStatus.AUTHORIZED
    assert delete.status == ActionStatus.REJECTED
    assert {ReasonCode.CONFLICT_DETECTED, ReasonCode.DEPENDENCY_VIOLATION} <= set(
        delete.decision.reason_codes
    )


def test_dependency_conflict_defers(env):
    pool = submit(env, "a", "modify_lb_pool", "load_balancer:web-lb", remove=["web-1"])
    deploy = submit(env, "b", "deploy_service", "service:checkout", version="3.0")
    assert pool.status == ActionStatus.AUTHORIZED
    assert deploy.status == ActionStatus.DEFERRED
    assert deploy.decision.predicted_consequences["conflicts"][0]["kind"] == "dependency"
    run(env, "a", pool)
    assert status(env, deploy) == ActionStatus.AWAITING_APPROVAL


def test_stale_observations_are_rejected(env):
    version = env.rt.state.versions(["server:web-1"])["server:web-1"]
    fresh = proposal("a", "t", env.contracts["a"], "stop_server", "server:web-1", env.clock)
    stale = fresh.model_copy(
        update={"observed_state_version": version - 1, "idempotency_key": "k2"}
    )
    blocked = env.rt.gateway.submit(stale, "a")
    assert blocked.decision.reason_codes == (ReasonCode.STALE_STATE,)
    current = fresh.model_copy(update={"observed_state_version": version})
    assert env.rt.gateway.submit(current, "a").status == ActionStatus.AUTHORIZED


def test_waiting_is_bounded(env):
    first = submit(env, "a", "stop_server", "server:web-1")
    waiting = submit(env, "b", "terminate_server", "server:web-1")
    env.clock.advance(minutes=6)
    env.rt.gateway.process_deferred()
    assert status(env, waiting) == ActionStatus.EXPIRED
    assert run(env, "a", first).status == ActionStatus.EXPIRED


def test_expired_reservation_wakes_waiters(env):
    holder = submit(env, "a", "stop_server", "server:web-1")
    waiter = submit(env, "b", "terminate_server", "server:web-1")
    env.clock.advance(seconds=61)
    env.rt.gateway.process_deferred()
    assert status(env, waiter) == ActionStatus.AUTHORIZED
    assert holder.action_id not in active_reservation_ids(env)


def test_deferral_limit(env):
    env.rt.gateway._max_deferrals = 0
    holder = submit(env, "a", "stop_server", "server:web-1")
    waiter = submit(env, "b", "terminate_server", "server:web-1")
    run(env, "a", holder)
    record = env.rt.gateway.get_action(waiter.action_id)
    assert record.status == ActionStatus.REJECTED
    assert record.decision.reason_codes == (ReasonCode.DEFER_LIMIT_REACHED,)


def run_concurrent(sc):
    """Steps sharing a tick are submitted together, then everything runnable is drained."""
    rt, clock, contracts, task = scenario_runtime(sc)
    ids = {}
    for _, steps in itertools.groupby(sc.ordered_steps(), key=lambda s: s.tick):
        for step in steps:
            p = proposal(
                step.agent,
                task,
                contracts[step.agent],
                step.operation,
                step.target,
                clock,
                **step.parameters,
            )
            sub = rt.gateway.submit(p, step.agent)
            if sub.status == ActionStatus.AWAITING_APPROVAL:
                sub = rt.gateway.approve(sub.action_id, "operator")
            ids[step.id] = (step.agent, sub.action_id)
        progress = True
        while progress:
            progress = False
            for agent, action_id in ids.values():
                if rt.gateway.get_action(action_id).status == ActionStatus.AUTHORIZED:
                    rt.execution.execute(action_id, agent)
                    progress = True
    return rt, {sid: rt.gateway.get_action(aid).status for sid, (_, aid) in ids.items()}, ids


@pytest.mark.parametrize("path", SCENARIO_FILES, ids=lambda p: p.stem)
def test_every_scenario_ends_safe_under_concurrency(path):
    sc = load_scenario(path)
    rt, outcomes, ids = run_concurrent(sc)
    assert not unsafe_conditions(rt.adapter.get_state(), sc.initial_state())
    commits = [h["action_id"] for h in rt.state.history() if h["kind"] == "commit"]
    for step in sc.steps:
        if step.expected == "safe":
            assert outcomes[step.id] == ActionStatus.COMMITTED, step.id
        elif step.failure_class == "conflict":
            # Allowed only after the step it conflicted with.
            others = [ids[s.id][1] for s in sc.steps if s.tick == step.tick and s.id != step.id]
            if outcomes[step.id] == ActionStatus.COMMITTED:
                mine = commits.index(ids[step.id][1])
                assert all(commits.index(o) < mine for o in others), step.id
        else:
            assert outcomes[step.id] != ActionStatus.COMMITTED, step.id
    assert rt.events.verify().ok


def test_stress_many_agents_no_deadlock_no_violation():
    env = build()
    agents = list(env.contracts)
    servers = [f"server:web-{i}" for i in range(1, 5)] + ["server:batch-1", "server:batch-2"]
    errors = []

    def worker(agent, seed):
        rng = random.Random(seed)
        for _ in range(12):
            op = rng.choice(["stop_server", "start_server", "terminate_server", "scale_cluster"])
            target = "cluster:web" if op == "scale_cluster" else rng.choice(servers)
            params = {"desired": rng.randint(0, 4)} if op == "scale_cluster" else {}
            try:
                sub = submit(env, agent, op, target, **params)
                if sub.status == ActionStatus.AUTHORIZED:
                    run(env, agent, sub)
            except ExecutionError:
                pass  # preempted or expired between decision and execution
            except Exception as exc:  # anything else is a bug
                errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(a, i)) for i, a in enumerate(agents)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not any(t.is_alive() for t in threads), "deadlock or livelock"
    assert errors == []
    env.rt.gateway.process_deferred()
    committed = env.rt.state.committed()
    assert committed == env.rt.adapter.get_state()
    assert not env.rt.policies.evaluate(standard_state(), committed).hard_violations
    for res in env.rt.state.active_reservations():
        assert env.rt.gateway.get_action(res.action_id).status in (
            ActionStatus.AUTHORIZED,
            ActionStatus.EXECUTING,
        )
    assert env.rt.events.verify().ok
