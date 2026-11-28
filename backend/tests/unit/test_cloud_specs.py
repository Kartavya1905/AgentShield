import pytest
from support.cloud import standard_state

from agentshield.environments.cloud.adapter import CloudAdapter
from agentshield.policy.registry import PolicyRegistry
from agentshield.twin.engine import simulate, simulate_action
from agentshield.twin.specs import EffectCompleteness, InvalidActionError

STATE = standard_state()
ADAPTER = CloudAdapter(STATE)


def act(op, key, **params):
    rtype, _, rid = key.partition(":")
    return ADAPTER.normalize("cloud", op, {"resource_type": rtype, "resource_id": rid}, params)


def run(*actions, state=STATE):
    return simulate(state, list(actions))


def test_default_policy_holds_on_standard_topology():
    reg = PolicyRegistry()
    reg.load(ADAPTER.default_policies()[0])
    report = reg.evaluate(None, STATE)
    assert report.violations == () and len(report.evaluated) == 7


def test_terminate_stop_start():
    result = run(act("terminate_server", "server:web-1"))
    assert result.ok and result.final.get("server:web-1") is None
    assert not run(act("terminate_server", "server:nope")).ok
    cycle = run(act("stop_server", "server:web-2"), act("start_server", "server:web-2"))
    assert cycle.ok and cycle.final == STATE


def test_scale_cluster():
    action = act("scale_cluster", "cluster:web", desired=2)
    assert action.write_set(STATE) == {"cluster:web", *(f"server:web-{i}" for i in range(1, 5))}
    final = run(action).final
    assert [final.get(f"server:web-{i}").status for i in range(1, 5)] == [
        "active",
        "active",
        "stopped",
        "stopped",
    ]
    assert final.get("cluster:web").attributes["desired"] == 2
    assert run(act("scale_cluster", "cluster:web", desired=4), state=final).final == STATE


def test_database_create_and_delete():
    assert run(act("delete_database", "database:analytics")).ok
    params = {"env": "dev", "cost": 5}
    assert run(act("create_database", "database:new", **params)).ok
    assert not run(act("create_database", "database:orders", **params)).ok


def test_backup_create_and_restore():
    backup = act("create_backup", "database:analytics", backup_id="snap-1")
    assert backup.write_set(STATE) == {"backup:snap-1"}
    assert "database:analytics" in backup.read_set(STATE)
    final = run(backup).final
    assert ("backup:snap-1", "database:analytics") in final.edges("backs_up")
    assert not run(backup, backup).ok
    assert not run(act("create_backup", "database:gone", backup_id="x")).ok
    stopped = STATE.apply(
        type(run(backup).steps[0].delta)(
            upserts=(STATE.get("database:orders").evolve(status="stopped"),)
        )
    )
    restored = run(act("restore_backup", "backup:orders-daily"), state=stopped)
    assert restored.ok and restored.final.get("database:orders").status == "active"


def test_detach_volume_and_lb_pool():
    final = run(act("detach_volume", "volume:scratch-1")).final
    assert final.get("volume:scratch-1").status == "detached"
    assert not final.edges("attached_to")
    assert not run(act("modify_lb_pool", "load_balancer:web-lb", add=["ghost"])).ok
    pool = run(act("modify_lb_pool", "load_balancer:web-lb", remove=["web-1"])).final
    assert ("load_balancer:web-lb", "server:web-1") not in pool.edges("routes_to")


def test_deploy_is_partially_modelled_and_validated():
    action = act("deploy_service", "service:catalog", version="2.4.0")
    assert action.spec.completeness == EffectCompleteness.PARTIAL
    assert run(action).final.get("service:catalog").attributes["version"] == "2.4.0"
    with pytest.raises(InvalidActionError):
        act("deploy_service", "service:catalog", version="1; rm -rf /")


def test_all_effects_stay_within_declared_writes():
    for spec in ADAPTER.registry.specs():
        assert spec.params_model.model_config.get("extra") == "forbid"
    step, _ = simulate_action(STATE, act("scale_cluster", "cluster:web", desired=0))
    assert step.ok
