import pytest
from support.mini_env import MINI_POLICY, initial_state

from agentshield.policy.registry import PolicyError, PolicyRegistry, parse_policy
from agentshield.twin.model import Delta


@pytest.fixture
def registry():
    reg = PolicyRegistry()
    reg.load(MINI_POLICY)
    return reg


def ids(report):
    return {v.invariant_id for v in report.violations}


def stopped(state, *servers):
    return state.apply(
        Delta(upserts=tuple(state.get(f"server:{s}").evolve(status="stopped") for s in servers))
    )


def test_initial_state_satisfies_policy(registry):
    report = registry.evaluate(None, initial_state())
    assert report.violations == () and len(report.evaluated) == 5


def test_count_rule_per_each(registry):
    state = initial_state()
    assert ids(registry.evaluate(state, stopped(state, "s1"))) == set()
    assert ids(registry.evaluate(state, stopped(state, "s1", "s2"))) == {
        "critical_service_min_servers"
    }


def test_dependency_rule_detects_deleted_dependency(registry):
    state = initial_state()
    report = registry.evaluate(state, state.apply(Delta(deletes=("db:main",))))
    assert "dependencies_satisfied" in ids(report)
    assert report.hard_violations


def test_soft_rule_and_sum_rule(registry):
    state = initial_state()
    no_backup = registry.evaluate(state, state.apply(Delta(deletes=("backup:b1",))))
    assert [v.severity for v in no_backup.violations] == ["soft"]
    s1 = state.get("server:s1")
    pricey = state.apply(Delta(upserts=(s1.evolve(attributes={"cost": 15}),)))
    assert ids(registry.evaluate(state, pricey)) == {"cost_budget"}
    unmeasured = state.apply(Delta(upserts=(s1.evolve(attributes={}),)))
    assert ids(registry.evaluate(state, unmeasured)) == {"cost_budget"}


def test_unchanged_rule(registry):
    state = initial_state()
    api = state.get("service:api")
    changed = state.apply(Delta(upserts=(api.evolve(status="degraded"),)))
    assert ids(registry.evaluate(state, changed)) == {"service_protected"}


def test_custom_invariant_errors_fail_closed():
    reg = PolicyRegistry()
    reg.register_custom("explode", lambda pre, post: 1 / 0)
    reg.load(
        "policy_set: c\nversion: 1\ninvariants:\n"
        "  - {id: boom, severity: soft, rule: {kind: custom, function: explode}}\n"
    )
    [violation] = reg.evaluate(None, initial_state()).violations
    assert violation.severity == "hard" and "evaluation error" in violation.message


@pytest.mark.parametrize(
    "text",
    [
        "!!python/object/apply:os.system ['echo pwned']",
        "a: &x [1]\nb: *x",
        "policy_set: a\npolicy_set: b\nversion: 1\ninvariants: []",
        "policy_set: p\nversion: 1\ninvariants:\n  - {id: x, severity: hard, rule: {kind: eval}}",
        "policy_set: p\nversion: 1\ninvariants:\n"
        "  - {id: x, severity: hard, rule: {kind: custom, function: nope}}",
        "policy_set: p\nversion: 1\ninvariants:\n"
        "  - {id: x, severity: hard, rule: {kind: count, select: {}, op: '>=', value: 1,"
        " for_each: {type: db}}}",
        "[unclosed",
        "x" * 300_000,
    ],
)
def test_unsafe_or_malformed_policies_rejected(text):
    reg = PolicyRegistry()
    with pytest.raises(PolicyError):
        reg.load(text)


def test_version_hash_ignores_formatting_but_tracks_content():
    reformatted = MINI_POLICY.replace(
        "{kind: dependencies_satisfied}", "\n      kind: dependencies_satisfied"
    )
    assert parse_policy(reformatted) == parse_policy(MINI_POLICY)
    a, b = PolicyRegistry(), PolicyRegistry()
    a.load(MINI_POLICY)
    b.load(MINI_POLICY.replace("value: 30", "value: 31"))
    assert a.version != b.version
    c = PolicyRegistry()
    c.load(reformatted)
    assert c.version == a.version
