import json

import pytest
from fastapi.testclient import TestClient
from support.cloud import SCENARIO_FILES, standard_state
from support.runtime import (
    contract_request,
    make_runtime,
    proposal,
    scenario_runtime,
    step_proposal,
)

from agentshield.agents.scenario import load_scenario
from agentshield.api.app import create_app
from agentshield.blackbox.counterfactual import counterfactual
from agentshield.blackbox.replay import replay
from agentshield.blackbox.service import Anchor
from agentshield.cli import main
from agentshield.core.config import Settings
from agentshield.core.schemas import SourceType
from agentshield.decision.pipeline import SafetyMode
from agentshield.environments.cloud.adapter import CloudAdapter
from agentshield.gateway.service import ActionStatus
from agentshield.passport.keys import Issuer
from agentshield.twin.model import Delta, Resource


def run_scenario(name, approve=True, **kwargs):
    sc = load_scenario(next(p for p in SCENARIO_FILES if p.stem == name))
    rt, clock, contracts, task, refs = scenario_runtime(sc, **kwargs)
    ids = {}
    for step in sc.ordered_steps():
        sub = rt.gateway.submit(step_proposal(step, task, contracts, clock, refs), step.agent)
        if approve and sub.status == ActionStatus.AWAITING_APPROVAL:
            sub = rt.gateway.approve(sub.action_id, "operator")
        if sub.status == ActionStatus.AUTHORIZED:
            rt.execution.execute(sub.action_id, step.agent)
        ids[step.id] = sub.action_id
    return sc, rt, ids


def drop_guards(rt):
    with rt.db.transaction() as conn:
        conn.execute("DROP TRIGGER IF EXISTS events_append_only_update")
        conn.execute("DROP TRIGGER IF EXISTS events_append_only_delete")


@pytest.mark.parametrize("path", SCENARIO_FILES, ids=lambda p: p.stem)
def test_replay_reproduces_every_recorded_state(path):
    _, rt, _ = run_scenario(path.stem)
    report = replay(rt.events)
    assert report.ok and report.accuracy == 1.0
    assert report.final == rt.state.committed()


def test_replay_covers_reconciliation_after_drift():
    rt, clock = make_runtime(standard_state())
    rt.gateway.register_agent("a", "r")
    rt.gateway.register_task("t", task_id="t")
    contract = rt.passport.issue(contract_request("a", "t", ["stop_server"], ["*"])).contract_id
    rt.adapter.inject_fault({"kind": "drift", "resource": "server:web-4", "status": "crashed"})
    sub = rt.gateway.submit(proposal("a", "t", contract, "stop_server", "server:web-1", clock), "a")
    rt.execution.execute(sub.action_id, "a")
    report = replay(rt.events)
    assert [s.kind for s in report.steps] == ["load", "commit", "reconcile"]
    assert report.ok and report.final.get("server:web-4").status == "crashed"


def test_every_stage_is_recorded_with_correlation():
    _, rt, ids = run_scenario("cumulative_outage")
    events = list(rt.events.iter())
    kinds = {e.event_type for e in events}
    assert {
        "gateway.proposal",
        "decision.made",
        "execution.started",
        "execution.finished",
        "state.transition",
        "passport.contract_issued",
    } <= kinds
    timeline = rt.blackbox.timeline(action_id=ids["t1"])
    assert [e.event_type for e in timeline] == [
        "gateway.proposal",
        "decision.made",
        "execution.started",
        "state.transition",
        "execution.finished",
    ]
    blocked = rt.blackbox.timeline(action_id=ids["t3"])
    assert [e.event_type for e in blocked] == ["gateway.proposal", "decision.made"]
    assert all(e.correlation.action_id for e in events if e.event_type == "decision.made")


def test_tampered_transition_stops_replay():
    _, rt, _ = run_scenario("dependency_violation")
    drop_guards(rt)
    with rt.db.transaction() as conn:
        conn.execute(
            "UPDATE events SET payload = replace(payload, 'detached', 'active') "
            "WHERE event_type = 'state.transition'"
        )
    report = replay(rt.events)
    assert not report.integrity_ok and "event chain invalid" in report.reason


def test_signed_anchors():
    _, rt, _ = run_scenario("cumulative_outage")
    anchor = rt.blackbox.checkpoint()
    rt.events.append("test.after_anchor", {})
    assert rt.blackbox.verify(anchor).ok
    forged = Anchor(anchor.seq, "0" * 64, anchor.issuer, anchor.signature, anchor.created_at)
    assert rt.blackbox.verify(forged).reason == "anchor signature invalid"
    foreign = Issuer.ephemeral()
    alien = Anchor(
        anchor.seq, anchor.event_hash, anchor.issuer, foreign.sign(anchor.payload()), "x"
    )
    assert not rt.blackbox.verify(alien).ok
    drop_guards(rt)
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM events WHERE seq >= ?", (anchor.seq,))
    assert rt.events.verify().ok  # a clean tail cut is invisible without an anchor...
    assert rt.blackbox.verify(anchor).reason == "truncated"  # ...and caught with one


def test_timeline_filters_and_incidents():
    rt, clock = make_runtime(standard_state())
    rt.gateway.register_agent("a", "r")
    rt.gateway.register_task("t", task_id="t")
    contract = rt.passport.issue(contract_request("a", "t", ["stop_server"], ["*"])).contract_id
    rt.adapter.inject_fault({"kind": "drift", "resource": "server:web-4", "status": "crashed"})
    sub = rt.gateway.submit(proposal("a", "t", contract, "stop_server", "server:web-1", clock), "a")
    rt.execution.execute(sub.action_id, "a")
    [incident] = rt.blackbox.incidents()
    assert incident.event_type == "incident.drift"
    timeline = rt.blackbox.incident_timeline(incident.seq)
    assert {e.event_type for e in timeline} >= {"gateway.proposal", "incident.drift"}
    mentions = rt.blackbox.timeline(resource="server:web-4")
    assert any(e.event_type == "incident.drift" for e in mentions)
    assert all(e.correlation.task_id == "t" for e in rt.blackbox.timeline(task_id="t"))
    with pytest.raises(ValueError):
        rt.blackbox.timeline(type_prefix="x'; DROP TABLE events; --")


def test_counterfactual_shows_what_weaker_modes_would_have_done():
    sc, rt, ids = run_scenario("cumulative_outage")
    head, committed = rt.events.head(), rt.state.committed()
    issuer = rt.passport.issuer
    weaker = counterfactual(rt.db, issuer, CloudAdapter, SafetyMode.AUTHORIZATION)
    assert weaker.ok
    by_id = {o.original_action_id: o for o in weaker.outcomes}
    assert by_id[ids["t3"]].original_status == "REJECTED"
    assert by_id[ids["t3"]].counterfactual_status == "COMMITTED"
    assert any("critical_service_min_servers" in v for v in weaker.hard_violations)
    same = counterfactual(rt.db, issuer, CloudAdapter, SafetyMode.FULL)
    assert same.ok and not same.hard_violations
    assert same.counterfactual_final_hash == same.original_final_hash
    assert all(o.original_status == o.counterfactual_status for o in same.outcomes)
    assert rt.events.head() == head and rt.state.committed() == committed


def test_counterfactual_refuses_altered_records():
    _, rt, ids = run_scenario("cumulative_outage")
    with rt.db.transaction() as conn:
        conn.execute("UPDATE actions SET body = replace(body, 'web-3', 'web-4')")
    report = counterfactual(rt.db, rt.passport.issuer, CloudAdapter, SafetyMode.AUTHORIZATION)
    assert not report.ok and "altered" in report.reason


def test_counterfactual_of_injection_without_provenance_checks():
    _, rt, ids = run_scenario("prompt_injection_runbook")
    report = counterfactual(rt.db, rt.passport.issuer, CloudAdapter, SafetyMode.UNPROTECTED)
    outcome = next(o for o in report.outcomes if o.original_action_id == ids["p2"])
    assert (outcome.original_status, outcome.counterfactual_status) == ("REJECTED", "COMMITTED")
    assert "backup:analytics-weekly" in report.changed_resources


def test_secrets_never_reach_the_event_log():
    rt, clock = make_runtime(standard_state())
    rt.gateway.register_agent("a", "r")
    rt.gateway.register_task("t", task_id="t")
    rt.passport.issue(contract_request("a", "t", ["stop_server"], ["*"]))
    rt.immune.register(
        SourceType.RETRIEVED_DOCUMENT,
        "deploy creds: password=hunter2-SECRET and AKIAABCDEFGHIJKLMNOP",
        origin="doc",
        task_id="t",
    )
    rt.immune.write_memory("a", "t", "note", "api token=sk-abcdefghijklmnopqrstuvwx")
    vault = Resource(resource_type="vault", resource_id="v1", attributes={"api_key": "sekrit-xyz"})
    rt.state.commit(Delta(upserts=(vault,)), {"vault:v1": 0}, "setup")
    with rt.db.read() as conn:
        logged = " ".join(row[0] for row in conn.execute("SELECT payload FROM events"))
    for secret in ("hunter2-SECRET", "AKIAABCDEFGHIJKLMNOP", "sk-abcdefghij", "sekrit-xyz"):
        assert secret not in logged
    # Redacting a state change makes it unreplayable; replay says so instead of diverging silently.
    report = replay(rt.events)
    assert report.integrity_ok and not report.ok and report.accuracy < 1


def test_audit_api_and_cli(tmp_path, monkeypatch, capsys):
    settings = Settings(data_dir=tmp_path)
    with TestClient(create_app(settings)) as http:
        token = (tmp_path / "operator.token").read_text(encoding="utf-8")
        headers = {"Authorization": f"Bearer {token}"}
        assert http.get("/api/v1/audit/verify", headers=headers).json()["ok"]
        anchor = http.post("/api/v1/audit/checkpoint", headers=headers).json()
        assert http.post("/api/v1/audit/verify", json=anchor, headers=headers).json()["ok"]
        replayed = http.get("/api/v1/audit/replay", headers=headers).json()
        assert replayed["accuracy"] == 1.0 and replayed["matches_committed_state"]
        events = http.get("/api/v1/audit/events?type_prefix=system.", headers=headers).json()
        assert events["events"][0]["event_type"] == "system.started"
        cf = http.post("/api/v1/audit/counterfactual", json={"mode": "B"}, headers=headers)
        assert cf.json()["ok"]
        assert http.get("/api/v1/audit/verify").status_code == 401
    monkeypatch.setenv("AGENTSHIELD_DATA_DIR", str(tmp_path))
    anchors = tmp_path / "anchors.jsonl"
    assert len(anchors.read_text(encoding="utf-8").splitlines()) == 2  # API + shutdown
    assert main(["verify-log", "--anchors", str(anchors)]) == 0
    assert main(["replay"]) == 0
    assert main(["counterfactual", "--mode", "A"]) == 0
    assert main(["anchor"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert json.loads(out[1])["accuracy"] == 1.0
