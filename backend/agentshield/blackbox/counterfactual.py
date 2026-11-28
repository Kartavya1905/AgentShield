"""Counterfactual re-runs: what would have happened to the same proposals under another safety
mode or policy? Runs on an in-memory copy of the database against a fresh simulated environment
built from the replayed initial state. The original database and environment are never touched.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime

from agentshield.blackbox.replay import replay
from agentshield.blackbox.store import EventStore
from agentshield.core.canonical import canonical_hash
from agentshield.core.db import Database
from agentshield.core.ids import utcnow
from agentshield.core.schemas import NormalizedAction
from agentshield.decision.pipeline import SafetyMode
from agentshield.gateway.service import ActionStatus
from agentshield.passport.keys import Issuer
from agentshield.twin.adapter import EnvironmentAdapter
from agentshield.twin.model import EnvironmentState

_RESET = ("reservation_locks", "reservations", "contract_usage", "actions", "observed")


class _ManualClock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


@dataclass(frozen=True)
class Outcome:
    original_action_id: str
    operation: str
    target: str
    original_status: str
    counterfactual_status: str


@dataclass(frozen=True)
class CounterfactualReport:
    mode: str
    ok: bool
    reason: str | None = None
    outcomes: tuple[Outcome, ...] = ()
    hard_violations: tuple[str, ...] = ()
    original_final_hash: str | None = None
    counterfactual_final_hash: str | None = None
    changed_resources: tuple[str, ...] = field(default_factory=tuple)

    def summary(self) -> dict:
        return {
            "mode": self.mode,
            "ok": self.ok,
            "reason": self.reason,
            "outcomes": [o.__dict__ for o in self.outcomes],
            "differing_outcomes": sum(
                o.original_status != o.counterfactual_status for o in self.outcomes
            ),
            "hard_violations": list(self.hard_violations),
            "original_final_hash": self.original_final_hash,
            "counterfactual_final_hash": self.counterfactual_final_hash,
            "changed_resources": list(self.changed_resources),
        }


def _diff(a: EnvironmentState, b: EnvironmentState) -> tuple[str, ...]:
    keys = set(a.resources) | set(b.resources)
    return tuple(sorted(k for k in keys if a.get(k) != b.get(k)))


def counterfactual(
    db: Database,
    issuer: Issuer,
    adapter_factory: Callable[[EnvironmentState], EnvironmentAdapter],
    mode: SafetyMode,
    extra_policies: Iterable[str] = (),
) -> CounterfactualReport:
    from agentshield.runtime import Runtime  # composition happens here, not at import time

    source = EventStore(db)
    recorded = replay(source)
    if not recorded.ok or recorded.initial is None:
        return CounterfactualReport(mode.value, False, recorded.reason or "replay did not match")
    proposals: list[tuple[NormalizedAction, str]] = []
    with db.read() as conn:
        for event in source.iter("gateway.proposal"):
            row = conn.execute(
                "SELECT body, status FROM actions WHERE action_id = ?",
                (event.correlation.action_id,),
            ).fetchone()
            if row is None:
                return CounterfactualReport(mode.value, False, "recorded action is missing")
            action = NormalizedAction.model_validate_json(row[0])
            # The action table is not hash-chained; its rows must match the chained hash.
            if canonical_hash(action.proposal) != event.payload["payload_hash"]:
                return CounterfactualReport(mode.value, False, f"{action.action_id} was altered")
            proposals.append((action, row[1]))
    approved = {e.correlation.action_id for e in source.iter("decision.approved")}

    copy = db.copy_to_memory()
    with copy.transaction() as conn:
        for table in _RESET:
            conn.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed table names
    clock = _ManualClock(proposals[0][0].proposal.requested_at if proposals else utcnow())
    rt = Runtime.create(copy, adapter_factory(recorded.initial), issuer, clock, mode)
    rt.state.load(recorded.initial, replace=True, label="counterfactual.reset")
    for text in extra_policies:
        rt.policies.load(text)

    outcomes: list[Outcome] = []
    for action, original_status in proposals:
        p = action.proposal
        clock.now = p.requested_at
        sub = rt.gateway.submit(p, p.agent_id)
        if sub.status == ActionStatus.AWAITING_APPROVAL and action.action_id in approved:
            sub = rt.gateway.approve(sub.action_id, "counterfactual")
        if sub.status == ActionStatus.AUTHORIZED:
            rt.execution.execute(sub.action_id, p.agent_id)
        _drain(rt)
        final = rt.gateway.get_action(sub.action_id)
        outcomes.append(
            Outcome(
                action.action_id,
                p.operation,
                p.target.key,
                original_status,
                final.status.value if final else sub.status.value,
            )
        )
    final_state = rt.state.committed()
    hard = rt.policies.evaluate(recorded.initial, final_state).hard_violations
    return CounterfactualReport(
        mode.value,
        True,
        None,
        tuple(outcomes),
        tuple(f"{v.invariant_id}: {v.message}" for v in hard),
        recorded.final.state_hash() if recorded.final else None,
        final_state.state_hash(),
        _diff(recorded.final, final_state) if recorded.final else (),
    )


def _drain(rt) -> None:
    """Execute anything that became runnable (for example after a deferral cleared)."""
    progressed = True
    while progressed:
        progressed = False
        with rt.db.read() as conn:
            ready = conn.execute(
                "SELECT action_id, agent_id FROM actions WHERE status = 'AUTHORIZED' ORDER BY rowid"
            ).fetchall()
        for action_id, agent_id in ready:
            rt.execution.execute(action_id, agent_id)
            progressed = True
