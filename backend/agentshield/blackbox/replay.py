"""Deterministic replay: rebuild environment state from the recorded transitions in the hash
chain alone. Pure state computation on the twin model; nothing is ever executed, so replay can
never repeat a real side effect."""

from dataclasses import dataclass

from agentshield.blackbox.store import EventStore
from agentshield.twin.model import Delta, EnvironmentState


@dataclass(frozen=True)
class ReplayStep:
    seq: int
    kind: str
    action_id: str
    expected: str
    actual: str

    @property
    def match(self) -> bool:
        return self.expected == self.actual


@dataclass(frozen=True)
class ReplayReport:
    integrity_ok: bool
    reason: str | None = None
    steps: tuple[ReplayStep, ...] = ()
    initial: EnvironmentState | None = None
    final: EnvironmentState | None = None

    @property
    def matched(self) -> int:
        return sum(s.match for s in self.steps)

    @property
    def accuracy(self) -> float | None:
        return self.matched / len(self.steps) if self.steps else None

    @property
    def ok(self) -> bool:
        return self.integrity_ok and all(s.match for s in self.steps)

    def summary(self) -> dict:
        return {
            "integrity_ok": self.integrity_ok,
            "reason": self.reason,
            "transitions": len(self.steps),
            "matched": self.matched,
            "accuracy": self.accuracy,
            "mismatches": [s.seq for s in self.steps if not s.match],
            "final_state_hash": self.final.state_hash() if self.final else None,
        }


def replay(events: EventStore, upto_seq: int | None = None) -> ReplayReport:
    check = events.verify()
    if not check.ok:
        return ReplayReport(False, f"event chain invalid at {check.error_seq}: {check.reason}")
    state: EnvironmentState | None = None
    initial: EnvironmentState | None = None
    steps: list[ReplayStep] = []
    for event in events.iter("state.transition"):
        if upto_seq is not None and event.seq > upto_seq:
            break
        p = event.payload
        if p["kind"] == "load":
            state = EnvironmentState.from_dict(p["state"])
            initial = initial or state
        elif state is None:
            return ReplayReport(False, "transition recorded before any load", tuple(steps))
        else:
            pre = state.state_hash()
            if pre != p["pre_hash"]:
                steps.append(ReplayStep(event.seq, p["kind"], p["action_id"], p["pre_hash"], pre))
                continue
            state = state.apply(Delta.model_validate(p["delta"]))
        steps.append(
            ReplayStep(event.seq, p["kind"], p["action_id"], p["post_hash"], state.state_hash())
        )
    return ReplayReport(True, None, tuple(steps), initial, state)
