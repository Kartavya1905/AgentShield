"""AgentSync: detects conflicts between a proposal and other agents' pending (reserved) actions
and decides who goes first.

Deadlock is prevented by construction: only ALLOWed actions hold reservations, and an action
that is waiting (DEFER) holds none, so a waiting action can never be waited on.
"""

from dataclasses import dataclass
from typing import Literal

from agentshield.core.schemas import NormalizedAction, ReasonCode
from agentshield.passport.scope import Reason
from agentshield.state.manager import StateManager
from agentshield.twin.graph import dependencies, dependents
from agentshield.twin.specs import (
    ActionRegistry,
    BoundAction,
    InvalidActionError,
    UnsupportedActionError,
)

ConflictKind = Literal["write_write", "read_write", "write_read", "dependency"]
UNKNOWN_PRIORITY = 10**6  # an unbindable pending action can never be preempted


@dataclass(frozen=True)
class Conflict:
    kind: ConflictKind
    other_action: str
    resources: tuple[str, ...]
    other_status: str
    other_priority: int

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "other_action": self.other_action,
            "resources": list(self.resources),
            "other_status": self.other_status,
        }


@dataclass(frozen=True)
class SyncResult:
    findings: tuple[Reason, ...] = ()
    conflicts: tuple[Conflict, ...] = ()
    waiting_on: tuple[str, ...] = ()
    preempt: tuple[str, ...] = ()


class AgentSync:
    def __init__(self, state: StateManager, registry: ActionRegistry) -> None:
        self._state = state
        self._registry = registry

    def _priority(self, action: dict) -> int:
        try:
            return self._registry.bind(**action).spec.priority
        except (UnsupportedActionError, InvalidActionError):
            return UNKNOWN_PRIORITY

    def check(self, action: NormalizedAction, bound: BoundAction) -> SyncResult:
        pending = [r for r in self._state.active_reservations() if r.action_id != action.action_id]
        if not pending:
            return SyncResult()
        committed = self._state.committed()
        writes = {r.key for r in action.write_set}
        reads = {r.key for r in action.read_set} - writes
        related: set[str] = set()
        for key in writes:
            related |= dependencies(committed, key) | dependents(committed, key)
        conflicts: list[Conflict] = []
        for res in pending:
            overlaps: list[tuple[ConflictKind, set[str]]] = [
                ("write_write", writes & res.writes),
                ("read_write", reads & res.writes),
                ("write_read", writes & res.reads),
            ]
            found = [(kind, keys) for kind, keys in overlaps if keys]
            if not found and related & res.writes:
                found = [("dependency", related & res.writes)]
            for kind, keys in found:
                conflicts.append(
                    Conflict(
                        kind,
                        res.action_id,
                        tuple(sorted(keys)),
                        res.status,
                        self._priority(res.action),
                    )
                )
        if not conflicts:
            return SyncResult()
        others = tuple(dict.fromkeys(c.other_action for c in conflicts))
        mine = bound.spec.priority
        # Preempt only strictly lower-priority work that has not started; ties go to whoever
        # reserved first, which keeps the order deterministic.
        if all(c.other_priority < mine and c.other_status == "active" for c in conflicts):
            return SyncResult(conflicts=tuple(conflicts), preempt=others)
        findings = tuple(
            (
                ReasonCode.CONFLICT_DETECTED,
                f"{c.kind} with {c.other_action} on {', '.join(c.resources)}",
            )
            for c in conflicts
        )
        return SyncResult(findings, tuple(conflicts), others)
