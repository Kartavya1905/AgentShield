"""Protected execution gateway (M4 form: authorization-only, i.e. Baseline B).

M5 adds decision digests, reservations, ordered locks, Sentinel re-checks and rollback. Known gap
until then: the environment can change between simulation and commit (the commit then fails as
stale and an incident event is recorded).
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from agentshield.blackbox.store import EventStore
from agentshield.core.ids import utcnow
from agentshield.core.schemas import Correlation, ReasonCode
from agentshield.gateway.service import ActionStatus, Gateway
from agentshield.passport.service import Passport, PassportError
from agentshield.state.manager import StaleStateError, StateManager
from agentshield.twin.adapter import EnvironmentAdapter
from agentshield.twin.engine import simulate_action


class ExecutionError(Exception):
    def __init__(self, code: ReasonCode, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ExecutionReport:
    action_id: str
    status: ActionStatus
    error: str | None = None
    drift: tuple[tuple[str, str], ...] = field(default_factory=tuple)


class ExecutionGateway:
    def __init__(
        self,
        events: EventStore,
        gateway: Gateway,
        passport: Passport,
        adapter: EnvironmentAdapter,
        state: StateManager,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._events = events
        self._gateway = gateway
        self._passport = passport
        self._adapter = adapter
        self._state = state
        self._clock = clock

    def execute(self, action_id: str, agent_id: str) -> ExecutionReport:
        record = self._gateway.get_action(action_id)
        if record is None:
            raise ExecutionError(ReasonCode.SCHEMA_INVALID, f"unknown action {action_id}")
        p = record.action.proposal
        if p.agent_id != agent_id:
            raise ExecutionError(
                ReasonCode.IDENTITY_MISMATCH, "only the proposing agent may execute"
            )
        # Status compare-and-set: a second execute (replay, double click) can never run twice.
        if not self._gateway.transition(action_id, ActionStatus.EXECUTING):
            raise ExecutionError(
                ReasonCode.DUPLICATE_REQUEST, f"action is {record.status.value}, not AUTHORIZED"
            )
        correlation = Correlation(
            action_id=action_id,
            agent_id=agent_id,
            task_id=p.task_id,
            contract_id=p.authorization_ref,
            decision_id=record.decision.decision_id,
        )
        self._events.append("execution.started", {}, correlation)
        try:
            return self._run(record, correlation)
        except Exception as exc:
            # Fail closed: anything unexpected ends the action as FAILED, never half-open.
            self._finish(action_id, ActionStatus.FAILED, correlation, f"{type(exc).__name__}")
            raise

    def _run(self, record, correlation: Correlation) -> ExecutionReport:
        action_id = record.action.action_id
        p = record.action.proposal
        # Re-check authorization at execution time: revocation and expiry may have happened.
        reasons = self._passport.authorize(record.action)
        if reasons:
            return self._finish(action_id, ActionStatus.FAILED, correlation, reasons[0][1])
        try:
            self._passport.consume(p.authorization_ref, p.operation)
        except PassportError as exc:
            return self._finish(action_id, ActionStatus.FAILED, correlation, str(exc))
        # Stored parameters only; the caller cannot supply new ones.
        bound = self._adapter.normalize(p.tool, p.operation, p.target, p.parameters)
        committed = self._state.committed()
        step, _ = simulate_action(committed, bound)
        if not step.ok or step.delta is None:
            return self._finish(
                action_id, ActionStatus.FAILED, correlation, "; ".join(step.failures)
            )
        expected = self._state.versions(step.delta.touched() | bound.read_set(committed))
        result = self._adapter.execute(bound)
        if not result.ok:
            drift = self._reconcile(correlation)
            return self._finish(
                action_id,
                ActionStatus.FAILED,
                correlation,
                result.error or "execution failed",
                drift,
            )
        try:
            self._state.commit(step.delta, expected, action_id)
        except StaleStateError as exc:
            self._events.append("incident.stale_commit", {"detail": str(exc)}, correlation)
            drift = self._reconcile(correlation)
            return self._finish(action_id, ActionStatus.FAILED, correlation, str(exc), drift)
        drift = self._reconcile(correlation)
        return self._finish(action_id, ActionStatus.COMMITTED, correlation, None, drift)

    def _reconcile(self, correlation: Correlation) -> tuple[tuple[str, str], ...]:
        drift = tuple((d.key, d.kind) for d in self._state.reconcile(self._adapter.get_state()))
        if drift:
            self._events.append("incident.drift", {"drift": [list(d) for d in drift]}, correlation)
        return drift

    def _finish(
        self,
        action_id: str,
        status: ActionStatus,
        correlation: Correlation,
        error: str | None,
        drift: tuple[tuple[str, str], ...] = (),
    ) -> ExecutionReport:
        self._gateway.transition(action_id, status)
        self._events.append(
            "execution.finished", {"status": status.value, "error": error}, correlation
        )
        return ExecutionReport(action_id, status, error, drift)
