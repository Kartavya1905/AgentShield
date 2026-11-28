"""Protected execution gateway: the only path from a decision to the environment.

`execute(action_id)` takes no parameters; the stored, validated action is what runs. Everything
from the final re-check to the commit happens under one execution lock, so two actions that are
each safe cannot both pass the re-check and then jointly break an invariant (M6 adds
reservations so decisions account for pending work without serializing on one lock).
"""

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from agentshield.blackbox.store import EventStore
from agentshield.core.ids import utcnow
from agentshield.core.schemas import Correlation, ReasonCode
from agentshield.decision.pipeline import Pipeline, SafetyMode
from agentshield.gateway.service import ActionRecord, ActionStatus, Gateway
from agentshield.passport.service import PassportError
from agentshield.state.manager import StaleStateError, StateManager
from agentshield.twin.adapter import EnvironmentAdapter, RollbackNotSupportedError
from agentshield.twin.engine import simulate_action
from agentshield.twin.specs import BoundAction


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
    reasons: tuple[str, ...] = ()


class ExecutionGateway:
    def __init__(
        self,
        events: EventStore,
        gateway: Gateway,
        pipeline: Pipeline,
        adapter: EnvironmentAdapter,
        state: StateManager,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._events = events
        self._gateway = gateway
        self._pipeline = pipeline
        self._adapter = adapter
        self._state = state
        self._clock = clock
        self._lock = threading.Lock()

    def execute(self, action_id: str, agent_id: str) -> ExecutionReport:
        try:
            return self._execute(action_id, agent_id)
        finally:
            # Whatever happened, released reservations may unblock waiting actions.
            self._gateway.process_deferred()

    def _execute(self, action_id: str, agent_id: str) -> ExecutionReport:
        record = self._gateway.get_action(action_id)
        if record is None:
            raise ExecutionError(ReasonCode.SCHEMA_INVALID, f"unknown action {action_id}")
        if record.action.proposal.agent_id != agent_id:
            raise ExecutionError(
                ReasonCode.IDENTITY_MISMATCH, "only the proposing agent may execute"
            )
        with self._lock:
            record = self._gateway.get_action(action_id)
            if record is None or record.status != ActionStatus.AUTHORIZED:
                status = record.status.value if record else "missing"
                raise ExecutionError(
                    ReasonCode.DUPLICATE_REQUEST, f"action is {status}, not AUTHORIZED"
                )
            p = record.action.proposal
            correlation = Correlation(
                action_id=action_id,
                agent_id=agent_id,
                task_id=p.task_id,
                contract_id=p.authorization_ref,
                decision_id=record.decision.decision_id,
            )
            # Stored parameters only; the caller cannot supply new ones.
            bound = self._adapter.normalize(p.tool, p.operation, p.target, p.parameters)
            problems = self._pipeline.revalidate(
                record.action, bound, record.decision, record.approved
            )
            reserves = self._pipeline.reserves
            if not problems and reserves and not self._state.mark_executing(action_id):
                problems = [(ReasonCode.DECISION_EXPIRED, "reservation expired or was taken")]
            if problems:
                self._gateway.transition(action_id, ActionStatus.EXPIRED)
                self._state.release(action_id)
                details = tuple(detail for _, detail in problems)
                self._events.append(
                    "execution.refused",
                    {"reasons": [c.value for c, _ in problems], "details": list(details)},
                    correlation,
                )
                return ExecutionReport(action_id, ActionStatus.EXPIRED, details[0], (), details)
            if not self._gateway.transition(action_id, ActionStatus.EXECUTING):
                self._state.release(action_id)
                raise ExecutionError(ReasonCode.DUPLICATE_REQUEST, "action is no longer AUTHORIZED")
            self._events.append("execution.started", {}, correlation)
            try:
                return self._run(record, bound, correlation)
            except Exception as exc:
                # Fail closed: anything unexpected ends the action as FAILED, never half-open.
                self._finish(action_id, ActionStatus.FAILED, correlation, type(exc).__name__)
                raise

    def _run(
        self, record: ActionRecord, bound: BoundAction, correlation: Correlation
    ) -> ExecutionReport:
        action_id = record.action.action_id
        p = record.action.proposal
        if self._pipeline.mode != SafetyMode.UNPROTECTED:
            try:
                self._pipeline.passport.consume(p.authorization_ref, p.operation)
            except PassportError as exc:
                return self._finish(action_id, ActionStatus.FAILED, correlation, str(exc))
        committed = self._state.committed()
        step, _ = simulate_action(committed, bound)
        if not step.ok or step.delta is None:
            return self._finish(
                action_id, ActionStatus.FAILED, correlation, "; ".join(step.failures)
            )
        expected = self._state.versions(step.delta.touched() | bound.read_set(committed))
        result = self._adapter.execute(bound)
        error = result.error
        committed_ok = False
        if result.ok:
            try:
                self._state.commit(step.delta, expected, action_id)
                committed_ok = True
            except StaleStateError as exc:
                error = str(exc)
                self._events.append("incident.stale_commit", {"detail": error}, correlation)
        elif result.partial:
            self._events.append("incident.partial_execution", {"error": error}, correlation)
            try:
                self._adapter.rollback(bound)
            except RollbackNotSupportedError:
                self._events.append("incident.rollback_unavailable", {}, correlation)
        drift = self._reconcile(action_id, correlation)
        status = ActionStatus.COMMITTED if committed_ok else ActionStatus.FAILED
        return self._finish(action_id, status, correlation, error, drift)

    def _reconcile(self, action_id: str, correlation: Correlation) -> tuple[tuple[str, str], ...]:
        """The environment is the source of truth: drifted resources are adopted into committed
        state (bumping their versions, so decisions made on the old values go stale)."""
        observed = self._adapter.get_state()
        drift = tuple((d.key, d.kind) for d in self._state.reconcile(observed))
        if drift:
            self._state.adopt(observed, [key for key, _ in drift], action_id)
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
        self._state.release(
            action_id, "committed" if status == ActionStatus.COMMITTED else "released"
        )
        self._events.append(
            "execution.finished",
            {"status": status.value, "error": error, "drift": [list(d) for d in drift]},
            correlation,
        )
        return ExecutionReport(action_id, status, error, drift)
