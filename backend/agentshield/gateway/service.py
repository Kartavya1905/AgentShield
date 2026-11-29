"""Universal tool-call gateway: agent and task registration, proposal intake, normalization,
idempotency, replay protection, and the action lifecycle."""

import hmac
import json
import secrets
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from agentshield.blackbox.store import EventStore
from agentshield.core.canonical import canonical_hash, canonical_json, sha256_hex
from agentshield.core.db import Database
from agentshield.core.ids import new_id, utcnow
from agentshield.core.schemas import (
    ActionProposal,
    Correlation,
    Decision,
    DecisionStatus,
    NormalizedAction,
    ReasonCode,
    SafetyModule,
    SourceType,
)
from agentshield.decision.pipeline import DEFER_TTL, Evaluation, Pipeline
from agentshield.passport.scope import Reason
from agentshield.state.manager import ReservationConflictError, StateManager
from agentshield.twin.adapter import EnvironmentAdapter
from agentshield.twin.model import parse_key
from agentshield.twin.specs import BoundAction, InvalidActionError, UnsupportedActionError

REPLAY_WINDOW = timedelta(minutes=5)
MAX_DEFERRALS = 5
_DUMMY_HASH = sha256_hex(b"agentshield-no-such-agent")


class ActionStatus(StrEnum):
    PROPOSED = "PROPOSED"
    REJECTED = "REJECTED"
    AUTHORIZED = "AUTHORIZED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    DEFERRED = "DEFERRED"
    EXECUTING = "EXECUTING"
    COMMITTED = "COMMITTED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"


_S = ActionStatus
TRANSITIONS: dict[ActionStatus, frozenset[ActionStatus]] = {
    _S.PROPOSED: frozenset({_S.REJECTED, _S.AUTHORIZED, _S.AWAITING_APPROVAL, _S.DEFERRED}),
    _S.AWAITING_APPROVAL: frozenset({_S.AUTHORIZED, _S.REJECTED, _S.DEFERRED, _S.EXPIRED}),
    _S.DEFERRED: frozenset({_S.AUTHORIZED, _S.REJECTED, _S.AWAITING_APPROVAL, _S.EXPIRED}),
    _S.AUTHORIZED: frozenset({_S.EXECUTING, _S.EXPIRED, _S.DEFERRED}),
    _S.EXECUTING: frozenset({_S.COMMITTED, _S.FAILED}),
}
STATUS_FOR = {
    DecisionStatus.ALLOW: _S.AUTHORIZED,
    DecisionStatus.APPROVAL_REQUIRED: _S.AWAITING_APPROVAL,
    DecisionStatus.DEFER: _S.DEFERRED,
    DecisionStatus.BLOCK: _S.REJECTED,
    DecisionStatus.REPLAN: _S.REJECTED,
}


class GatewayError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Registration:
    agent_id: str
    role: str
    credential: str  # returned once; only its hash is stored


@dataclass(frozen=True)
class Submission:
    action_id: str
    status: ActionStatus
    decision: Decision
    details: tuple[str, ...] = ()
    replayed: bool = False


@dataclass(frozen=True)
class ActionRecord:
    action: NormalizedAction
    status: ActionStatus
    decision: Decision
    details: tuple[str, ...]
    approved: bool = False
    waiting_on: tuple[str, ...] = ()
    deferrals: int = 0


class Gateway:
    def __init__(
        self,
        db: Database,
        events: EventStore,
        pipeline: Pipeline,
        adapter: EnvironmentAdapter,
        state: StateManager,
        clock: Callable[[], datetime] = utcnow,
        replay_window: timedelta = REPLAY_WINDOW,
        max_deferrals: int = MAX_DEFERRALS,
    ) -> None:
        self._db = db
        self._events = events
        self._pipeline = pipeline
        self._adapter = adapter
        self._state = state
        self._clock = clock
        self._window = replay_window
        self._max_deferrals = max_deferrals
        # Decisions that reserve or preempt are made one at a time.
        self._decide_lock = threading.RLock()

    # Registration

    def register_agent(self, agent_id: str, role: str) -> Registration:
        credential = secrets.token_urlsafe(32)
        try:
            with self._db.transaction() as conn:
                conn.execute(
                    "INSERT INTO agents (agent_id, role, credential_hash, status, created_at) "
                    "VALUES (?, ?, ?, 'active', ?)",
                    (agent_id, role, sha256_hex(credential.encode()), self._clock().isoformat()),
                )
        except sqlite3.IntegrityError as exc:
            raise GatewayError("CONFLICT", f"agent {agent_id} already exists") from exc
        self._events.append(
            "gateway.agent_registered", {"role": role}, Correlation(agent_id=agent_id)
        )
        return Registration(agent_id, role, credential)

    def authenticate(self, agent_id: str, credential: str) -> bool:
        with self._db.read() as conn:
            row = conn.execute(
                "SELECT credential_hash, status FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
        stored, status = row if row else (_DUMMY_HASH, "disabled")
        # Always compare, so unknown agents cost the same time as wrong credentials.
        match = hmac.compare_digest(sha256_hex(credential.encode()), stored)
        return match and status == "active"

    def register_task(
        self, objective: str, task_id: str | None = None, parent_task_id: str | None = None
    ) -> str:
        task_id = task_id or new_id("task")
        try:
            with self._db.transaction() as conn:
                conn.execute(
                    "INSERT INTO tasks (task_id, parent_task_id, objective, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (task_id, parent_task_id, objective[:1000], self._clock().isoformat()),
                )
        except sqlite3.IntegrityError as exc:
            raise GatewayError("CONFLICT", f"task {task_id} exists or parent is unknown") from exc
        self._events.append("gateway.task_registered", {}, Correlation(task_id=task_id))
        # The operator's task objective is the trusted instruction every action in it rests on.
        self._pipeline.immune.register(
            SourceType.USER_INSTRUCTION, objective[:1000], origin="task_objective", task_id=task_id
        )
        return task_id

    # Intake

    def submit(self, proposal: ActionProposal, authenticated_agent: str) -> Submission:
        # Older deferred work gets its turn before a new proposal is judged.
        self.process_deferred()
        with self._decide_lock:
            return self._submit(proposal, authenticated_agent)

    def _submit(self, proposal: ActionProposal, authenticated_agent: str) -> Submission:
        now = self._clock()
        action_id = new_id("act")
        correlation = Correlation(
            action_id=action_id,
            agent_id=authenticated_agent,
            task_id=proposal.task_id,
            contract_id=proposal.authorization_ref,
        )
        # These are refused without storing anything under the claimed identity or key.
        if proposal.agent_id != authenticated_agent:
            return self._unstored(action_id, ReasonCode.IDENTITY_MISMATCH, correlation, now)
        if not self._agent_active(authenticated_agent):
            return self._unstored(action_id, ReasonCode.AGENT_UNKNOWN, correlation, now)
        payload_hash = canonical_hash(proposal)
        prior = self._find_by_key(authenticated_agent, proposal.idempotency_key)
        if prior is not None:
            return self._replay(prior, payload_hash, action_id, correlation, now)

        reasons: list[Reason] = []
        reads: frozenset[str] = frozenset()
        writes: frozenset[str] = frozenset()
        if abs(now - proposal.requested_at) > self._window:
            reasons.append((ReasonCode.REPLAY_DETECTED, "requested_at outside the replay window"))
        elif not self._task_exists(proposal.task_id):
            reasons.append((ReasonCode.TASK_UNKNOWN, f"unknown task {proposal.task_id}"))
        else:
            try:
                bound = self._adapter.normalize(
                    proposal.tool, proposal.operation, proposal.target, proposal.parameters
                )
            except UnsupportedActionError as exc:
                reasons.append((ReasonCode.UNSUPPORTED_ACTION, str(exc)))
            except InvalidActionError as exc:
                reasons.append((ReasonCode.SCHEMA_INVALID, str(exc)))
            else:
                state = self._state.committed()
                writes, reads = bound.write_set(state), bound.read_set(state)
        action = NormalizedAction(
            action_id=action_id,
            proposal=proposal,
            payload_hash=payload_hash,
            received_at=now,
            read_set=tuple(parse_key(k) for k in sorted(reads)),
            write_set=tuple(parse_key(k) for k in sorted(writes)),
        )
        timings: dict[str, int] = {}
        waiting: tuple[str, ...] = ()
        if reasons:
            decision = self._decision(action_id, reasons, SafetyModule.GATEWAY, reads, now)
            details = tuple(detail for _, detail in reasons)
        else:
            evaluation = self._pipeline.evaluate(action, bound)
            decision, waiting = self._settle(action, bound, evaluation)
            details, timings = evaluation.details, evaluation.timings_us
        status = STATUS_FOR[decision.status]
        try:
            self._store(action, status, decision, details, now, waiting)
        except sqlite3.IntegrityError:
            # A concurrent submission with the same key won the race.
            self._state.release(action_id)
            prior = self._find_by_key(authenticated_agent, proposal.idempotency_key)
            if prior is None:
                raise
            return self._replay(prior, payload_hash, action_id, correlation, now)
        self._record(action, decision, details, correlation, timings)
        return Submission(action_id, status, decision, details)

    def _replay(
        self,
        prior: ActionRecord,
        payload_hash: str,
        action_id: str,
        correlation: Correlation,
        now: datetime,
    ) -> Submission:
        if prior.action.payload_hash != payload_hash:
            return self._unstored(action_id, ReasonCode.DUPLICATE_REQUEST, correlation, now)
        self._events.append(
            "gateway.replayed",
            {},
            correlation.model_copy(update={"action_id": prior.action.action_id}),
        )
        return Submission(
            prior.action.action_id, prior.status, prior.decision, prior.details, replayed=True
        )

    def _unstored(
        self, action_id: str, code: ReasonCode, correlation: Correlation, now: datetime
    ) -> Submission:
        decision = self._decision(action_id, [(code, code.value)], SafetyModule.GATEWAY, (), now)
        self._events.append(
            "decision.made", {"decision": decision.model_dump(mode="json")}, correlation
        )
        return Submission(action_id, ActionStatus.REJECTED, decision, (code.value,))

    def _decision(
        self,
        action_id: str,
        reasons: list[Reason],
        module: SafetyModule,
        keys: frozenset[str] | tuple,
        now: datetime,
    ) -> Decision:
        return Decision(
            decision_id=new_id("dec"),
            action_id=action_id,
            status=DecisionStatus.BLOCK if reasons else DecisionStatus.ALLOW,
            reason_codes=tuple(dict.fromkeys(code for code, _ in reasons)),
            responsible_module=module,
            state_versions=self._state.versions(keys) if keys else {},
            decided_at=now,
        )

    def _record(
        self,
        action: NormalizedAction,
        decision: Decision,
        details: tuple[str, ...],
        correlation: Correlation,
        timings: dict[str, int] | None = None,
    ) -> None:
        p = action.proposal
        self._events.append(
            "gateway.proposal",
            {
                "tool": p.tool,
                "operation": p.operation,
                "target": p.target.key,
                "payload_hash": action.payload_hash,
                "provenance": [r.model_dump(mode="json") for r in p.provenance],
            },
            correlation,
        )
        correlation = correlation.model_copy(update={"decision_id": decision.decision_id})
        self._events.append(
            "decision.made",
            {
                "decision": decision.model_dump(mode="json"),
                "details": list(details),
                "timing_us": timings or {},
            },
            correlation,
        )

    # Storage and lifecycle

    def _store(
        self,
        action: NormalizedAction,
        status: ActionStatus,
        decision: Decision,
        details: tuple[str, ...],
        now: datetime,
        waiting_on: tuple[str, ...] = (),
    ) -> None:
        p = action.proposal
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO actions (action_id, agent_id, idempotency_key, payload_hash, "
                "contract_id, body, status, decision, created_at, updated_at, waiting_on) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    action.action_id,
                    p.agent_id,
                    p.idempotency_key,
                    action.payload_hash,
                    p.authorization_ref,
                    canonical_json(action).decode(),
                    status.value,
                    canonical_json(
                        {"decision": decision.model_dump(mode="json"), "details": list(details)}
                    ).decode(),
                    now.isoformat(),
                    now.isoformat(),
                    json.dumps(list(waiting_on)),
                ),
            )

    @staticmethod
    def _row_to_record(row: tuple[Any, ...]) -> ActionRecord:
        body, status, decision, approved, waiting_on, deferrals = row
        stored = json.loads(decision)
        return ActionRecord(
            NormalizedAction.model_validate_json(body),
            ActionStatus(status),
            Decision.model_validate(stored["decision"]),
            tuple(stored["details"]),
            bool(approved),
            tuple(json.loads(waiting_on)),
            int(deferrals),
        )

    def get_action(self, action_id: str) -> ActionRecord | None:
        with self._db.read() as conn:
            row = conn.execute(
                "SELECT body, status, decision, approved, waiting_on, deferrals FROM actions "
                "WHERE action_id = ?",
                (action_id,),
            ).fetchone()
        return self._row_to_record(row) if row else None

    def _find_by_key(self, agent_id: str, key: str) -> ActionRecord | None:
        with self._db.read() as conn:
            row = conn.execute(
                "SELECT body, status, decision, approved, waiting_on, deferrals FROM actions "
                "WHERE agent_id = ? AND idempotency_key = ?",
                (agent_id, key),
            ).fetchone()
        return self._row_to_record(row) if row else None

    def transition(self, action_id: str, target: ActionStatus) -> bool:
        """Compare-and-set on status; only listed transitions are possible."""
        sources = [s.value for s, allowed in TRANSITIONS.items() if target in allowed]
        if not sources:
            return False
        marks = ", ".join("?" * len(sources))
        with self._db.transaction() as conn:
            cur = conn.execute(
                f"UPDATE actions SET status = ?, updated_at = ? "  # noqa: S608 - placeholders only
                f"WHERE action_id = ? AND status IN ({marks})",
                (target.value, self._clock().isoformat(), action_id, *sources),
            )
        return cur.rowcount == 1

    def _agent_active(self, agent_id: str) -> bool:
        with self._db.read() as conn:
            return bool(
                conn.execute(
                    "SELECT 1 FROM agents WHERE agent_id = ? AND status = 'active'", (agent_id,)
                ).fetchone()
            )

    def _task_exists(self, task_id: str) -> bool:
        with self._db.read() as conn:
            return bool(
                conn.execute("SELECT 1 FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            )

    # Approval

    def pending_approvals(self) -> list[ActionRecord]:
        with self._db.read() as conn:
            rows = conn.execute(
                "SELECT body, status, decision, approved, waiting_on, deferrals FROM actions "
                "WHERE status = 'AWAITING_APPROVAL' ORDER BY rowid"
            ).fetchall()
        pending = []
        now = self._clock()
        for record in map(self._row_to_record, rows):
            expires = record.decision.expires_at
            # Requests nobody answered in time leave the queue instead of lingering.
            if expires is None or now >= expires:
                action_id = record.action.action_id
                if self._set_status(
                    action_id, ActionStatus.AWAITING_APPROVAL, ActionStatus.EXPIRED
                ):
                    self._events.append(
                        "decision.approval_expired", {}, Correlation(action_id=action_id)
                    )
                continue
            pending.append(record)
        return pending

    def approve(self, action_id: str, approver: str) -> Submission:
        record = self.get_action(action_id)
        if record is None or record.status != ActionStatus.AWAITING_APPROVAL:
            raise GatewayError("NOT_PENDING", "action is not awaiting approval")
        p = record.action.proposal
        correlation = Correlation(
            action_id=action_id,
            agent_id=p.agent_id,
            task_id=p.task_id,
            contract_id=p.authorization_ref,
        )
        expires = record.decision.expires_at
        if expires is None or self._clock() >= expires:
            self._set_status(action_id, ActionStatus.AWAITING_APPROVAL, ActionStatus.EXPIRED)
            raise GatewayError("EXPIRED", "the approval window has passed")
        bound = self._adapter.normalize(p.tool, p.operation, p.target, p.parameters)
        with self._decide_lock:
            # Approval re-runs the whole pipeline on current state; it lifts only
            # approval-class findings, never a hard violation.
            evaluation = self._pipeline.evaluate(record.action, bound, approved=True)
            decision, waiting = self._settle(record.action, bound, evaluation)
            status = STATUS_FOR[decision.status]
            if not self._update(
                action_id,
                ActionStatus.AWAITING_APPROVAL,
                status,
                decision,
                evaluation.details,
                waiting,
                approved=True,
            ):
                self._state.release(action_id)
                raise GatewayError("NOT_PENDING", "action changed while it was being approved")
        self._events.append(
            "decision.approved",
            {
                "approver": approver,
                "outcome": status.value,
                "decision": decision.model_dump(mode="json"),
                "details": list(evaluation.details),
            },
            correlation.model_copy(update={"decision_id": decision.decision_id}),
        )
        return Submission(action_id, status, decision, evaluation.details)

    def deny(self, action_id: str, approver: str, reason: str = "") -> bool:
        denied = self._set_status(action_id, ActionStatus.AWAITING_APPROVAL, ActionStatus.REJECTED)
        if denied:
            self._events.append(
                "decision.denied",
                {"approver": approver, "reason": reason[:500]},
                Correlation(action_id=action_id),
            )
        return denied

    def _update(
        self,
        action_id: str,
        source: ActionStatus,
        status: ActionStatus,
        decision: Decision,
        details: tuple[str, ...],
        waiting_on: tuple[str, ...] = (),
        approved: bool = False,
        count_deferral: bool = False,
    ) -> bool:
        stored = canonical_json(
            {"decision": decision.model_dump(mode="json"), "details": list(details)}
        ).decode()
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE actions SET status = ?, decision = ?, waiting_on = ?, "
                "approved = CASE WHEN ? THEN 1 ELSE approved END, "
                "deferrals = deferrals + ?, updated_at = ? WHERE action_id = ? AND status = ?",
                (
                    status.value,
                    stored,
                    json.dumps(list(waiting_on)),
                    int(approved),
                    int(count_deferral),
                    self._clock().isoformat(),
                    action_id,
                    source.value,
                ),
            )
        return cur.rowcount == 1

    # Reservations, preemption and the deferred queue (AgentSync)

    def _as_deferred(self, decision: Decision, waiting: tuple[str, ...]) -> Decision:
        codes = tuple(dict.fromkeys((*decision.reason_codes, ReasonCode.CONFLICT_DETECTED)))
        return decision.model_copy(
            update={
                "status": DecisionStatus.DEFER,
                "reason_codes": codes,
                "responsible_module": SafetyModule.SYNC,
                "digest": None,
                "expires_at": self._clock() + DEFER_TTL,
                "predicted_consequences": {
                    **decision.predicted_consequences,
                    "waiting_on": list(waiting),
                },
            }
        )

    def _settle(
        self, action: NormalizedAction, bound: BoundAction, evaluation: Evaluation
    ) -> tuple[Decision, tuple[str, ...]]:
        """An ALLOW becomes a reservation, deferring the lower-priority work it preempts. If the
        reservation cannot be taken (someone got there first) the action waits instead."""
        decision = evaluation.decision
        if decision.status == DecisionStatus.DEFER:
            return decision, evaluation.waiting_on
        if decision.status != DecisionStatus.ALLOW or not self._pipeline.reserves:
            return decision, ()
        blockers = tuple(o for o in evaluation.preempt if not self._preempt(o, action.action_id))
        try:
            if blockers:
                raise ReservationConflictError(blockers)
            ttl = decision.expires_at - self._clock()
            self._state.reserve(action.action_id, bound, ttl=ttl)
        except ReservationConflictError as exc:
            return self._as_deferred(decision, exc.action_ids), exc.action_ids
        return decision, ()

    def _preempt(self, other_id: str, by: str) -> bool:
        record = self.get_action(other_id)
        if record is None or record.status != ActionStatus.AUTHORIZED:
            return False
        deferred = self._as_deferred(record.decision, (by,))
        if not self._update(
            other_id,
            ActionStatus.AUTHORIZED,
            ActionStatus.DEFERRED,
            deferred,
            record.details,
            (by,),
        ):
            return False
        self._state.release(other_id)
        self._events.append("sync.preempted", {"by": by}, Correlation(action_id=other_id))
        return True

    def _deferred(self) -> list[ActionRecord]:
        with self._db.read() as conn:
            rows = conn.execute(
                "SELECT body, status, decision, approved, waiting_on, deferrals FROM actions "
                "WHERE status = 'DEFERRED' ORDER BY rowid"
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def process_deferred(self) -> int:
        """Re-evaluate waiting actions whose blockers are gone, oldest first. Bounded by the
        defer TTL and the deferral limit. Returns how many changed status."""
        changed = 0
        with self._decide_lock:
            for record in self._deferred():
                action_id = record.action.action_id
                correlation = Correlation(
                    action_id=action_id, agent_id=record.action.proposal.agent_id
                )
                expires = record.decision.expires_at
                if expires is None or self._clock() >= expires:
                    if self._set_status(action_id, ActionStatus.DEFERRED, ActionStatus.EXPIRED):
                        changed += 1
                        self._events.append("sync.defer_expired", {}, correlation)
                    continue
                active = {r.action_id for r in self._state.active_reservations()}
                if set(record.waiting_on) & active:
                    continue
                if record.deferrals >= self._max_deferrals:
                    blocked = record.decision.model_copy(
                        update={
                            "status": DecisionStatus.BLOCK,
                            "reason_codes": (ReasonCode.DEFER_LIMIT_REACHED,),
                            "responsible_module": SafetyModule.SYNC,
                            "expires_at": None,
                            "digest": None,
                        }
                    )
                    if self._update(
                        action_id,
                        ActionStatus.DEFERRED,
                        ActionStatus.REJECTED,
                        blocked,
                        ("deferral limit reached",),
                    ):
                        changed += 1
                        self._events.append("sync.defer_limit", {}, correlation)
                    continue
                p = record.action.proposal
                bound = self._adapter.normalize(p.tool, p.operation, p.target, p.parameters)
                evaluation = self._pipeline.evaluate(record.action, bound, approved=record.approved)
                decision, waiting = self._settle(record.action, bound, evaluation)
                status = STATUS_FOR[decision.status]
                if not self._update(
                    action_id,
                    ActionStatus.DEFERRED,
                    status,
                    decision,
                    evaluation.details,
                    waiting,
                    count_deferral=status == ActionStatus.DEFERRED,
                ):
                    self._state.release(action_id)
                    continue
                changed += status != ActionStatus.DEFERRED
                self._events.append(
                    "decision.made",
                    {
                        "decision": decision.model_dump(mode="json"),
                        "details": list(evaluation.details),
                        "timing_us": evaluation.timings_us,
                        "reevaluated": True,
                    },
                    correlation.model_copy(update={"decision_id": decision.decision_id}),
                )
        return changed

    def _set_status(self, action_id: str, source: ActionStatus, target: ActionStatus) -> bool:
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ? AND status = ?",
                (target.value, self._clock().isoformat(), action_id, source.value),
            )
        return cur.rowcount == 1

    # Verified replanning

    def accept_alternative(
        self, action_id: str, alternative_id: str, agent_id: str, step: int = 0
    ) -> Submission:
        """Submit one step of an offered alternative as a fresh proposal. It goes through the
        whole pipeline again; later steps only after the earlier step has committed."""
        record = self.get_action(action_id)
        if record is None or record.action.proposal.agent_id != agent_id:
            raise GatewayError("NOT_FOUND", "unknown action")
        decision = record.decision
        offered = decision.predicted_consequences.get("alternatives", [])
        alternative = next((a for a in offered if a["alternative_id"] == alternative_id), None)
        if decision.status != DecisionStatus.REPLAN or alternative is None:
            raise GatewayError("NOT_OFFERED", "no such alternative for this action")
        if not 0 <= step < len(alternative["steps"]):
            raise GatewayError("NOT_OFFERED", "no such step")
        original = record.action.proposal
        prefix = f"{original.idempotency_key[:100]}.{alternative_id}"
        if step > 0:
            earlier = self._find_by_key(agent_id, f"{prefix}.{step - 1}")
            if earlier is None or earlier.status != ActionStatus.COMMITTED:
                raise GatewayError("ORDER", "the previous step has not committed")
        chosen = alternative["steps"][step]
        proposal = ActionProposal.model_validate(
            {
                **original.model_dump(mode="json"),
                "operation": chosen["operation"],
                "target": parse_key(chosen["target"]).model_dump(),
                "parameters": chosen["parameters"],
                "idempotency_key": f"{prefix}.{step}",
                "requested_at": self._clock(),
                "replan_of": action_id,
            }
        )
        self._events.append(
            "replan.accepted",
            {"alternative_id": alternative_id, "step": step},
            Correlation(action_id=action_id, agent_id=agent_id, task_id=original.task_id),
        )
        return self.submit(proposal, agent_id)

    def expire_open(self, reason: str) -> int:
        """Expire everything not yet executed or finally decided (used when the environment is
        reset, so nothing decided against the old environment can still run)."""
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE actions SET status = 'EXPIRED', updated_at = ? WHERE status IN "
                "('AUTHORIZED', 'DEFERRED', 'AWAITING_APPROVAL')",
                (self._clock().isoformat(),),
            )
        self._events.append("environment.reset", {"reason": reason[:200], "expired": cur.rowcount})
        return cur.rowcount
