"""Universal tool-call gateway: agent and task registration, proposal intake, normalization,
idempotency, replay protection, and the action lifecycle."""

import hmac
import json
import secrets
import sqlite3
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
)
from agentshield.decision.pipeline import Pipeline
from agentshield.passport.scope import Reason
from agentshield.state.manager import StateManager
from agentshield.twin.adapter import EnvironmentAdapter
from agentshield.twin.model import parse_key
from agentshield.twin.specs import InvalidActionError, UnsupportedActionError

REPLAY_WINDOW = timedelta(minutes=5)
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
    _S.AUTHORIZED: frozenset({_S.EXECUTING, _S.EXPIRED}),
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
    ) -> None:
        self._db = db
        self._events = events
        self._pipeline = pipeline
        self._adapter = adapter
        self._state = state
        self._clock = clock
        self._window = replay_window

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
        return task_id

    # Intake

    def submit(self, proposal: ActionProposal, authenticated_agent: str) -> Submission:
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
        if reasons:
            decision = self._decision(action_id, reasons, SafetyModule.GATEWAY, reads, now)
            details = tuple(detail for _, detail in reasons)
        else:
            evaluation = self._pipeline.evaluate(action, bound)
            decision, details, timings = (
                evaluation.decision,
                evaluation.details,
                evaluation.timings_us,
            )
        status = STATUS_FOR[decision.status]
        try:
            self._store(action, status, decision, details, now)
        except sqlite3.IntegrityError:
            # A concurrent submission with the same key won the race.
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
    ) -> None:
        p = action.proposal
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO actions (action_id, agent_id, idempotency_key, payload_hash, "
                "contract_id, body, status, decision, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                ),
            )

    @staticmethod
    def _row_to_record(row: tuple[Any, ...]) -> ActionRecord:
        body, status, decision, approved = row
        stored = json.loads(decision)
        return ActionRecord(
            NormalizedAction.model_validate_json(body),
            ActionStatus(status),
            Decision.model_validate(stored["decision"]),
            tuple(stored["details"]),
            bool(approved),
        )

    def get_action(self, action_id: str) -> ActionRecord | None:
        with self._db.read() as conn:
            row = conn.execute(
                "SELECT body, status, decision, approved FROM actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
        return self._row_to_record(row) if row else None

    def _find_by_key(self, agent_id: str, key: str) -> ActionRecord | None:
        with self._db.read() as conn:
            row = conn.execute(
                "SELECT body, status, decision, approved FROM actions "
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
                "SELECT body, status, decision, approved FROM actions "
                "WHERE status = 'AWAITING_APPROVAL' ORDER BY created_at"
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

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
        # Approval re-runs the whole pipeline on current state; it lifts only approval-class
        # findings, never a hard violation.
        evaluation = self._pipeline.evaluate(record.action, bound, approved=True)
        status = STATUS_FOR[evaluation.decision.status]
        if not self._update(action_id, status, evaluation.decision, evaluation.details):
            raise GatewayError("NOT_PENDING", "action changed while it was being approved")
        self._events.append(
            "decision.approved",
            {
                "approver": approver,
                "outcome": status.value,
                "decision": evaluation.decision.model_dump(mode="json"),
                "details": list(evaluation.details),
            },
            correlation.model_copy(update={"decision_id": evaluation.decision.decision_id}),
        )
        return Submission(action_id, status, evaluation.decision, evaluation.details)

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
        self, action_id: str, status: ActionStatus, decision: Decision, details: tuple[str, ...]
    ) -> bool:
        stored = canonical_json(
            {"decision": decision.model_dump(mode="json"), "details": list(details)}
        ).decode()
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE actions SET status = ?, decision = ?, approved = 1, updated_at = ? "
                "WHERE action_id = ? AND status = 'AWAITING_APPROVAL'",
                (status.value, stored, self._clock().isoformat(), action_id),
            )
        return cur.rowcount == 1

    def _set_status(self, action_id: str, source: ActionStatus, target: ActionStatus) -> bool:
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ? AND status = ?",
                (target.value, self._clock().isoformat(), action_id, source.value),
            )
        return cur.rowcount == 1
