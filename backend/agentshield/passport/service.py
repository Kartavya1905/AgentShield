"""AgentPassport: signed, task-specific, time-limited contracts with bounded delegation."""

import secrets
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Annotated

from pydantic import Field, StringConstraints

from agentshield.blackbox.store import EventStore
from agentshield.core.canonical import canonical_json
from agentshield.core.db import Database
from agentshield.core.ids import new_id, utcnow
from agentshield.core.schemas import (
    AuthorizationContract,
    Correlation,
    Identifier,
    JsonParameters,
    NonNegativeInt,
    NormalizedAction,
    ReasonCode,
    Selector,
    StrictModel,
)
from agentshield.passport.keys import Issuer
from agentshield.passport.scope import Reason, delegation_violations, scope_violations

MAX_CHAIN = 16


class ContractRequest(StrictModel):
    agent_id: Identifier
    task_id: Identifier
    objective: Annotated[str, StringConstraints(min_length=1, max_length=1000)]
    goal: JsonParameters | None = None
    permitted_tools: tuple[Identifier, ...] = Field(min_length=1, max_length=64)
    permitted_operations: tuple[Identifier, ...] = Field(min_length=1, max_length=64)
    allowed_resources: tuple[Selector, ...] = Field(min_length=1, max_length=256)
    prohibited_resources: tuple[Selector, ...] = Field(default=(), max_length=256)
    limits: dict[Identifier, NonNegativeInt] = Field(default_factory=dict)
    may_delegate: bool = False
    max_delegation_depth: Annotated[int, Field(ge=0, le=8)] = 0
    ttl_seconds: Annotated[int, Field(ge=1, le=604_800)] = 3600


class PassportError(Exception):
    def __init__(self, code: ReasonCode, message: str) -> None:
        super().__init__(message)
        self.code = code


def usage_keys(operation: str) -> tuple[str, str]:
    """Limit keys: `actions` caps all executions, `op.<operation>` caps one operation."""
    return ("actions", f"op.{operation}")


class Passport:
    def __init__(
        self,
        db: Database,
        events: EventStore,
        issuer: Issuer,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._db = db
        self._events = events
        self.issuer = issuer
        self._clock = clock

    # Issuance

    def issue(
        self, request: ContractRequest, parent: AuthorizationContract | None = None
    ) -> AuthorizationContract:
        now = self._clock()
        with self._db.read() as conn:
            if not conn.execute(
                "SELECT 1 FROM agents WHERE agent_id = ? AND status = 'active'", (request.agent_id,)
            ).fetchone():
                raise PassportError(ReasonCode.AGENT_UNKNOWN, f"unknown agent {request.agent_id}")
            task = conn.execute(
                "SELECT parent_task_id FROM tasks WHERE task_id = ?", (request.task_id,)
            ).fetchone()
        if task is None:
            raise PassportError(ReasonCode.TASK_UNKNOWN, f"unknown task {request.task_id}")
        fields = request.model_dump(exclude={"ttl_seconds"})
        expires = now + timedelta(seconds=request.ttl_seconds)
        not_before = now
        if parent is not None:
            # Narrowing is always safe, so the child's window is clamped to the parent's.
            expires = min(expires, parent.expires_at)
            not_before = max(now, parent.not_before)
            if parent.task_id not in (request.task_id, task[0]):
                raise PassportError(
                    ReasonCode.DELEGATION_NOT_PERMITTED,
                    "child task must be the parent task or a subtask",
                )
        if expires <= not_before:
            raise PassportError(ReasonCode.CONTRACT_EXPIRED, "parent contract has expired")
        body = AuthorizationContract(
            contract_id=new_id("ctr"),
            issuer=self.issuer.issuer_id,
            parent_contract_id=parent.contract_id if parent else None,
            issued_at=now,
            not_before=not_before,
            expires_at=expires,
            nonce=secrets.token_hex(16),
            **fields,
        )
        if parent is not None:
            problems = delegation_violations(parent, body, self._remaining(parent))
            if problems:
                raise PassportError(ReasonCode.DELEGATION_NOT_PERMITTED, "; ".join(problems))
        signed = body.model_copy(update={"signature": self.issuer.sign(body.signing_payload())})
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO contracts (contract_id, agent_id, parent_contract_id, nonce, body) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    signed.contract_id,
                    signed.agent_id,
                    signed.parent_contract_id,
                    signed.nonce,
                    canonical_json(signed).decode(),
                ),
            )
        self._events.append(
            "passport.contract_issued",
            {"parent_contract_id": signed.parent_contract_id, "expires_at": expires.isoformat()},
            Correlation(
                contract_id=signed.contract_id, agent_id=signed.agent_id, task_id=signed.task_id
            ),
        )
        return signed

    def delegate(
        self, parent_id: str, request: ContractRequest, requesting_agent: str
    ) -> AuthorizationContract:
        parent = self.get(parent_id)
        if parent is None:
            raise PassportError(ReasonCode.CONTRACT_INVALID, f"unknown contract {parent_id}")
        if parent.agent_id != requesting_agent:
            raise PassportError(
                ReasonCode.DELEGATION_NOT_PERMITTED, "only the contract holder may delegate"
            )
        problems = self.validity(parent)
        if problems:
            raise PassportError(problems[0][0], problems[0][1])
        return self.issue(request, parent)

    def revoke(self, contract_id: str, reason: str) -> bool:
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE contracts SET revoked_at = ?, revoked_reason = ? "
                "WHERE contract_id = ? AND revoked_at IS NULL",
                (self._clock().isoformat(), reason[:500], contract_id),
            )
        if cur.rowcount:
            self._events.append(
                "passport.contract_revoked",
                {"reason": reason[:500]},
                Correlation(contract_id=contract_id),
            )
        return cur.rowcount == 1

    # Lookup

    @staticmethod
    def _load(
        conn: sqlite3.Connection, contract_id: str
    ) -> tuple[AuthorizationContract, bool] | None:
        row = conn.execute(
            "SELECT body, revoked_at FROM contracts WHERE contract_id = ?", (contract_id,)
        ).fetchone()
        if row is None:
            return None
        return AuthorizationContract.model_validate_json(row[0]), row[1] is not None

    def get(self, contract_id: str) -> AuthorizationContract | None:
        with self._db.read() as conn:
            loaded = self._load(conn, contract_id)
        return loaded[0] if loaded else None

    def _chain(
        self, conn: sqlite3.Connection, contract_id: str
    ) -> list[tuple[AuthorizationContract, bool]] | None:
        chain: list[tuple[AuthorizationContract, bool]] = []
        current: str | None = contract_id
        while current is not None:
            if len(chain) >= MAX_CHAIN or any(c.contract_id == current for c, _ in chain):
                return None
            loaded = self._load(conn, current)
            if loaded is None:
                return None
            chain.append(loaded)
            current = loaded[0].parent_contract_id
        return chain

    def _used(self, conn: sqlite3.Connection, contract_id: str) -> dict[str, int]:
        rows = conn.execute(
            "SELECT usage_key, used FROM contract_usage WHERE contract_id = ?", (contract_id,)
        )
        return dict(rows.fetchall())

    def _remaining(self, contract: AuthorizationContract) -> dict[str, int]:
        with self._db.read() as conn:
            used = self._used(conn, contract.contract_id)
        return {k: max(0, v - used.get(k, 0)) for k, v in contract.limits.items()}

    # Verification

    def validity(self, contract: AuthorizationContract) -> list[Reason]:
        """Signature, issuer, revocation and time window for the contract and every ancestor,
        plus re-checking that each link stays within its parent."""
        now = self._clock()
        with self._db.read() as conn:
            chain = self._chain(conn, contract.contract_id)
        if chain is None:
            return [(ReasonCode.CONTRACT_INVALID, "contract chain is broken or unknown")]
        out: list[Reason] = []
        for current, revoked in chain:
            if current.issuer != self.issuer.issuer_id or not self.issuer.verify(
                current.signing_payload(), current.signature
            ):
                out.append(
                    (ReasonCode.CONTRACT_INVALID, f"{current.contract_id} signature invalid")
                )
            if revoked:
                out.append((ReasonCode.CONTRACT_REVOKED, f"{current.contract_id} revoked"))
            if not current.not_before <= now < current.expires_at:
                out.append((ReasonCode.CONTRACT_EXPIRED, f"{current.contract_id} not valid now"))
        for (child, _), (parent, _) in zip(chain, chain[1:], strict=False):
            if problems := delegation_violations(parent, child, parent.limits):
                out.append((ReasonCode.DELEGATION_NOT_PERMITTED, "; ".join(problems)))
        return out

    def authorize(self, action: NormalizedAction) -> list[Reason]:
        p = action.proposal
        contract = self.get(p.authorization_ref)
        if contract is None:
            return [(ReasonCode.CONTRACT_INVALID, f"unknown contract {p.authorization_ref}")]
        if contract.agent_id != p.agent_id:
            return [(ReasonCode.CONTRACT_INVALID, "contract was issued to another agent")]
        if contract.task_id != p.task_id:
            return [(ReasonCode.CONTRACT_INVALID, "contract was issued for another task")]
        out = self.validity(contract)
        if out:
            return out
        writes = [f"{r.resource_type}:{r.resource_id}" for r in action.write_set]
        out = scope_violations(contract, p.tool, p.operation, p.target.key, writes)
        out += self._limit_violations(contract.contract_id, p.operation)
        return out

    def _limit_violations(self, contract_id: str, operation: str) -> list[Reason]:
        with self._db.read() as conn:
            chain = self._chain(conn, contract_id) or []
            return [
                (ReasonCode.LIMIT_EXCEEDED, f"{c.contract_id} limit {key} reached")
                for c, _ in chain
                for key in usage_keys(operation)
                if key in c.limits and self._used(conn, c.contract_id).get(key, 0) >= c.limits[key]
            ]

    def consume(self, contract_id: str, operation: str) -> None:
        """Atomically check and count one execution attempt against the contract and every
        ancestor, so delegation cannot multiply a budget. Failed attempts still count."""
        with self._db.transaction() as conn:
            chain = self._chain(conn, contract_id)
            if chain is None:
                raise PassportError(ReasonCode.CONTRACT_INVALID, "contract chain is broken")
            for contract, _ in chain:
                used = self._used(conn, contract.contract_id)
                for key in usage_keys(operation):
                    if key in contract.limits and used.get(key, 0) >= contract.limits[key]:
                        raise PassportError(
                            ReasonCode.LIMIT_EXCEEDED, f"{contract.contract_id} limit {key} reached"
                        )
            for contract, _ in chain:
                for key in usage_keys(operation):
                    conn.execute(
                        "INSERT INTO contract_usage (contract_id, usage_key, used) "
                        "VALUES (?, ?, 1) ON CONFLICT(contract_id, usage_key) "
                        "DO UPDATE SET used = used + 1",
                        (contract.contract_id, key),
                    )

    # Queries used by other modules

    def contracts_for(self, agent_id: str, task_id: str) -> list[AuthorizationContract]:
        """Currently valid contracts held by an agent for a task."""
        with self._db.read() as conn:
            rows = conn.execute(
                "SELECT contract_id FROM contracts WHERE agent_id = ? AND revoked_at IS NULL",
                (agent_id,),
            ).fetchall()
        out = []
        for (contract_id,) in rows:
            contract = self.get(contract_id)
            if contract and contract.task_id == task_id and not self.validity(contract):
                out.append(contract)
        return out

    def lineage(self, contract_id: str) -> list[str]:
        """The contract and its ancestors, nearest first; empty if the chain is broken."""
        with self._db.read() as conn:
            chain = self._chain(conn, contract_id)
        return [c.contract_id for c, _ in chain] if chain else []
