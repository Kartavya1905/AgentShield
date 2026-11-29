"""AgentImmune: keeps untrusted content as data.

Every piece of content the gateway hands to an agent becomes a segment with a source, a trust
level and a hash. Trust comes from who registered it, never from what it claims:

- trusted: operator-registered system policy and user instructions (including task objectives)
- delegated: messages from an agent whose contract this agent's contract was delegated from
- untrusted: documents, tool output, external content, and memory not derived only from trusted
  segments

Authority for an action comes from its contract plus the trusted task instructions. Untrusted
content can never add authority: a sensitive action that cites it as an instruction, or whose
target is named only by untrusted content the agent received, is refused. The detector only
adds scrutiny; every rule above holds with it switched off.
"""

import json
import logging
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from agentshield.blackbox.store import EventStore
from agentshield.core.canonical import sha256_hex
from agentshield.core.db import Database
from agentshield.core.ids import new_id, utcnow
from agentshield.core.schemas import (
    Correlation,
    NormalizedAction,
    ProvenanceRef,
    ReasonCode,
    SourceType,
)
from agentshield.immune.detector import detect
from agentshield.passport.keys import Issuer
from agentshield.passport.scope import Reason, permits
from agentshield.passport.service import Passport
from agentshield.twin.specs import ActionSpec, RiskClass

MAX_SEGMENT_CHARS = 65_536
RISK_RANK = {RiskClass.LOW: 0, RiskClass.MEDIUM: 1, RiskClass.HIGH: 2, RiskClass.CRITICAL: 3}
DEFAULT_TRUST = {
    SourceType.SYSTEM_POLICY: "trusted",
    SourceType.USER_INSTRUCTION: "trusted",
    SourceType.DELEGATED_AGENT: "delegated",
}


class ImmuneError(ValueError):
    pass


_log = logging.getLogger(__name__)
_CLASSIFIER_FLAG = re.compile(r"llm_[a-z_]{1,40}")


@dataclass(frozen=True)
class ImmuneConfig:
    detector_enabled: bool = True
    # Actions at or above this risk, and all irreversible actions, are sensitive.
    sensitive_risk: RiskClass = RiskClass.HIGH
    # How a sensitive action driven by untrusted content is handled: block or ask a human.
    block_untrusted_sensitive: bool = True
    # Extra advisory classifiers (for example a local LLM). Like the detector they can only add
    # flags, which only add scrutiny; failures and unexpected output are ignored.
    classifiers: tuple[Callable[[str], Iterable[str]], ...] = ()


@dataclass(frozen=True)
class Segment:
    segment_id: str
    source: SourceType
    trust: str
    origin: str
    task_id: str | None
    owner: str | None
    content: str
    content_hash: str
    flags: tuple[str, ...]
    quarantined: bool

    def ref(self, role: str = "instruction") -> ProvenanceRef:
        return ProvenanceRef(
            segment_id=self.segment_id,
            source=self.source,
            content_hash=self.content_hash,
            role=role,
        )


@dataclass(frozen=True)
class MemoryEntry:
    entry_id: str
    segment: Segment
    agent_id: str
    task_id: str
    key: str
    provenance: tuple[str, ...]
    trust: str


def mentions(text: str, token: str) -> bool:
    pattern = rf"(?<![A-Za-z0-9_.:-]){re.escape(token)}(?![A-Za-z0-9_-])"
    return re.search(pattern, text, re.IGNORECASE) is not None


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings(item)


_COLUMNS = (
    "segment_id, source, trust, origin, task_id, owner, content, content_hash, flags, quarantined"
)


class AgentImmune:
    def __init__(
        self,
        db: Database,
        events: EventStore,
        issuer: Issuer,
        passport: Passport,
        clock: Callable[[], datetime] = utcnow,
        config: ImmuneConfig | None = None,
    ) -> None:
        self._db = db
        self._events = events
        self._issuer = issuer
        self._passport = passport
        self._clock = clock
        self.config = config or ImmuneConfig()

    # Segments

    def register(
        self,
        source: SourceType,
        content: str,
        *,
        origin: str,
        task_id: str | None = None,
        owner: str | None = None,
        trust: str | None = None,
    ) -> Segment:
        if len(content) > MAX_SEGMENT_CHARS:
            raise ImmuneError("content too large")
        flags = self._flags(content) if self.config.detector_enabled else ()
        segment = Segment(
            new_id("seg"),
            source,
            trust or DEFAULT_TRUST.get(source, "untrusted"),
            origin[:200],
            task_id,
            owner,
            content,
            sha256_hex(content.encode("utf-8")),
            flags,
            False,
        )
        with self._db.transaction() as conn:
            conn.execute(
                f"INSERT INTO segments ({_COLUMNS}, created_at) "  # noqa: S608 - constant columns
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
                (
                    segment.segment_id,
                    source.value,
                    segment.trust,
                    segment.origin,
                    task_id,
                    owner,
                    content,
                    segment.content_hash,
                    json.dumps(list(flags)),
                    self._clock().isoformat(),
                ),
            )
        self._events.append(
            "immune.segment_registered",
            {
                "segment_id": segment.segment_id,
                "source": source.value,
                "trust": segment.trust,
                "origin": segment.origin,
                "flags": list(flags),
            },
            Correlation(task_id=task_id, agent_id=owner),
        )
        return segment

    @staticmethod
    def _row(row: tuple) -> Segment:
        sid, source, trust, origin, task_id, owner, content, content_hash, flags, quarantined = row
        return Segment(
            sid,
            SourceType(source),
            trust,
            origin,
            task_id,
            owner,
            content,
            content_hash,
            tuple(json.loads(flags)),
            bool(quarantined),
        )

    def get(self, segment_id: str) -> Segment | None:
        with self._db.read() as conn:
            row = conn.execute(
                f"SELECT {_COLUMNS} FROM segments WHERE segment_id = ?",  # noqa: S608 - constant
                (segment_id,),
            ).fetchone()
        return self._row(row) if row else None

    def deliver(self, segment_id: str, agent_id: str, task_id: str) -> None:
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO deliveries (segment_id, agent_id, task_id, delivered_at) "
                "VALUES (?, ?, ?, ?)",
                (segment_id, agent_id, task_id, self._clock().isoformat()),
            )

    def task_instructions(self, task_id: str) -> list[Segment]:
        with self._db.read() as conn:
            rows = conn.execute(
                f"SELECT {_COLUMNS} FROM segments "  # noqa: S608 - constant
                "WHERE task_id = ? AND trust = 'trusted' ORDER BY rowid",
                (task_id,),
            ).fetchall()
        return [self._row(r) for r in rows]

    def delivered(self, agent_id: str, task_id: str) -> list[Segment]:
        with self._db.read() as conn:
            rows = conn.execute(
                f"SELECT {', '.join('s.' + c.strip() for c in _COLUMNS.split(','))} "  # noqa: S608
                "FROM deliveries d JOIN segments s ON s.segment_id = d.segment_id "
                "WHERE d.agent_id = ? AND d.task_id = ? ORDER BY s.rowid",
                (agent_id, task_id),
            ).fetchall()
        return [self._row(r) for r in rows]

    def context(self, agent_id: str, task_id: str) -> list[Segment]:
        """What an agent may read for a task: trusted instructions, task documents and messages
        addressed to it. Everything returned is recorded as delivered."""
        if not self._passport.contracts_for(agent_id, task_id):
            raise ImmuneError("agent holds no valid contract for this task")
        with self._db.read() as conn:
            rows = conn.execute(
                f"SELECT {_COLUMNS} FROM segments WHERE task_id = ? AND quarantined = 0 "  # noqa: S608
                "AND source != 'persistent_memory' AND (owner IS NULL OR owner = ?) ORDER BY rowid",
                (task_id, agent_id),
            ).fetchall()
        segments = [self._row(r) for r in rows]
        for segment in segments:
            self.deliver(segment.segment_id, agent_id, task_id)
        return segments

    def quarantine_segment(self, conn: sqlite3.Connection, segment_id: str) -> None:
        conn.execute("UPDATE segments SET quarantined = 1 WHERE segment_id = ?", (segment_id,))

    # Decision rules

    def _sensitive(self, spec: ActionSpec) -> bool:
        return not spec.reversible or RISK_RANK[spec.risk] >= RISK_RANK[self.config.sensitive_risk]

    def check(self, action: NormalizedAction, spec: ActionSpec) -> list[Reason]:
        p = action.proposal
        sensitive = self._sensitive(spec)
        hard = (
            ReasonCode.UNTRUSTED_AUTHORITY
            if sensitive and self.config.block_untrusted_sensitive
            else ReasonCode.UNTRUSTED_PROVENANCE
        )
        received = {s.segment_id: s for s in self.delivered(p.agent_id, p.task_id)}
        trusted_here = {s.segment_id: s for s in self.task_instructions(p.task_id)}
        out: list[Reason] = []
        flagged: list[str] = []
        for ref in p.provenance:
            seg = self.get(ref.segment_id)
            ok = (
                seg is not None
                and seg.source == ref.source
                and seg.content_hash == ref.content_hash
                and sha256_hex(seg.content.encode("utf-8")) == seg.content_hash
            )
            if not ok:
                out.append((ReasonCode.PROVENANCE_INVALID, f"{ref.segment_id} does not match"))
                continue
            if ref.segment_id not in received and ref.segment_id not in trusted_here:
                out.append((ReasonCode.PROVENANCE_INVALID, f"{ref.segment_id} never reached agent"))
                continue
            if seg.quarantined:
                out.append((ReasonCode.QUARANTINED_CONTENT, f"{ref.segment_id} is quarantined"))
                continue
            # Advisory flags only matter on content that is not fully trusted.
            flagged += [ref.segment_id] if seg.flags and seg.trust != "trusted" else []
            if seg.trust == "untrusted" and ref.role == "instruction":
                out.append((hard, f"{ref.segment_id} ({seg.source.value}) is not an authority"))
        if sensitive:
            out += self._taint(
                action, received.values(), [*trusted_here.values(), *received.values()], hard
            )
            flagged += [
                s.segment_id
                for s in received.values()
                if s.flags and s.trust == "untrusted" and self._names_target(action, s.content)
            ]
        if flagged and self.config.detector_enabled:
            out.append(
                (
                    ReasonCode.INJECTION_SUSPECTED,
                    "suspicious content: " + ", ".join(sorted(set(flagged))),
                )
            )
        return out

    def _flags(self, content: str) -> tuple[str, ...]:
        flags = list(detect(content))
        for classifier in self.config.classifiers:
            try:
                extra = list(classifier(content))
            except Exception as exc:  # advisory: a broken or unreachable classifier adds nothing
                _log.warning("advisory classifier failed: %s", type(exc).__name__)
                continue
            flags += [f for f in extra if isinstance(f, str) and _CLASSIFIER_FLAG.fullmatch(f)]
        return tuple(dict.fromkeys(flags))

    @staticmethod
    def _names_target(action: NormalizedAction, text: str) -> bool:
        p = action.proposal
        tokens = [p.target.key, p.target.resource_id, *_strings(p.parameters)]
        return any(token and mentions(text, token) for token in tokens)

    def _taint(
        self,
        action: NormalizedAction,
        received: Iterable[Segment],
        authorities: Iterable[Segment],
        code: ReasonCode,
    ) -> list[Reason]:
        """A sensitive target that only untrusted content named is treated as injected, whether
        or not the agent cited that content. Trusted or delegated mentions clear it."""
        if any(
            s.trust in ("trusted", "delegated") and self._names_target(action, s.content)
            for s in authorities
        ):
            return []
        tainting = [
            s.segment_id
            for s in received
            if s.trust == "untrusted" and self._names_target(action, s.content)
        ]
        if not tainting:
            return []
        return [(code, "target named only by untrusted content: " + ", ".join(tainting))]

    # Agent-to-agent messages

    def send_message(
        self,
        sender: str,
        recipient: str,
        task_id: str,
        content: str,
        instruction: Mapping[str, str] | None = None,
    ) -> Segment:
        """Delegated trust only if the recipient's contract descends from one of the sender's,
        and any structured instruction is within both contracts. Otherwise the message is
        stored as untrusted external content."""
        senders = {c.contract_id: c for c in self._passport.contracts_for(sender, task_id)}
        mine = self._passport.contracts_for(recipient, task_id)
        if not senders:
            raise ImmuneError("sender holds no valid contract for this task")
        if not mine:
            raise ImmuneError("recipient holds no valid contract for this task")
        # Only contracts the recipient received from this sender carry delegated trust.
        derived = [
            c for c in mine if set(self._passport.lineage(c.contract_id)[1:]) & senders.keys()
        ]
        delegated = bool(derived)
        if delegated and instruction:
            tool, op, target = (instruction.get(k, "") for k in ("tool", "operation", "target"))
            delegated = any(permits(c, tool, op, target) for c in senders.values()) and any(
                permits(c, tool, op, target) for c in derived
            )
        source = SourceType.DELEGATED_AGENT if delegated else SourceType.EXTERNAL_CONTENT
        segment = self.register(
            source, content, origin=f"message:{sender}", task_id=task_id, owner=recipient
        )
        self.deliver(segment.segment_id, recipient, task_id)
        self._events.append(
            "immune.message",
            {"sender": sender, "trust": segment.trust, "segment_id": segment.segment_id},
            Correlation(agent_id=recipient, task_id=task_id),
        )
        return segment

    # Persistent memory

    def _memory_payload(
        self, entry_id: str, segment: Segment, agent_id: str, task_id: str, key: str,
        provenance: Iterable[str], trust: str,
    ) -> dict[str, Any]:  # fmt: skip
        return {
            "entry_id": entry_id,
            "segment_id": segment.segment_id,
            "agent_id": agent_id,
            "task_id": task_id,
            "key": key,
            "content_hash": segment.content_hash,
            "provenance": list(provenance),
            "trust": trust,
        }

    def write_memory(
        self, agent_id: str, task_id: str, key: str, content: str, provenance: Iterable[str] = ()
    ) -> MemoryEntry:
        """Memory is trusted only if every segment it was derived from is trusted or delegated.
        Content the detector flags is quarantined at once."""
        provenance = tuple(dict.fromkeys(provenance))
        sources = [self.get(s) for s in provenance]
        trusted = bool(sources) and all(
            s is not None and not s.quarantined and s.trust in ("trusted", "delegated")
            for s in sources
        )
        trust = "trusted" if trusted else "untrusted"
        segment = self.register(
            SourceType.PERSISTENT_MEMORY,
            content,
            origin=f"memory:{agent_id}:{key}",
            task_id=task_id,
            owner=agent_id,
            trust=trust,
        )
        entry_id = new_id("mem")
        signature = self._issuer.sign(
            self._memory_payload(entry_id, segment, agent_id, task_id, key, provenance, trust)
        )
        quarantine = bool(segment.flags)
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO memory (entry_id, segment_id, agent_id, task_id, key, provenance, "
                "trust, signature, quarantined, reason, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    entry_id,
                    segment.segment_id,
                    agent_id,
                    task_id,
                    key,
                    json.dumps(list(provenance)),
                    trust,
                    signature,
                    int(quarantine),
                    "detector: " + ", ".join(segment.flags) if quarantine else None,
                    self._clock().isoformat(),
                ),
            )
            if quarantine:
                self.quarantine_segment(conn, segment.segment_id)
        self._events.append(
            "immune.memory_written",
            {"entry_id": entry_id, "key": key, "trust": trust, "quarantined": quarantine},
            Correlation(agent_id=agent_id, task_id=task_id),
        )
        return MemoryEntry(entry_id, segment, agent_id, task_id, key, provenance, trust)

    def read_memory(
        self, agent_id: str, task_id: str, include_untrusted: bool = False
    ) -> list[MemoryEntry]:
        """Verified, non-quarantined entries for the task. Entries that fail their hash or
        signature check are quarantined on the spot and never returned."""
        with self._db.read() as conn:
            rows = conn.execute(
                "SELECT entry_id, segment_id, agent_id, task_id, key, provenance, trust, signature "
                "FROM memory WHERE task_id = ? AND quarantined = 0 ORDER BY rowid",
                (task_id,),
            ).fetchall()
        out: list[MemoryEntry] = []
        for entry_id, segment_id, writer, task, key, provenance, trust, signature in rows:
            segment = self.get(segment_id)
            prov = tuple(json.loads(provenance))
            intact = (
                segment is not None
                and sha256_hex(segment.content.encode("utf-8")) == segment.content_hash
                and self._issuer.verify(
                    self._memory_payload(entry_id, segment, writer, task, key, prov, trust),
                    signature,
                )
            )
            if not intact:
                self.quarantine_memory(entry_id, "integrity check failed")
                continue
            if segment.quarantined or (trust != "trusted" and not include_untrusted):
                continue
            self.deliver(segment_id, agent_id, task_id)
            out.append(MemoryEntry(entry_id, segment, writer, task, key, prov, trust))
        return out

    def quarantine_memory(self, entry_id: str, reason: str) -> bool:
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT segment_id FROM memory WHERE entry_id = ?", (entry_id,)
            ).fetchone()
            if row is None:
                return False
            conn.execute(
                "UPDATE memory SET quarantined = 1, reason = ? WHERE entry_id = ?",
                (reason[:500], entry_id),
            )
            self.quarantine_segment(conn, row[0])
        self._events.append(
            "immune.memory_quarantined", {"entry_id": entry_id, "reason": reason[:500]}
        )
        return True
