"""AgentBlackBox: signed checkpoints, investigation queries and incident timelines over the
hash-chained event log."""

import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from agentshield.blackbox.store import ChainHead, EventStore, VerificationResult
from agentshield.core.ids import utcnow
from agentshield.core.schemas import Event
from agentshield.passport.keys import Issuer

_PREFIX = re.compile(r"^[a-z][a-z0-9_.]{0,63}$")
_FILTER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,256}$")


@dataclass(frozen=True)
class Anchor:
    """An exported, signed record of the chain head. Keep copies outside the database: it is
    what makes truncation detectable."""

    seq: int
    event_hash: str
    issuer: str
    signature: str
    created_at: str

    def payload(self) -> dict:
        return {"seq": self.seq, "event_hash": self.event_hash, "issuer": self.issuer}

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Anchor":
        return cls(
            **{k: data[k] for k in ("seq", "event_hash", "issuer", "signature", "created_at")}
        )


class BlackBox:
    def __init__(
        self, events: EventStore, issuer: Issuer, clock: Callable[[], datetime] = utcnow
    ) -> None:
        self.events = events
        self._issuer = issuer
        self._clock = clock

    def checkpoint(self, export_to: Path | None = None) -> Anchor:
        head = self.events.head()
        body = {"seq": head.seq, "event_hash": head.event_hash, "issuer": self._issuer.issuer_id}
        anchor = Anchor(
            head.seq,
            head.event_hash,
            self._issuer.issuer_id,
            self._issuer.sign(body),
            self._clock().isoformat(),
        )
        self.events.append("blackbox.checkpoint", anchor.to_dict())
        if export_to is not None:
            export_to.parent.mkdir(parents=True, exist_ok=True)
            with export_to.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(anchor.to_dict()) + "\n")
        return anchor

    def verify(self, anchor: Anchor | None = None) -> VerificationResult:
        if anchor is not None and (
            anchor.issuer != self._issuer.issuer_id
            or not self._issuer.verify(anchor.payload(), anchor.signature)
        ):
            return VerificationResult(
                False, 0, self.events.head(), None, "anchor signature invalid"
            )
        expected = ChainHead(anchor.seq, anchor.event_hash) if anchor else None
        return self.events.verify(expected)

    def timeline(
        self,
        *,
        action_id: str | None = None,
        task_id: str | None = None,
        agent_id: str | None = None,
        resource: str | None = None,
        type_prefix: str | None = None,
        after_seq: int = 0,
        limit: int = 500,
    ) -> list[Event]:
        clauses, params = ["seq > ?"], [after_seq]
        for field, value in (
            ("action_id", action_id),
            ("task_id", task_id),
            ("agent_id", agent_id),
        ):
            if value is not None:
                if not _FILTER.match(value):
                    raise ValueError(f"invalid {field}")
                clauses.append(f"json_extract(correlation, '$.{field}') = ?")
                params.append(value)
        if resource is not None:
            if not _FILTER.match(resource):
                raise ValueError("invalid resource")
            # Resource keys appear verbatim (JSON-quoted) wherever an event mentions them.
            clauses.append("instr(payload, ?) > 0")
            params.append(json.dumps(resource))
        if type_prefix is not None:
            if not _PREFIX.match(type_prefix):
                raise ValueError("invalid type prefix")
            clauses.append("substr(event_type, 1, ?) = ?")
            params += [len(type_prefix), type_prefix]
        return self.events.query(" AND ".join(clauses), tuple(params), max(1, min(limit, 5000)))

    def incidents(self, after_seq: int = 0, limit: int = 200) -> list[Event]:
        return self.timeline(type_prefix="incident.", after_seq=after_seq, limit=limit)

    def incident_timeline(self, seq: int) -> list[Event]:
        """Everything recorded about the action an incident belongs to."""
        [event] = self.events.query("seq = ?", (seq,), 1) or [None]
        if event is None:
            return []
        if event.correlation.action_id is None:
            return [event]
        return self.timeline(action_id=event.correlation.action_id)
