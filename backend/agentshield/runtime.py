"""Composition of the safety services around one environment adapter."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from agentshield.blackbox.store import EventStore
from agentshield.core.db import Database
from agentshield.core.ids import utcnow
from agentshield.execution.gateway import ExecutionGateway
from agentshield.gateway.service import Gateway
from agentshield.passport.keys import Issuer
from agentshield.passport.service import Passport
from agentshield.state.manager import StateManager
from agentshield.twin.adapter import EnvironmentAdapter


@dataclass
class Runtime:
    db: Database
    events: EventStore
    state: StateManager
    passport: Passport
    gateway: Gateway
    execution: ExecutionGateway
    adapter: EnvironmentAdapter

    @classmethod
    def create(
        cls,
        db: Database,
        adapter: EnvironmentAdapter,
        issuer: Issuer,
        clock: Callable[[], datetime] = utcnow,
    ) -> "Runtime":
        db.migrate()
        events = EventStore(db)
        state = StateManager(db, clock)
        if not state.committed().resources:
            state.load(adapter.discover())
        passport = Passport(db, events, issuer, clock)
        gateway = Gateway(db, events, passport, adapter, state, clock)
        execution = ExecutionGateway(events, gateway, passport, adapter, state, clock)
        return cls(db, events, state, passport, gateway, execution, adapter)
