"""Composition of the safety services around one environment adapter."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from agentshield.blackbox.service import BlackBox
from agentshield.blackbox.store import EventStore
from agentshield.core.db import Database
from agentshield.core.ids import utcnow
from agentshield.decision.pipeline import Pipeline, SafetyMode
from agentshield.decision.replanner import Replanner
from agentshield.execution.gateway import ExecutionGateway
from agentshield.gateway.service import Gateway
from agentshield.immune.service import AgentImmune, ImmuneConfig
from agentshield.passport.keys import Issuer
from agentshield.passport.service import Passport
from agentshield.policy.registry import PolicyRegistry
from agentshield.sentinel.service import Sentinel, SentinelConfig
from agentshield.state.manager import StateManager
from agentshield.sync.service import AgentSync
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
    pipeline: Pipeline
    sentinel: Sentinel
    policies: PolicyRegistry
    immune: AgentImmune
    blackbox: BlackBox

    @classmethod
    def create(
        cls,
        db: Database,
        adapter: EnvironmentAdapter,
        issuer: Issuer,
        clock: Callable[[], datetime] = utcnow,
        mode: SafetyMode = SafetyMode.FULL,
        sentinel_config: SentinelConfig | None = None,
        immune_config: ImmuneConfig | None = None,
    ) -> "Runtime":
        db.migrate()
        events = EventStore(db)
        state = StateManager(db, clock, events)
        env_name = adapter.name
        with db.transaction() as conn:
            row = conn.execute("SELECT value FROM text_meta WHERE name = 'environment'").fetchone()
            if row is None:
                # No environment recorded yet.  For a brand-new database, committed state
                # is empty.  For a database that predates this check (migration 7), committed
                # state is non-empty and can only be cloud — record that, then compare so a
                # cross-environment attempt is still refused.
                committed_count = conn.execute(
                    "SELECT COUNT(*) FROM resources WHERE deleted = 0"
                ).fetchone()[0]
                recorded = "cloud" if committed_count > 0 else env_name
                conn.execute(
                    "INSERT INTO text_meta (name, value) VALUES ('environment', ?)", (recorded,)
                )
                if recorded != env_name:
                    raise RuntimeError(
                        f"database was created with environment {recorded!r} but "
                        f"AGENTSHIELD_ENVIRONMENT is {env_name!r}; "
                        "refusing to start to avoid mixing incompatible state"
                    )
            elif row[0] != env_name:
                raise RuntimeError(
                    f"database was created with environment {row[0]!r} but "
                    f"AGENTSHIELD_ENVIRONMENT is {env_name!r}; "
                    "refusing to start to avoid mixing incompatible state"
                )
        if not state.committed().resources:
            state.load(adapter.discover())
        policies = PolicyRegistry()
        for text in adapter.default_policies():
            policy_set = policies.load(text)
            state.record_policy_version(
                policy_set.name, policy_set.version, policy_set.document.model_dump(mode="json")
            )
        passport = Passport(db, events, issuer, clock)
        sentinel = Sentinel(state, adapter.registry, policies, sentinel_config)
        sync = AgentSync(state, adapter.registry)
        immune = AgentImmune(db, events, issuer, passport, clock, immune_config)
        pipeline = Pipeline(passport, sentinel, sync, immune, state, mode, clock)
        pipeline.replanner = Replanner(
            adapter.registry, passport, immune, sync, sentinel, state, clock
        )
        gateway = Gateway(db, events, pipeline, adapter, state, clock)
        execution = ExecutionGateway(events, gateway, pipeline, adapter, state, clock)
        return cls(
            db,
            events,
            state,
            passport,
            gateway,
            execution,
            adapter,
            pipeline,
            sentinel,
            policies,
            immune,
            BlackBox(events, issuer, clock),
        )
