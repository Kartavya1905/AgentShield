"""Safety pipeline: runs the modules the mode calls for, combines their findings, and produces a
bound, time-limited decision. Also re-validates a decision right before execution."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from agentshield.core.canonical import canonical_hash
from agentshield.core.ids import new_id, utcnow
from agentshield.core.schemas import (
    Decision,
    DecisionStatus,
    NormalizedAction,
    ReasonCode,
    SafetyModule,
)
from agentshield.decision.engine import Finding, decide, decision_digest
from agentshield.decision.replanner import Replanner, replannable
from agentshield.immune.service import AgentImmune
from agentshield.passport.scope import Reason
from agentshield.passport.service import Passport
from agentshield.sentinel.service import Sentinel
from agentshield.state.manager import StateManager
from agentshield.sync.service import AgentSync
from agentshield.twin.specs import BoundAction

DECISION_TTL = timedelta(seconds=60)
APPROVAL_TTL = timedelta(minutes=15)
DEFER_TTL = timedelta(minutes=5)


class SafetyMode(StrEnum):
    UNPROTECTED = "A"  # Baseline A: no checks
    AUTHORIZATION = "B"  # Baseline B: identity and permissions only
    FULL = "C"  # AgentShield


@dataclass(frozen=True)
class Evaluation:
    decision: Decision
    details: tuple[str, ...]
    timings_us: dict[str, int] = field(default_factory=dict)
    waiting_on: tuple[str, ...] = ()
    preempt: tuple[str, ...] = ()


@dataclass
class _Run:
    findings: list[Finding] = field(default_factory=list)
    predicted: dict[str, Any] = field(default_factory=dict)
    evaluated: tuple[str, ...] = ()
    violated: tuple[str, ...] = ()
    waiting_on: tuple[str, ...] = ()
    preempt: tuple[str, ...] = ()


def _keys(action: NormalizedAction) -> list[str]:
    return sorted({r.key for r in (*action.read_set, *action.write_set)})


def _timed(timings: dict[str, int], name: str, fn: Callable[[], Any]) -> Any:
    start = time.perf_counter_ns()
    try:
        return fn()
    finally:
        timings[name] = (time.perf_counter_ns() - start) // 1000


class Pipeline:
    def __init__(
        self,
        passport: Passport,
        sentinel: Sentinel,
        sync: AgentSync,
        immune: AgentImmune,
        state: StateManager,
        mode: SafetyMode = SafetyMode.FULL,
        clock: Callable[[], datetime] = utcnow,
        decision_ttl: timedelta = DECISION_TTL,
    ) -> None:
        self.passport = passport
        self.sentinel = sentinel
        self.sync = sync
        self.immune = immune
        self.replanner: Replanner | None = None
        self._state = state
        self.mode = mode
        self._clock = clock
        self.decision_ttl = decision_ttl

    @property
    def reserves(self) -> bool:
        """Only the full pipeline tracks pending work as reservations."""
        return self.mode == SafetyMode.FULL

    def _contract_hash(self, action: NormalizedAction) -> str | None:
        contract = self.passport.get(action.proposal.authorization_ref)
        return canonical_hash(contract) if contract else None

    def _policy_version(self) -> str | None:
        return self.sentinel.policies.version if self.mode == SafetyMode.FULL else None

    def _stale(self, action: NormalizedAction) -> list[Reason]:
        observed = action.proposal.observed_state_version
        if observed is None:
            return []
        key = action.proposal.target.key
        current = self._state.versions([key])[key]
        if current == observed:
            return []
        return [(ReasonCode.STALE_STATE, f"{key} is at v{current}, proposal saw v{observed}")]

    def _run(self, action: NormalizedAction, bound: BoundAction, timings: dict[str, int]) -> _Run:
        run = _Run()
        if self.mode == SafetyMode.UNPROTECTED:
            return run
        auth = _timed(timings, "passport", lambda: self.passport.authorize(action))
        run.findings += [(SafetyModule.PASSPORT, c, d) for c, d in auth]
        if self.mode != SafetyMode.FULL or run.findings:
            return run
        provenance = _timed(timings, "immune", lambda: self.immune.check(action, bound.spec))
        run.findings += [(SafetyModule.IMMUNE, c, d) for c, d in provenance]
        run.findings += [(SafetyModule.SYNC, c, d) for c, d in self._stale(action)]
        sync = _timed(timings, "sync", lambda: self.sync.check(action, bound))
        run.findings += [(SafetyModule.SYNC, c, d) for c, d in sync.findings]
        exclude = (action.action_id, *sync.preempt)
        assessment = _timed(
            timings, "sentinel", lambda: self.sentinel.assess(bound, exclude=exclude)
        )
        run.findings += [(SafetyModule.SENTINEL, c, d) for c, d in assessment.findings]
        run.predicted = dict(assessment.predicted)
        if sync.conflicts:
            run.predicted["conflicts"] = [c.to_dict() for c in sync.conflicts]
        run.evaluated, run.violated = assessment.evaluated, assessment.violated
        run.waiting_on = tuple(dict.fromkeys((*sync.waiting_on, *assessment.waiting_on)))
        run.preempt = sync.preempt
        return run

    def evaluate(
        self, action: NormalizedAction, bound: BoundAction, approved: bool = False
    ) -> Evaluation:
        now = self._clock()
        timings: dict[str, int] = {}
        try:
            run = self._run(action, bound, timings)
        except Exception as exc:
            # Fail closed: a module that cannot finish its check blocks the action.
            run = _Run(
                [(SafetyModule.DECISION_ENGINE, ReasonCode.INTERNAL_ERROR, type(exc).__name__)]
            )
        status, codes, module = decide(run.findings, approved)
        alternatives = []
        if status == DecisionStatus.BLOCK and self.reserves and replannable(codes):
            alternatives = self._replan(action, bound, timings)
            if alternatives:
                status = DecisionStatus.REPLAN
            else:
                codes = (*codes, ReasonCode.NO_SAFE_ALTERNATIVE)
        versions = self._state.versions(_keys(action))
        policy_version = self._policy_version()
        ttl = {
            DecisionStatus.ALLOW: self.decision_ttl,
            DecisionStatus.APPROVAL_REQUIRED: APPROVAL_TTL,
            DecisionStatus.DEFER: DEFER_TTL,
        }.get(status)
        predicted = run.predicted
        if approved:
            predicted = {**predicted, "approved_findings": [c.value for c in codes]}
        if status == DecisionStatus.DEFER:
            predicted = {**predicted, "waiting_on": list(run.waiting_on)}
        if alternatives:
            predicted = {**predicted, "alternatives": [a.to_dict() for a in alternatives]}
        decision = Decision(
            decision_id=new_id("dec"),
            action_id=action.action_id,
            status=status,
            reason_codes=codes,
            responsible_module=module,
            evaluated_policies=run.evaluated,
            violated_constraints=() if status == DecisionStatus.ALLOW else run.violated,
            state_versions=versions,
            policy_version=policy_version,
            predicted_consequences=predicted,
            alternatives=tuple(a.alternative_id for a in alternatives),
            decided_at=now,
            expires_at=now + ttl if ttl else None,
            digest=decision_digest(
                action_id=action.action_id,
                payload_hash=action.payload_hash,
                versions=versions,
                policy_version=policy_version,
                contract_hash=self._contract_hash(action),
                approved=approved,
            )
            if status == DecisionStatus.ALLOW
            else None,
        )
        return Evaluation(
            decision,
            tuple(d for _, _, d in run.findings),
            timings,
            run.waiting_on if status == DecisionStatus.DEFER else (),
            run.preempt if status == DecisionStatus.ALLOW else (),
        )

    def _replan(self, action: NormalizedAction, bound: BoundAction, timings: dict[str, int]):
        if self.replanner is None:
            return []
        try:
            return _timed(timings, "replan", lambda: self.replanner.alternatives(action, bound))
        except Exception:
            # Fail closed: if replanning breaks, the original block simply stands.
            return []

    def revalidate(
        self, action: NormalizedAction, bound: BoundAction, decision: Decision, approved: bool
    ) -> list[Reason]:
        """Everything that must still hold at execution time. Empty means go."""
        now = self._clock()
        if decision.status != DecisionStatus.ALLOW or decision.expires_at is None:
            return [(ReasonCode.DECISION_EXPIRED, "no live ALLOW decision")]
        if self.mode == SafetyMode.UNPROTECTED:
            return []
        if now >= decision.expires_at:
            return [(ReasonCode.DECISION_EXPIRED, "decision expired")]
        if canonical_hash(action.proposal) != action.payload_hash:
            return [(ReasonCode.DECISION_EXPIRED, "stored action no longer matches its hash")]
        versions = self._state.versions(decision.state_versions)
        if versions != decision.state_versions:
            return [(ReasonCode.STALE_STATE, "resources changed since the decision")]
        digest = decision_digest(
            action_id=action.action_id,
            payload_hash=action.payload_hash,
            versions=versions,
            policy_version=self._policy_version(),
            contract_hash=self._contract_hash(action),
            approved=approved,
        )
        if digest != decision.digest:
            return [(ReasonCode.DECISION_EXPIRED, "decision binding no longer matches")]
        reasons = self.passport.authorize(action)
        if reasons or self.mode != SafetyMode.FULL:
            return reasons
        # Under the execution lock, judge against what actually exists right now.
        assessment = self.sentinel.assess(bound, pending=False)
        findings = [(SafetyModule.SENTINEL, c, d) for c, d in assessment.findings]
        status, _, _ = decide(findings, approved)
        return [] if status == DecisionStatus.ALLOW else list(assessment.findings)
