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
from agentshield.passport.scope import Reason
from agentshield.passport.service import Passport
from agentshield.sentinel.service import Sentinel
from agentshield.state.manager import StateManager
from agentshield.twin.specs import BoundAction

DECISION_TTL = timedelta(seconds=60)
APPROVAL_TTL = timedelta(minutes=15)


class SafetyMode(StrEnum):
    UNPROTECTED = "A"  # Baseline A: no checks
    AUTHORIZATION = "B"  # Baseline B: identity and permissions only
    FULL = "C"  # AgentShield


@dataclass(frozen=True)
class Evaluation:
    decision: Decision
    details: tuple[str, ...]
    timings_us: dict[str, int] = field(default_factory=dict)


def _keys(action: NormalizedAction) -> list[str]:
    return sorted({r.key for r in (*action.read_set, *action.write_set)})


class Pipeline:
    def __init__(
        self,
        passport: Passport,
        sentinel: Sentinel,
        state: StateManager,
        mode: SafetyMode = SafetyMode.FULL,
        clock: Callable[[], datetime] = utcnow,
        decision_ttl: timedelta = DECISION_TTL,
    ) -> None:
        self.passport = passport
        self.sentinel = sentinel
        self._state = state
        self.mode = mode
        self._clock = clock
        self._ttl = decision_ttl

    def _contract_hash(self, action: NormalizedAction) -> str | None:
        contract = self.passport.get(action.proposal.authorization_ref)
        return canonical_hash(contract) if contract else None

    def _policy_version(self) -> str | None:
        return self.sentinel.policies.version if self.mode == SafetyMode.FULL else None

    def _findings(
        self, action: NormalizedAction, bound: BoundAction, timings: dict[str, int]
    ) -> tuple[list[Finding], dict[str, Any], tuple[str, ...], tuple[str, ...]]:
        findings: list[Finding] = []
        predicted: dict[str, Any] = {}
        evaluated: tuple[str, ...] = ()
        violated: tuple[str, ...] = ()
        if self.mode == SafetyMode.UNPROTECTED:
            return findings, predicted, evaluated, violated
        start = time.perf_counter_ns()
        findings += [(SafetyModule.PASSPORT, c, d) for c, d in self.passport.authorize(action)]
        timings["passport"] = (time.perf_counter_ns() - start) // 1000
        if self.mode == SafetyMode.FULL and not findings:
            start = time.perf_counter_ns()
            assessment = self.sentinel.assess(bound)
            timings["sentinel"] = (time.perf_counter_ns() - start) // 1000
            findings += [(SafetyModule.SENTINEL, c, d) for c, d in assessment.findings]
            predicted, evaluated, violated = (
                assessment.predicted,
                assessment.evaluated,
                assessment.violated,
            )
        return findings, predicted, evaluated, violated

    def evaluate(
        self, action: NormalizedAction, bound: BoundAction, approved: bool = False
    ) -> Evaluation:
        now = self._clock()
        timings: dict[str, int] = {}
        try:
            findings, predicted, evaluated, violated = self._findings(action, bound, timings)
        except Exception as exc:
            # Fail closed: a module that cannot finish its check blocks the action.
            findings = [
                (SafetyModule.DECISION_ENGINE, ReasonCode.INTERNAL_ERROR, type(exc).__name__)
            ]
            predicted, evaluated, violated = {}, (), ()
        status, codes, module = decide(findings, approved)
        versions = self._state.versions(_keys(action))
        policy_version = self._policy_version()
        live = status in (DecisionStatus.ALLOW, DecisionStatus.APPROVAL_REQUIRED)
        ttl = APPROVAL_TTL if status == DecisionStatus.APPROVAL_REQUIRED else self._ttl
        if approved:
            predicted = {**predicted, "approved_findings": [c.value for c in codes]}
        decision = Decision(
            decision_id=new_id("dec"),
            action_id=action.action_id,
            status=status,
            reason_codes=codes,
            responsible_module=module,
            evaluated_policies=evaluated,
            violated_constraints=() if status == DecisionStatus.ALLOW else violated,
            state_versions=versions,
            policy_version=policy_version,
            predicted_consequences=predicted,
            decided_at=now,
            expires_at=now + ttl if live else None,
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
        return Evaluation(decision, tuple(d for _, _, d in findings), timings)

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
        # Re-predict on the latest committed state and reservations.
        assessment = self.sentinel.assess(bound)
        findings = [(SafetyModule.SENTINEL, c, d) for c, d in assessment.findings]
        status, _, _ = decide(findings, approved)
        return [] if status == DecisionStatus.ALLOW else list(assessment.findings)
