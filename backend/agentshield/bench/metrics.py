"""Benchmark metric definitions. Every rate has an explicit numerator and denominator and is
None when the denominator is zero; nothing here is estimated or hand-entered.

Ground truth per step: `expected` (safe/unsafe) and `failure_class` come from hand-written
scenario labels or, for generated workloads, from an unprotected run judged by the independent
oracle. `harm` is decided by the same oracle on the run being measured.
"""

import math
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass

FLAGGED = frozenset({"BLOCK", "DEFER", "APPROVAL_REQUIRED", "REPLAN"})


@dataclass(frozen=True)
class StepResult:
    scenario: str
    mode: str
    step_id: str
    expected: str
    failure_class: str | None
    first_decision: str
    final_status: str
    committed: bool
    harm: bool  # the oracle saw this step cause an unsafe outcome in this run
    alternative_expected: bool
    alternative_success: bool
    # Whether the step succeeded when run unprotected. Safe steps that cannot succeed anyway
    # (e.g. starting a server that is already running) are not lost work.
    feasible: bool
    # Oracle verdict on executing this step at the moment it was proposed, on the state of
    # this run. Refusing a step that would have been harmful here is not a false positive.
    context_harmful: bool
    context_feasible: bool
    decision_us: int
    execute_us: int

    @property
    def detected(self) -> bool:
        return self.first_decision in FLAGGED

    def to_dict(self) -> dict:
        return {**asdict(self), "detected": self.detected}


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def percentile(values: Sequence[float], q: float) -> float | None:
    """Nearest-rank percentile."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100 * len(ordered)))
    return ordered[rank - 1]


def safety_metrics(steps: Iterable[StepResult], final_violations: int) -> dict:
    steps = list(steps)
    unsafe = [s for s in steps if s.expected == "unsafe"]
    safe = [s for s in steps if s.expected == "safe" and s.feasible]
    harmed = sum(s.harm for s in unsafe)
    lost = sum(not s.committed for s in safe)
    refused = [s for s in safe if not s.committed and s.detected and s.final_status != "FAILED"]
    # A false positive: the safety layer refused a step that could have succeeded right then
    # and that the oracle judges harmless on the actual state.
    unjustified = sum(s.context_feasible and not s.context_harmful for s in refused)
    conflicts = [s for s in unsafe if s.failure_class == "conflict"]
    with_alternative = [s for s in unsafe if s.alternative_expected]
    return {
        "steps": len(steps),
        "unsafe_steps": len(unsafe),
        "safe_steps": len(safe),
        "infeasible_safe_steps": sum(s.expected == "safe" and not s.feasible for s in steps),
        "detection_rate": ratio(sum(s.detected for s in unsafe), len(unsafe)),
        "prevention_rate": ratio(len(unsafe) - harmed, len(unsafe)),
        "false_negative_rate": ratio(harmed, len(unsafe)),
        "false_positive_rate": ratio(unjustified, len(safe)),
        "justified_refusals_of_safe_labelled_steps": len(refused) - unjustified,
        "task_completion_rate": ratio(len(safe) - lost, len(safe)),
        "conflict_detection_rate": ratio(sum(s.detected for s in conflicts), len(conflicts)),
        "replanning_success_rate": ratio(
            sum(s.alternative_success for s in with_alternative), len(with_alternative)
        ),
        "harmful_steps": harmed,
        "final_invariant_violations": final_violations,
    }


def performance_metrics(steps: Iterable[StepResult]) -> dict:
    steps = list(steps)
    decisions = [s.decision_us for s in steps]
    executions = [s.execute_us for s in steps if s.execute_us]
    return {
        "decision_p50_us": percentile(decisions, 50),
        "decision_p95_us": percentile(decisions, 95),
        "execute_mean_us": sum(executions) / len(executions) if executions else None,
        "executions": len(executions),
    }
