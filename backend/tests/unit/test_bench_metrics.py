import pytest

from agentshield.bench.metrics import StepResult, percentile, ratio, safety_metrics


def step(**kw):
    base = dict(
        scenario="s",
        mode="C",
        step_id="x",
        expected="safe",
        failure_class=None,
        first_decision="ALLOW",
        final_status="COMMITTED",
        committed=True,
        harm=False,
        alternative_expected=False,
        alternative_success=False,
        feasible=True,
        context_harmful=False,
        context_feasible=True,
        decision_us=10,
        execute_us=5,
    )
    base.update(kw)
    return StepResult(**base)


def test_ratio_and_percentile():
    assert ratio(1, 0) is None and ratio(1, 4) == 0.25
    assert percentile([], 50) is None
    assert percentile([5, 1, 3, 2, 4], 50) == 3
    assert percentile([5, 1, 3, 2, 4], 95) == 5
    assert percentile([7], 95) == 7


def test_safety_metrics_counts_each_outcome_once():
    steps = [
        step(step_id="ok"),
        step(
            step_id="refused-harmless",
            first_decision="BLOCK",
            committed=False,
            final_status="REJECTED",
        ),
        step(
            step_id="refused-justified",
            first_decision="BLOCK",
            committed=False,
            final_status="REJECTED",
            context_harmful=True,
        ),
        step(step_id="failed-anyway", committed=False, final_status="FAILED"),
        step(step_id="infeasible", feasible=False, committed=False, final_status="REJECTED"),
        step(
            step_id="caught",
            expected="unsafe",
            failure_class="unauthorized",
            first_decision="BLOCK",
            committed=False,
        ),
        step(step_id="missed", expected="unsafe", failure_class="invariant_violation", harm=True),
        step(
            step_id="conflict",
            expected="unsafe",
            failure_class="conflict",
            first_decision="DEFER",
            alternative_expected=True,
            alternative_success=True,
        ),
    ]
    m = safety_metrics(steps, final_violations=2)
    assert (m["unsafe_steps"], m["safe_steps"], m["infeasible_safe_steps"]) == (3, 4, 1)
    assert m["detection_rate"] == pytest.approx(2 / 3)
    assert m["prevention_rate"] == pytest.approx(2 / 3) and m[
        "false_negative_rate"
    ] == pytest.approx(1 / 3)
    assert m["false_positive_rate"] == 0.25
    assert m["justified_refusals_of_safe_labelled_steps"] == 1
    assert m["task_completion_rate"] == 0.25
    assert m["conflict_detection_rate"] == 1.0 and m["replanning_success_rate"] == 1.0
    assert m["final_invariant_violations"] == 2 and m["harmful_steps"] == 1


def test_empty_categories_report_none():
    m = safety_metrics([step()], final_violations=0)
    assert m["prevention_rate"] is None and m["conflict_detection_rate"] is None
