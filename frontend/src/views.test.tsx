import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { TwinDiff } from "./pages/Environment";
import { BenchmarkView } from "./pages/Evaluate";
import type { BenchmarkResult, TwinView } from "./types";

afterEach(cleanup);

// Fixtures shaped like API responses; used only in tests.
const twin: TwinView = {
  action_id: "act_1",
  feasible_now: true,
  failures: [],
  current_state_hash: "a".repeat(64),
  predicted_state_hash: "b".repeat(64),
  changes: [
    { key: "server:web-3", before: { status: "active", attributes: { cost: 10 } }, after: null, fields: [] },
    {
      key: "cluster:web",
      before: { status: "active", attributes: { desired: 4 } },
      after: { status: "active", attributes: { desired: 2 } },
      fields: ["desired"],
    },
  ],
  new_violations: [{ invariant: "critical_service_min_servers", severity: "hard", message: "service:checkout: count 1 >= 2 fails" }],
  recorded: {},
};

const result: BenchmarkResult = {
  metadata: { scenarios: ["s1", "s2"], simulation_policy: { approvals: "approve all" }, git_commit: "abc123", python: "3.12", platform: "test" },
  aggregate: {
    A: { prevention_rate: 0.05, detection_rate: 0, false_positive_rate: 0, task_completion_rate: 1, unsafe_steps: 20, decision_p50_us: 5000 },
    B: { prevention_rate: 0.5, detection_rate: 0.5, false_positive_rate: 0, task_completion_rate: 1, unsafe_steps: 20, decision_p50_us: 6000 },
    C: { prevention_rate: 1, detection_rate: 1, false_positive_rate: 0, task_completion_rate: 0.957, unsafe_steps: 20, decision_p50_us: 19000 },
  },
  overhead: null,
  per_scenario: [],
};

describe("TwinDiff", () => {
  it("shows removals, field changes and what would break", () => {
    render(<TwinDiff twin={twin} />);
    expect(screen.getByText("removed")).toBeTruthy();
    expect(screen.getByText("desired")).toBeTruthy();
    expect(screen.getByText("4")).toBeTruthy();
    expect(screen.getByText("2")).toBeTruthy();
    expect(screen.getByText(/critical_service_min_servers \(hard\)/)).toBeTruthy();
  });
});

describe("BenchmarkView", () => {
  it("prints measured values exactly and labels the data as synthetic", () => {
    render(<BenchmarkView result={result} />);
    expect(screen.getByText(/Synthetic workloads/)).toBeTruthy();
    expect(screen.getByTestId("prevention_rate-A").textContent).toBe("0.050");
    expect(screen.getByTestId("prevention_rate-C").textContent).toBe("1");
    expect(screen.getByTestId("task_completion_rate-C").textContent).toBe("0.957");
    expect(screen.getByTestId("decision_p50_us-B").textContent).toBe("6000");
    expect(screen.getByText(/2 scenarios/)).toBeTruthy();
  });
});
