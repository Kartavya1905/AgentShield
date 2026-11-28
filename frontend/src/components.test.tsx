import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DecisionDetail } from "./pages/Decisions";
import Live from "./pages/Live";
import type { ActionRecord } from "./types";
import { Badge } from "./ui";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

// Test fixture shaped like an API response; never used by the application itself.
const record: ActionRecord = {
  action: {
    action_id: "act_1",
    proposal: {
      agent_id: "cost-optimizer",
      task_id: "t",
      tool: "cloud",
      operation: "scale_cluster",
      target: { resource_type: "cluster", resource_id: "web" },
      parameters: { desired: 1 },
      provenance: [],
      replan_of: null,
    },
    read_set: [],
    write_set: [],
  },
  status: "REJECTED",
  decision: {
    decision_id: "dec_1",
    action_id: "act_1",
    status: "REPLAN",
    reason_codes: ["INVARIANT_VIOLATION"],
    responsible_module: "sentinel",
    evaluated_policies: [],
    violated_constraints: ["critical_service_min_servers"],
    state_versions: {},
    policy_version: "abc",
    predicted_consequences: {
      alternatives: [
        {
          alternative_id: "alt1",
          steps: [{ operation: "scale_cluster", target: "cluster:web", parameters: { desired: 2 } }],
          needs_approval: false,
          goal_met: true,
        },
      ],
    },
    alternatives: ["alt1"],
    decided_at: "2026-01-01T09:00:00Z",
    expires_at: null,
    digest: null,
  },
  details: ["critical_service_min_servers: service:checkout: count 1 >= 2 fails"],
  approved: false,
  waiting_on: [],
  deferrals: 0,
};

describe("Badge", () => {
  it("colours decisions by severity", () => {
    render(<Badge value="BLOCK" />);
    expect(screen.getByTestId("badge").className).toContain("rose");
    expect(screen.getByText("BLOCK")).toBeTruthy();
  });
});

describe("DecisionDetail", () => {
  it("explains the decision, the violated invariant and the verified alternative", () => {
    render(<DecisionDetail record={record} timeline={[]} />);
    expect(screen.getByText("INVARIANT_VIOLATION")).toBeTruthy();
    expect(screen.getByText("critical_service_min_servers")).toBeTruthy();
    expect(screen.getByText(/count 1 >= 2 fails/)).toBeTruthy();
    expect(screen.getByText(/goal met/)).toBeTruthy();
  });
});

describe("Live approvals", () => {
  it("lets operators approve and hides the buttons from viewers", async () => {
    const pending = [
      {
        action_id: "act_9",
        agent_id: "cleaner",
        operation: "delete_database",
        target: "database:analytics",
        decision: record.decision,
        details: ["cloud.delete_database cannot be undone"],
      },
    ];
    const fetchMock = vi.fn((url: string, _init?: RequestInit) =>
      Promise.resolve(new Response(JSON.stringify(url.endsWith("/approvals") ? { pending } : {}))),
    );
    vi.stubGlobal("fetch", fetchMock);
    const props = { version: 0, events: [], status: "live" as const, open: () => {} };
    const { unmount } = render(<Live {...props} role="viewer" />);
    await screen.findByText(/cannot be undone/);
    expect(screen.queryByText("Approve")).toBeNull();
    unmount();
    render(<Live {...props} role="operator" />);
    fireEvent.click(await screen.findByText("Approve"));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(([url, init]) => url === "/api/v1/actions/act_9/approve" && init?.method === "POST"),
      ).toBe(true),
    );
  });
});
