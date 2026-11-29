import { expect, test, type APIRequestContext } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DATA_DIR } from "../playwright.config";

// Complete workflow: an external agent registered and driven through the public API, the
// dashboard updating live, a human approval, controlled execution, audit, replay and a
// benchmark generated from the dashboard. Every value checked comes from the running app.

const operator = readFileSync(join(DATA_DIR, "operator.token"), "utf8").trim();
const run = Date.now().toString(36);
const agentId = `e2e-${run}`;
const taskId = `e2e-task-${run}`;

async function call(request: APIRequestContext, method: "get" | "post", path: string, body?: object, headers?: Record<string, string>) {
  const res = await request[method](`/api/v1${path}`, {
    data: body,
    headers: headers ?? { Authorization: `Bearer ${operator}` },
  });
  expect(res.ok(), `${method} ${path}: ${res.status()} ${await res.text()}`).toBeTruthy();
  return res.json();
}

test("agent registration to execution, live dashboard, audit, replay and benchmark", async ({ page, request }) => {
  test.setTimeout(180_000);
  await call(request, "post", "/environment/reset", { scenario: null });
  const { credential } = await call(request, "post", "/agents", { agent_id: agentId, role: "capacity" });
  await call(request, "post", "/tasks", { objective: "retire the analytics database", task_id: taskId });
  const { contract_id } = await call(request, "post", "/contracts", {
    agent_id: agentId,
    task_id: taskId,
    objective: "retire the analytics database",
    permitted_tools: ["cloud"],
    permitted_operations: ["delete_database"],
    allowed_resources: ["database:analytics"],
  });
  const agentHeaders = { Authorization: `Bearer ${credential}`, "X-AgentShield-Agent": agentId };

  await page.goto("/");
  await page.getByLabel("Token").fill(operator);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Live execution" }).click();
  await expect(page.getByTestId("stream-status")).toContainText(/live|connected/i);

  // Irreversible: needs a human. It must reach the queue live, without a reload.
  const sub = await call(request, "post", "/actions", {
    agent_id: agentId,
    task_id: taskId,
    tool: "cloud",
    operation: "delete_database",
    target: { resource_type: "database", resource_id: "analytics" },
    parameters: {},
    authorization_ref: contract_id,
    idempotency_key: `e2e-${run}-1`,
    requested_at: new Date().toISOString(),
  }, agentHeaders);
  expect(sub.decision.status).toBe("APPROVAL_REQUIRED");
  const queue = page.locator("section", { hasText: "Approval queue" });
  const label = `${agentId}: delete_database database:analytics`;
  const row = queue.locator("li").filter({ hasText: label }).first();
  await expect(row).toBeVisible({ timeout: 10_000 });
  await row.getByRole("button", { name: "Approve" }).click();
  await expect(queue.getByText(label)).toHaveCount(0, { timeout: 10_000 });

  const executed = await call(request, "post", `/actions/${sub.action_id}/execute`, undefined, agentHeaders);
  expect(executed.status).toBe("COMMITTED");
  const resource = await request.get("/api/v1/resources/database:analytics", { headers: agentHeaders });
  expect(resource.status()).toBe(404);

  // Decision explorer shows the recorded decision and its timeline.
  await page.getByRole("button", { name: "Decisions" }).click();
  await page.getByLabel("Agent filter").fill(agentId);
  const decided = page.getByRole("row").filter({ hasText: agentId }).first();
  await expect(decided).toContainText("COMMITTED");
  await decided.click();
  const detail = page.locator("section", { hasText: "Decision detail" });
  await expect(detail.getByText(sub.action_id)).toBeVisible();
  await expect(detail.getByText("IRREVERSIBLE_OPERATION").first()).toBeVisible();
  await expect(detail.getByText("decision.approved").first()).toBeVisible();
  await expect(detail.getByText("execution.finished").first()).toBeVisible();

  // Audit: the chain verifies and replay reproduces every recorded state.
  await page.getByRole("button", { name: "Event replay" }).click();
  await expect(page.getByTestId("chain-status")).toContainText("Intact");
  await expect(page.getByText("100.0%")).toBeVisible();

  // Benchmark generated from the dashboard, then listed with its measured values.
  await page.getByRole("button", { name: "Benchmarks" }).click();
  const form = page.locator("section", { hasText: "Run a benchmark" });
  await form.getByLabel("seed").fill("5");
  await form.getByLabel("generated").fill("0");
  await form.getByLabel("steps").fill("4");
  const before = (await call(request, "get", "/benchmarks")).runs.length;
  await form.getByRole("button", { name: "Run A/B/C benchmark" }).click();
  await expect.poll(async () => (await call(request, "get", "/benchmarks")).runs.length, { timeout: 150_000 }).toBe(before + 1);
  const runs = page.locator("section", { hasText: "Benchmark runs" });
  await expect(runs.getByRole("row").filter({ hasText: "run-s5-" }).first()).toBeVisible({ timeout: 15_000 });
});
