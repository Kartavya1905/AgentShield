import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DATA_DIR } from "../playwright.config";

const token = (name: string) => readFileSync(join(DATA_DIR, `${name}.token`), "utf8").trim();

async function signIn(page: Page, role: "operator" | "viewer") {
  await page.goto("/");
  await page.getByLabel("Token").fill(token(role));
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText(`Signed in as ${role}`)).toBeVisible();
}

test("scenario to block to explanation to timeline to replay", async ({ page }) => {
  await signIn(page, "operator");
  await page.getByRole("button", { name: "Scenarios & environment" }).click();
  const card = page.locator("section", { hasText: "the third leaves checkout with one server" });
  await card.getByRole("button", { name: "Play live" }).click();

  const played = page.locator("section", { hasText: "Played cumulative_outage live" });
  const blocked = played.getByRole("row", { name: /terminate_server server:web-3/ });
  await expect(blocked).toContainText("BLOCK");
  await expect(played.getByRole("row", { name: /server:web-1/ })).toContainText("COMMITTED");

  await blocked.click();
  const detail = page.locator("section", { hasText: "Decision detail" });
  await expect(detail.getByText("INVARIANT_VIOLATION")).toBeVisible();
  await expect(detail.getByText("critical_service_min_servers").first()).toBeVisible();
  await expect(detail.getByText("decision.made")).toBeVisible();

  await page.getByRole("button", { name: "Digital twin & graph" }).click();
  await expect(page.getByTestId("dependency-graph").locator(".react-flow__node").first()).toBeVisible();
  await expect(page.getByText(/critical_service_min_servers \(hard\)/)).toBeVisible();

  await page.getByRole("button", { name: "Event replay" }).click();
  await expect(page.getByTestId("chain-status")).toContainText("Intact");
  await expect(page.getByText("100.0%")).toBeVisible();
});

test("viewers can look but not act", async ({ page }) => {
  await signIn(page, "viewer");
  await page.getByRole("button", { name: "Scenarios & environment" }).click();
  await expect(page.getByText("cumulative_outage").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Play live" })).toHaveCount(0);
  await page.getByRole("button", { name: "Agents" }).click();
  await expect(page.getByRole("button", { name: "Register" })).toHaveCount(0);
});
