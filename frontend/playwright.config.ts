import { defineConfig } from "@playwright/test";
import { fileURLToPath } from "node:url";

// End-to-end runs start their own API and dev server on separate ports with their own data
// directory, so they never touch a developer's running servers or data.
export const DATA_DIR = fileURLToPath(new URL("./e2e/.data", import.meta.url));
const python =
  process.env.AGENTSHIELD_PYTHON ??
  (process.platform === "win32" ? "..\\backend\\.venv\\Scripts\\python.exe" : "python");

export default defineConfig({
  testDir: "e2e",
  timeout: 60_000,
  retries: 0,
  workers: 1,
  // CI installs Playwright's Chromium; locally PW_CHANNEL=msedge reuses an installed browser.
  use: { baseURL: "http://127.0.0.1:3701", trace: "retain-on-failure", channel: process.env.PW_CHANNEL },
  webServer: [
    {
      command: `"${python}" -m agentshield.cli serve`,
      cwd: "../backend",
      url: "http://127.0.0.1:8701/api/v1/health",
      env: { AGENTSHIELD_DATA_DIR: DATA_DIR, AGENTSHIELD_PORT: "8701", AGENTSHIELD_CORS_ORIGINS: "http://127.0.0.1:3701" },
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: "npx vite --host 127.0.0.1",
      url: "http://127.0.0.1:3701",
      env: { AGENTSHIELD_WEB_PORT: "3701", AGENTSHIELD_API: "http://127.0.0.1:8701" },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
