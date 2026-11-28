import { defineConfig } from "@playwright/test";

// Live end-to-end test against the deployed stack. Uses the installed Google Chrome (no browser download).
export default defineConfig({
  testDir: "e2e",
  outputDir: "test-results",
  timeout: 120_000,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: "http://localhost:5173", channel: "chrome", viewport: { width: 1200, height: 860 }, trace: "retain-on-failure" },
  webServer: { command: "npm run dev", url: "http://localhost:5173", reuseExistingServer: true, timeout: 60_000 },
});
