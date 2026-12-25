import { defineConfig } from "@playwright/test";

// Visual tests: `npm run test:visual` compares screenshots with the committed ones in e2e/visual.spec.ts-snapshots.
// After an intended design change: `npm run test:visual:update`, then look at the changed images before committing them.
// Set PW_CHROME to a Chrome/Chromium binary if Playwright's own browser is not installed (npx playwright install chromium).
export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  expect: { toHaveScreenshot: { maxDiffPixelRatio: 0.01, animations: "disabled" } },
  use: { baseURL: "http://127.0.0.1:5174", viewport: { width: 1440, height: 900 }, launchOptions: { executablePath: process.env.PW_CHROME || undefined, args: ["--no-sandbox"] } },
  webServer: { command: "npx vite --port 5174 --host 127.0.0.1", url: "http://127.0.0.1:5174", reuseExistingServer: !process.env.CI, timeout: 60_000 },
});
