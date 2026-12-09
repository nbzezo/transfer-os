// UI tests on the mock backend (P3-7). Run: npm run test:e2e. Browser install: see README.
import { defineConfig, devices } from "@playwright/test";

const PORT = 1430; // not 1420, so a running `npm run dev` / `tauri dev` does not clash

export default defineConfig({
  testDir: "e2e",
  timeout: 180_000, // a whole walk waits for the mock scan and transfer timers
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    ...devices["Desktop Chrome"],
    baseURL: `http://localhost:${PORT}`,
    viewport: { width: 1100, height: 720 }, // size of the mockups in docs/screenshots
    locale: "vi-VN",
    trace: "retain-on-failure",
    actionTimeout: 10_000,
  },
  webServer: {
    command: `npm run dev -- --port ${PORT} --strictPort --bypass-lock`, // may run beside `npm run dev`
    url: `http://localhost:${PORT}`,
    reuseExistingServer: !process.env.CI,
  },
});
