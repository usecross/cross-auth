import { defineConfig } from "@playwright/test"

import { type FrameworkName, frameworks } from "./frameworks/frameworks.js"

// The shared browser contract, run once per framework example app against a
// local Google emulator. See README.md; the legacy FastAPI + SPA suite keeps
// its own playwright.config.js.
export default defineConfig<object, { framework: FrameworkName }>({
  testDir: "./frameworks",
  globalSetup: "./global-setup.ts",
  outputDir: "./test-results/frameworks",
  workers: process.env.CI ? 2 : 4,
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI
    ? [
        ["list"],
        [
          "html",
          { open: "never", outputFolder: "playwright-report/frameworks" },
        ],
      ]
    : "list",
  // CI sets E2E_VIDEO for its second pass over the specs a pull request changes.
  use: {
    trace: "retain-on-failure",
    video: process.env.E2E_VIDEO ? "on" : "off",
  },
  projects: (Object.keys(frameworks) as FrameworkName[]).map((name) => ({
    name,
    testMatch: ["contract/**/*.spec.ts", `${name}/**/*.spec.ts`],
    use: { framework: name },
  })),
})
