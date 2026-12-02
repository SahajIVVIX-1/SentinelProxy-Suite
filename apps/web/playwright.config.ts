import { readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { defineConfig, devices } from "@playwright/test";

/**
 * E2E runs against the real demo stack (API + fake engine + Vite) on separate ports with a
 * throwaway DATA_DIR, started by scripts/demo.mjs. Set E2E_REUSE=1 to use an already running
 * `pnpm demo` on the default ports instead.
 */
const PORTS = JSON.parse(
    readFileSync(path.resolve(import.meta.dirname, "../../shared/ports.json"), "utf8"),
) as { api: number; api_e2e: number; web_dev: number; web_e2e: number };
const reuse = process.env.E2E_REUSE === "1";
// The throwaway stack: web_e2e for Vite, api_e2e for its API.
const apiPort = reuse ? PORTS.api : PORTS.api_e2e;
const webPort = reuse ? PORTS.web_dev : PORTS.web_e2e;
export const E2E_DATA_DIR = reuse
    ? path.resolve(import.meta.dirname, "../../data/demo")
    : (process.env.E2E_DATA_DIR ?? path.join(os.tmpdir(), "sentinel-e2e", "demo"));
process.env.E2E_DATA_DIR = E2E_DATA_DIR;

const root = path.resolve(import.meta.dirname, "../..");

export default defineConfig({
    testDir: "e2e",
    timeout: 45_000,
    expect: { timeout: 15_000 },
    fullyParallel: false,
    workers: 1,
    retries: 0,
    reporter: [["list"]],
    use: {
        baseURL: `http://127.0.0.1:${webPort}`,
        trace: "retain-on-failure",
        colorScheme: "dark",
    },
    projects: [
        {
            name: "e2e",
            testIgnore: /screenshots\.spec\.ts/,
            use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
        },
        { name: "screenshots", testMatch: /screenshots\.spec\.ts/, use: { ...devices["Desktop Chrome"] } },
    ],
    webServer: reuse
        ? undefined
        : {
              command: `node scripts/demo.mjs --fresh --data-dir "${E2E_DATA_DIR}" --api-port ${apiPort} --web-port ${webPort} --rate 25 --seed 7`,
              cwd: root,
              // Through the Vite proxy: ready only when both the UI and the API are up.
              url: `http://127.0.0.1:${webPort}/api/v1/health/ready`,
              timeout: 180_000,
              reuseExistingServer: false,
              stdout: "ignore",
              stderr: "pipe",
          },
});
