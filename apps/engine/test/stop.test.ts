/**
 * `sentinel-engine stop`: graceful stop of a running supervisor from another process (Windows has no
 * cross-console SIGTERM). Temp DATA_DIR, dry-run host driver, an API that is not there.
 */
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { RunDir } from "../src/system/stop-request.js";

let dir: string;
beforeEach(() => {
    dir = mkdtempSync(path.join(tmpdir(), "sentinel-stop-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const CLI = path.join(import.meta.dirname, "..", "src", "cli.ts");

function cli(args: string[], env: Record<string, string>) {
    const child = spawn(process.execPath, ["--import", "tsx", CLI, ...args], {
        env: { ...process.env, ...env },
        stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (d: Buffer) => (out += d.toString()));
    child.stderr.on("data", (d: Buffer) => (out += d.toString()));
    const exited = new Promise<number | null>((r) => child.once("exit", (code) => r(code)));
    return { child, exited, output: () => out };
}

describe("run dir", () => {
    it("announces, detects a dead supervisor, takes a stop request once", async () => {
        const run = new RunDir(dir);
        expect(await run.running()).toBeNull();
        await run.requestStop(); // stale request from before the start ...
        await run.announce({ pid: process.pid, startedAt: "now", hostDriver: "dryrun" });
        expect(await run.takeStopRequest()).toBe(false); // ... is dropped
        expect((await run.running())?.pid).toBe(process.pid);
        expect(await run.running(() => false)).toBeNull();
        await run.requestStop();
        expect(await run.takeStopRequest()).toBe(true);
        expect(await run.takeStopRequest()).toBe(false);
        await run.clear();
        expect(existsSync(run.infoFile)).toBe(false);
    });
});

describe("sentinel-engine stop", () => {
    it("stops a running supervisor gracefully (exit 0) and reports when nothing runs", async () => {
        const env = {
            DATA_DIR: dir,
            API_URL: "http://127.0.0.1:9", // nothing there: the engine waits for a configuration
            ENGINE_API_TOKEN: "x".repeat(40),
            LOG_LEVEL: "info",
            SYSTEM_DRIVER: "dryrun",
            ENGINE_ENV: "development",
        };
        const sup = cli(["supervise", "--dev"], env);
        const run = new RunDir(dir);
        for (let i = 0; i < 100 && !(await run.running()); i++) await new Promise((r) => setTimeout(r, 100));
        expect(await run.running()).not.toBeNull();
        await new Promise((r) => setTimeout(r, 1500)); // let the child engine start
        const stop = cli(["stop"], env);
        expect(await stop.exited).toBe(0);
        expect(stop.output()).toContain("Stopped.");
        expect(await sup.exited).toBe(0);
        expect(sup.output()).toContain("stop requested");
        expect(sup.output()).toContain("engine stopped; supervisor exiting");
        expect(await run.running()).toBeNull();
        const again = cli(["stop"], env);
        expect(await again.exited).toBe(0);
        expect(again.output()).toContain("No running supervisor");
    }, 30_000);
});
