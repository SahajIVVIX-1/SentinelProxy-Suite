/** The supervisor with fake children and a fake clock: crash → restore (dry run) → restart → give up. */
import { describe, expect, it } from "vitest";
import { type ChildHandle, Supervisor } from "../src/system/supervisor.js";
import type { RestoreReport } from "../src/system/restore.js";
import { silentLogger } from "../src/util/log.js";

type Exit = { code: number | null; signal: string | null };

function harness(exits: Exit[], failMode: "fail_open" | "fail_closed" = "fail_open") {
    let now = 0;
    const sleeps: number[] = [];
    const restores: string[] = [];
    const children: Array<{ stopRequested: boolean; killed: boolean; finish: (e: Exit) => void }> = [];
    const supervisor = new Supervisor({
        spawn: (): ChildHandle => {
            let finish!: (e: Exit) => void;
            const exited = new Promise<Exit>((r) => (finish = r));
            const c = { stopRequested: false, killed: false, finish };
            children.push(c);
            const planned = exits.shift();
            if (planned) setImmediate(() => finish(planned));
            return {
                exited,
                requestStop: () => {
                    c.stopRequested = true;
                    setImmediate(() => finish({ code: 0, signal: null }));
                },
                kill: () => {
                    c.killed = true;
                    finish({ code: null, signal: "SIGKILL" });
                },
            };
        },
        restore: async (): Promise<RestoreReport> => {
            restores.push(`restore@${now}`);
            return { source: "journal", changes: ["dns: Wi-Fi IPv4 127.0.0.1 → dhcp"], errors: [] };
        },
        failMode: async () => failMode,
        log: silentLogger,
        now: () => now,
        sleep: async (ms) => {
            sleeps.push(ms);
            now += ms;
        },
    });
    return { supervisor, sleeps, restores, children, advance: (ms: number) => (now += ms) };
}

describe("supervisor", () => {
    it("restores on every crash (fail_open), restarts with backoff, gives up after 5 crashes in 10 minutes", async () => {
        const crash = { code: 1, signal: null };
        const h = harness([crash, crash, crash, crash, crash, crash]);
        const code = await h.supervisor.run();
        expect(code).toBe(1);
        expect(h.supervisor.starts).toBe(5);
        expect(h.restores).toHaveLength(5);
        expect(h.sleeps).toEqual([1000, 2000, 4000, 8000]);
    });

    it("crashes spread over more than 10 minutes do not add up", async () => {
        const crash = { code: 1, signal: null };
        const h = harness([crash, crash, { code: 0, signal: null }]);
        // make each backoff look like 6 minutes so old crashes fall out of the window
        const s = h.supervisor as unknown as { o: { backoffMs: (n: number) => number } };
        s.o.backoffMs = () => 6 * 60_000;
        expect(await h.supervisor.run()).toBe(0);
        expect(h.supervisor.starts).toBe(3);
    });

    it("fail_closed: no restore on crash; restart continues", async () => {
        const h = harness(
            [
                { code: null, signal: "SIGKILL" },
                { code: 0, signal: null },
            ],
            "fail_closed",
        );
        expect(await h.supervisor.run()).toBe(0);
        expect(h.restores).toEqual([]);
        expect(h.supervisor.starts).toBe(2);
    });

    it("an invalid environment (exit 2) is not retried", async () => {
        const h = harness([{ code: 2, signal: null }]);
        expect(await h.supervisor.run()).toBe(2);
        expect(h.supervisor.starts).toBe(1);
        expect(h.restores).toHaveLength(1);
    });

    it("graceful stop asks the child over IPC, then makes sure the host is restored", async () => {
        const h = harness([]);
        const running = h.supervisor.run();
        await new Promise((r) => setImmediate(r));
        await h.supervisor.stop();
        expect(await running).toBe(0);
        expect(h.children[0]!.stopRequested).toBe(true);
        expect(h.restores).toHaveLength(1);
        await h.supervisor.stop(); // idempotent
    });

    it("kills a child that does not stop in time", async () => {
        const h = harness([]);
        const s = h.supervisor as unknown as { o: { stopTimeoutMs: number } };
        s.o.stopTimeoutMs = 20;
        const running = h.supervisor.run();
        await new Promise((r) => setImmediate(r));
        // the child ignores the stop request
        const child = h.children[0]!;
        const orig = child.finish;
        child.finish = () => {};
        void orig;
        const stop = (h.supervisor as unknown as { child: { requestStop: () => void } }).child;
        stop.requestStop = () => {};
        await h.supervisor.stop();
        expect(child.killed).toBe(true);
        expect(await running).toBe(0);
    });

    it("a failing restore is logged, not fatal", async () => {
        const h = harness([
            { code: 1, signal: null },
            { code: 0, signal: null },
        ]);
        (h.supervisor as unknown as { o: { restore: () => Promise<never> } }).o.restore = async () => {
            throw new Error("netsh failed");
        };
        expect(await h.supervisor.run()).toBe(0);
    });
});
