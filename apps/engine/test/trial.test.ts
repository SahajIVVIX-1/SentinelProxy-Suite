/**
 * Trial mode (Step 6c): every new host change must be confirmed in time or it is undone. Dry-run driver,
 * temp DATA_DIRs and a fake clock only; nothing here touches the real host.
 */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DryRunDriver, type DryRunHost } from "../src/system/dryrun.js";
import { Journal } from "../src/system/journal.js";
import { type HostDesired, HostReconciler } from "../src/system/reconciler.js";
import { type ChildHandle, Supervisor } from "../src/system/supervisor.js";
import { secondsLeft, TrialStore } from "../src/system/trial.js";
import { silentLogger } from "../src/util/log.js";

let dir: string;
let now: number;
let store: TrialStore;
let journal: Journal;
let driver: DryRunDriver;
let original: DryRunHost;
let reconciler: HostReconciler;

const clock = () => new Date(now);
const desired = (over: Partial<HostDesired> = {}): HostDesired => ({
    systemDns: true,
    systemProxy: false,
    killSwitch: "off",
    failMode: "fail_open",
    dnsPort: 53,
    proxyPort: 5954,
    proxyBypass: ["sentinel.local"],
    enginePath: "C:\\node.exe",
    ...over,
});
const wifi = () => driver.host.adapters.find((a) => a.name === "Wi-Fi")!;

beforeEach(() => {
    dir = mkdtempSync(path.join(tmpdir(), "sentinel-trial-"));
    now = Date.parse("2026-12-02T10:00:00Z");
    journal = new Journal(path.join(dir, "host-state"));
    store = new TrialStore(journal.dir, 180, clock);
    driver = new DryRunDriver(null);
    original = structuredClone(driver.host);
    reconciler = new HostReconciler({
        driver,
        journal,
        log: silentLogger,
        selfTest: async () => null,
        now: clock,
        trial: store,
    });
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("trial store", () => {
    it("starts a trial, keeps it on confirm, forgets parts that are turned off", async () => {
        let d = await store.gate({ dns: "a" });
        expect(d).toMatchObject({ started: ["dns"], suppressed: [], expiredNow: [] });
        expect(secondsLeft(d.pending!, clock())).toBe(180);
        now += 60_000;
        d = await store.gate({ dns: "a" });
        expect(d.started).toEqual([]);
        expect(secondsLeft(d.pending!, clock())).toBe(120);
        expect(await store.confirm("wrong-id")).toBeNull();
        expect(await store.confirm(d.pending!.id)).toEqual(["dns"]);
        d = await store.gate({ dns: "a" });
        expect(d.pending).toBeNull();
        // a changed configuration of a confirmed part is a new trial
        d = await store.gate({ dns: "b" });
        expect(d.started).toEqual(["dns"]);
        // nothing wanted: the file goes away
        await store.gate({});
        expect(await store.load()).toBeNull();
    });

    it("expires: the part stays undone until it is turned off and on again", async () => {
        const first = await store.gate({ dns: "a" });
        now += 180_000;
        let d = await store.gate({ dns: "a" });
        expect(d).toMatchObject({ expiredNow: ["dns"], suppressed: ["dns"], pending: null });
        expect(await store.confirm(first.pending!.id)).toBeNull(); // too late
        now += 3_600_000;
        d = await store.gate({ dns: "a" });
        expect(d).toMatchObject({ expiredNow: [], suppressed: ["dns"] });
        await store.gate({}); // turned off
        d = await store.gate({ dns: "a" }); // and on again: a new trial
        expect(d.started).toEqual(["dns"]);
    });

    it("tracks parts separately; a joining part restarts the countdown", async () => {
        const a = await store.gate({ dns: "a" });
        await store.confirm(a.pending!.id);
        now += 10_000;
        const b = await store.gate({ dns: "a", proxy: "p" });
        expect(b.pending!.parts).toEqual(["proxy"]);
        now += 100_000;
        const c = await store.gate({ dns: "a", proxy: "p", killSwitch: "full" });
        expect(c.pending!.parts).toEqual(["proxy", "killSwitch"]);
        expect(c.pending!.id).toBe(b.pending!.id);
        expect(secondsLeft(c.pending!, clock())).toBe(180);
        now += 181_000;
        const d = await store.gate({ dns: "a", proxy: "p", killSwitch: "full" });
        expect(d.suppressed).toEqual(["proxy", "killSwitch"]); // DNS stays: it was confirmed
    });

    it("confirmation requests from another process are taken once", async () => {
        expect(await store.takeRequest()).toBeNull();
        await store.requestConfirm("t-1");
        expect(await store.takeRequest()).toBe("t-1");
        expect(await store.takeRequest()).toBeNull();
    });

    it("a damaged trial file never keeps changes applied", async () => {
        const a = await store.gate({ dns: "a" });
        await store.confirm(a.pending!.id);
        writeFileSync(store.file, "{ not json");
        expect((await store.gate({ dns: "a" })).started).toEqual(["dns"]);
        await store.confirm();
        writeFileSync(store.file, JSON.stringify({ version: 1, confirmed: "nope" }));
        expect((await store.gate({ dns: "a" })).started).toEqual(["dns"]);
    });
});

describe("reconciler in trial mode", () => {
    it("applies on trial, then undoes the change when the deadline passes", async () => {
        let st = await reconciler.reconcile(desired());
        expect(st.systemDnsApplied).toBe(true);
        expect(st.trial?.parts).toEqual(["dns"]);
        expect(wifi().dns.v4).toEqual({ mode: "static", servers: ["127.0.0.1"] });
        now += 179_000;
        st = await reconciler.reconcile(desired());
        expect(st.systemDnsApplied).toBe(true);
        now += 1_000;
        st = await reconciler.reconcile(desired());
        expect(st.systemDnsApplied).toBe(false);
        expect(st.trial).toBeNull();
        expect(driver.host).toEqual(original);
        expect(await journal.load()).toBeNull();
        expect(st.drift).toEqual([
            expect.objectContaining({
                field: "trial.dns",
                message: expect.stringContaining("not confirmed"),
            }),
        ]);
        // later reconciles keep it undone (no re-apply loop)
        now += 600_000;
        st = await reconciler.reconcile(desired());
        expect(driver.host).toEqual(original);
        // off and on again: a new trial
        await reconciler.reconcile(desired({ systemDns: false }));
        st = await reconciler.reconcile(desired());
        expect(st.trial?.parts).toEqual(["dns"]);
        expect(wifi().dns.v4).toEqual({ mode: "static", servers: ["127.0.0.1"] });
    });

    it("keeps confirmed changes; an expired proxy trial does not undo confirmed DNS", async () => {
        let st = await reconciler.reconcile(desired());
        expect(await reconciler.confirm(st.trial!.id)).toEqual(["dns"]);
        expect(reconciler.status.trial).toBeNull();
        now += 1_000_000;
        st = await reconciler.reconcile(desired());
        expect(st.systemDnsApplied).toBe(true);
        expect(st.trial).toBeNull();

        st = await reconciler.reconcile(desired({ systemProxy: true }));
        expect(st.trial?.parts).toEqual(["proxy"]);
        expect(driver.host.winInet).toMatchObject({ enable: true, server: "127.0.0.1:5954" });
        now += 180_000;
        st = await reconciler.reconcile(desired({ systemProxy: true }));
        expect(driver.host.winInet).toEqual(original.winInet);
        expect(driver.host.winHttp).toEqual(original.winHttp);
        expect(wifi().dns.v4).toEqual({ mode: "static", servers: ["127.0.0.1"] });
        expect(st.systemProxyApplied).toBe(false);
        expect(st.drift.map((d) => d.field)).toEqual(["trial.proxy"]);
    });

    it("confirm without an id keeps whatever is pending; nothing pending is null", async () => {
        expect(await reconciler.confirm()).toBeNull();
        await reconciler.reconcile(desired({ systemProxy: true }));
        expect(await reconciler.confirm()).toEqual(["dns", "proxy"]);
    });

    it("a DNS listener off port 53 starts no trial", async () => {
        const st = await reconciler.reconcile(desired({ dnsPort: 5959 }));
        expect(st.trial).toBeNull();
        expect(await store.load()).toBeNull();
    });
});

describe("supervisor trial watchdog", () => {
    type Exit = { code: number | null; signal: string | null };

    it("kills a stuck engine and restores the host once the trial is overdue", async () => {
        let t = 0;
        let deadline: number | null = null;
        const restores: string[] = [];
        const kills: number[] = [];
        let spawned = 0;
        let stop!: () => Promise<void>;
        const supervisor = new Supervisor({
            spawn: (): ChildHandle => {
                spawned++;
                let finish!: (e: Exit) => void;
                const exited = new Promise<Exit>((r) => (finish = r));
                if (spawned === 2) setImmediate(() => void stop()); // the restarted engine: stop cleanly
                return {
                    exited,
                    requestStop: () => setImmediate(() => finish({ code: 0, signal: null })),
                    kill: () => {
                        kills.push(t);
                        finish({ code: null, signal: "SIGKILL" });
                    },
                };
            },
            restore: async () => {
                restores.push(`restore@${t}`);
                return { source: "journal", changes: [], errors: [] };
            },
            failMode: async () => "fail_closed", // the watchdog restores even with fail_closed
            log: silentLogger,
            now: () => t,
            sleep: async () => {},
            trialDeadline: async () => deadline,
            trialGraceMs: 30_000,
            trialCheckMs: 5,
        });
        stop = () => supervisor.stop();
        const run = supervisor.run();
        await new Promise((r) => setTimeout(r, 30));
        expect(kills).toEqual([]); // no trial
        deadline = 100_000;
        t = 120_000;
        await new Promise((r) => setTimeout(r, 30));
        expect(kills).toEqual([]); // within the grace period
        t = 131_000;
        expect(await run).toBe(0);
        expect(kills).toEqual([131_000]);
        expect(supervisor.trialKills).toBe(1);
        expect(restores[0]).toBe("restore@131000");
        expect(spawned).toBe(2); // restarted after the watchdog
    });
});
