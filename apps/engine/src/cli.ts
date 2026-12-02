#!/usr/bin/env node
/**
 * sentinel-engine run [--dev]     start the engine (DNS, proxy, gateway, host reconciler)
 *                                  --dev: the dev_* ports from shared/ports.json, dry-run host
 * sentinel-engine supervise [--dev | --production]
 *                                  run the engine as a child; restore the host on a crash (fail_open),
 *                                  restart with backoff, give up after 5 crashes in 10 minutes
 * sentinel-engine restore [--emergency] [--dry-run]
 *                                  put the host back from DATA_DIR/host-state/journal.json; --emergency
 *                                  without a journal: DHCP DNS everywhere, proxy off, rules removed
 * sentinel-engine stop             graceful stop of a running `supervise` (host restored per fail_mode)
 * sentinel-engine confirm [<id>]   keep the host changes on trial (otherwise undone at the deadline)
 * sentinel-engine status           host state (read-only): journal, trial, adapters' DNS, proxies
 * sentinel-engine check            validate the environment, reach the API, inspect the local cache
 * sentinel-engine ca-generate --dir <dir> [--force]   create the root CA (CA_PASSPHRASE)
 * sentinel-engine version
 * Options: --env-file <path> loads variables from a .env-style file first (--env-file-if-exists: if present).
 */
import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CA_KEY_BITS, CA_VALIDITY_YEARS, generateRootCa } from "./certs/ca.js";
import { DEV_DEFAULTS, EnvError, loadEnv } from "./config/env.js";
import { ApiClient } from "./control/api-client.js";
import { ENGINE_VERSION } from "./control/heartbeat.js";
import { LocalCache } from "./control/local-cache.js";
import { EXIT, runEngine } from "./main.js";
import { DryRunDriver } from "./system/dryrun.js";
import type { HostDriver } from "./system/driver.js";
import { describeDns, selectAdapters } from "./system/driver.js";
import { Journal } from "./system/journal.js";
import { PART_LABEL, secondsLeft, TrialStore } from "./system/trial.js";
import { RunDir } from "./system/stop-request.js";
import { emergencyReset, type RestoreReport, restoreFromJournal } from "./system/restore.js";
import { type ChildHandle, Supervisor } from "./system/supervisor.js";
import { type Command, execRunner, formatCommand, planningRunner, WindowsDriver } from "./system/windows.js";
import { createLogger } from "./util/log.js";

function applyDevDefaults(): void {
    for (const [k, v] of Object.entries(DEV_DEFAULTS)) if (!process.env[k]) process.env[k] = v;
}

async function check(): Promise<number> {
    let env;
    try {
        env = loadEnv();
    } catch (err) {
        console.error(err instanceof EnvError ? err.message : err);
        return EXIT.BAD_ENV;
    }
    console.log(
        `environment ok: API_URL=${env.API_URL} DATA_DIR=${env.dataDir} DNS=${env.DNS_HOST}:${env.DNS_PORT ?? "(from API)"} ` +
            `proxy=${env.PROXY_HOST}:${env.PROXY_PORT ?? "(from API)"} gateway=${env.GATEWAY_ENABLED ? `${env.GATEWAY_HTTPS_PORT ?? "(from API)"}/${env.GATEWAY_HTTP_PORT ?? "(from API)"}` : "off"} ` +
            `host driver=${env.systemDriver}`,
    );
    console.log(`token: ${env.ENGINE_API_TOKEN.length} characters`);
    console.log(
        `CA: ${env.caDir} (passphrase ${env.CA_PASSPHRASE ? `${env.CA_PASSPHRASE.length} characters` : "not set"})`,
    );
    let ok = true;
    const client = new ApiClient({ baseUrl: env.API_URL, token: env.ENGINE_API_TOKEN, timeoutMs: 5000 });
    try {
        const res = await client.getConfig();
        if (res.status === 200) {
            const s = res.snapshot;
            console.log(
                `api ok: config version ${s.version}, ${s.dns.upstreams.length} upstream(s), DNS ${s.dns.settings.enabled ? "enabled" : "disabled"} on port ${s.dns.settings.listen_port}`,
            );
        }
    } catch (err) {
        ok = false;
        console.error(`api unreachable: ${err instanceof Error ? err.message : String(err)}`);
    }
    const cache = new LocalCache(env.dataDir);
    const cached = await cache.loadConfig();
    console.log(
        cached
            ? `local cache: config version ${cached.snapshot.version} saved ${cached.savedAt}`
            : "local cache: empty",
    );
    for (const t of ["dns", "proxy"] as const) {
        const list = await cache.loadBlocklist(t);
        console.log(`local cache: ${t} blocklist ${list ? `version ${list.version}` : "missing"}`);
    }
    const journal = await Journal.forDataDir(env.dataDir, env.systemDriver)
        .load()
        .catch(() => null);
    console.log(`host journal: ${journal ? `present (since ${journal.createdAt})` : "none"}`);
    if (!ok && cached) console.log("the engine would start from the local cache");
    return ok || cached ? EXIT.OK : EXIT.FAILURE;
}

/** Create the local root CA (encrypted key). Never overwrites without --force; touches no system setting. */
async function caGenerate(args: string[]): Promise<number> {
    const dirIdx = args.indexOf("--dir");
    const dir = dirIdx >= 0 ? args[dirIdx + 1] : undefined;
    const passphrase = process.env.CA_PASSPHRASE ?? "";
    if (!dir) {
        console.error("ca-generate needs --dir <directory>");
        return EXIT.BAD_ENV;
    }
    if (passphrase.length < 16) {
        console.error(
            "CA_PASSPHRASE must be set (at least 16 characters); run `pnpm secrets:generate` first",
        );
        return EXIT.BAD_ENV;
    }
    try {
        console.log(`Generating RSA-${CA_KEY_BITS} root CA (valid ${CA_VALIDITY_YEARS} years)...`);
        const ca = await generateRootCa({ dir, passphrase, force: args.includes("--force") });
        console.log("SentinelProxy root CA created");
        console.log(`   Certificate : ${ca.certPath}`);
        console.log(`   Private key : ${ca.keyPath} (encrypted PKCS#8, AES-256)`);
        console.log(`   SHA-256     : ${ca.fingerprint256}`);
        console.log(`   SHA-1       : ${ca.fingerprint1} (Windows "Thumbprint")`);
        console.log(
            "Next: install the certificate on clients (docs/certificates.md). Never share the .key file.",
        );
        return EXIT.OK;
    } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        return EXIT.FAILURE;
    }
}

function printReport(report: RestoreReport, planned: Command[] | null): void {
    const verb = planned ? "would change" : "changed";
    if (report.changes.length) {
        console.log(`${report.source === "emergency" ? "Emergency reset" : "Restore from journal"} ${verb}:`);
        for (const c of report.changes) console.log(`  - ${c}`);
    } else console.log("Nothing to change: the host already matches.");
    for (const e of report.errors) console.error(`  ! ${e}`);
    if (planned) {
        console.log(planned.length ? "Commands that would run:" : "No commands would run.");
        for (const c of planned) console.log(`  ${formatCommand(c)}`);
    }
}

/** `restore [--emergency] [--dry-run]`: always the real Windows host (or a plan of it with --dry-run). */
async function restore(args: string[]): Promise<number> {
    const dryRun = args.includes("--dry-run");
    const emergency = args.includes("--emergency");
    if (process.platform !== "win32") {
        console.error("restore manages Windows settings and only runs on Windows");
        return EXIT.FAILURE;
    }
    const dataDir = path.resolve(process.env.DATA_DIR || "data");
    const planned: Command[] = [];
    const driver: HostDriver = new WindowsDriver(dryRun ? planningRunner(planned) : execRunner);
    if (!dryRun && !(await driver.isElevated())) {
        console.error("restore changes system settings: run it from an elevated (Administrator) terminal");
        return EXIT.FAILURE;
    }
    const real = Journal.forDataDir(dataDir, "windows");
    // a dry run works on a copy, so the real journal is never modified
    let journal = real;
    let scratch: string | null = null;
    if (dryRun && existsSync(real.file)) {
        scratch = mkdtempSync(path.join(tmpdir(), "sentinel-restore-plan-"));
        cpSync(real.file, path.join(scratch, "journal.json"));
        journal = new Journal(scratch);
    }
    try {
        const j = await journal.load();
        let report: RestoreReport;
        if (j) {
            console.log(`Journal: ${real.file} (saved ${j.createdAt})`);
            report = await restoreFromJournal(driver, journal);
        } else if (emergency) {
            console.log(
                "No journal: emergency reset (DHCP DNS on every adapter, system proxy off, rules removed)",
            );
            report = await emergencyReset(driver, dryRun ? undefined : real);
        } else {
            console.log(`No journal at ${real.file}: nothing to restore.`);
            console.log(
                "Use `restore --emergency` to reset DNS to DHCP, turn the system proxy off and remove SentinelProxy firewall rules.",
            );
            return EXIT.OK;
        }
        printReport(report, dryRun ? planned : null);
        return report.errors.length ? EXIT.FAILURE : EXIT.OK;
    } finally {
        if (scratch) rmSync(scratch, { recursive: true, force: true });
    }
}

function trialSeconds(): number {
    const n = Number(process.env.HOST_TRIAL_SECONDS ?? 180);
    return Number.isInteger(n) && n >= 0 ? n : 180;
}

/** The real host's trial store (the Windows driver's host-state directory). */
function realTrial(): TrialStore {
    const dataDir = path.resolve(process.env.DATA_DIR || "data");
    return new TrialStore(Journal.forDataDir(dataDir, "windows").dir, trialSeconds());
}

/** `confirm [<id>]`: ask the running engine to keep the host changes on trial. */
async function confirm(args: string[]): Promise<number> {
    const trial = realTrial();
    const pending = await trial.pending();
    if (!pending) {
        console.log("No host changes are waiting for confirmation.");
        return EXIT.OK;
    }
    const id = args[0] ?? pending.id;
    if (id !== pending.id) {
        console.error(`The pending trial is ${pending.id}, not ${id}.`);
        return EXIT.FAILURE;
    }
    const left = secondsLeft(pending);
    if (left <= 0) {
        console.error("Too late: the deadline has passed and the engine is undoing these changes.");
        return EXIT.FAILURE;
    }
    await trial.requestConfirm(id);
    // the engine takes the request within a second and records the parts as confirmed
    for (let i = 0; i < 50; i++) {
        await new Promise((r) => setTimeout(r, 200));
        const t = await trial.load();
        if (t?.pending?.id !== id) {
            const kept = pending.parts.filter((p) => t?.confirmed[p] !== undefined);
            if (kept.length === pending.parts.length) {
                console.log(`Kept: ${kept.map((p) => PART_LABEL[p]).join(", ")}.`);
                return EXIT.OK;
            }
            console.error("The trial ended without confirmation (expired?). Check `sentinel-engine status`.");
            return EXIT.FAILURE;
        }
    }
    console.error(
        `The engine did not take the confirmation (is it running?). It undoes the changes in ${secondsLeft(pending)} s.`,
    );
    return EXIT.FAILURE;
}

/** `status`: read-only view of what SentinelProxy changed on this computer. */
async function status(): Promise<number> {
    if (process.platform !== "win32") {
        console.error("status reads Windows settings and only runs on Windows");
        return EXIT.FAILURE;
    }
    const dataDir = path.resolve(process.env.DATA_DIR || "data");
    const journal = Journal.forDataDir(dataDir, "windows");
    const trial = realTrial();
    const driver = new WindowsDriver(execRunner);
    const j = await journal.load().catch((err: unknown) => {
        console.error(`journal unreadable: ${err instanceof Error ? err.message : String(err)}`);
        return null;
    });
    console.log(
        j
            ? `Journal: ${journal.file} (since ${j.createdAt}): SentinelProxy has changed this computer`
            : "Journal: none (SentinelProxy has not changed this computer)",
    );
    console.log(`Fail mode on engine death: ${await journal.loadFailMode()}`);
    const t = await trial.load();
    const p = await trial.pending();
    if (p)
        console.log(
            `Trial: ${p.parts.map((x) => PART_LABEL[x]).join(", ")} waiting for confirmation, ` +
                `${secondsLeft(p)} s left (id ${p.id}); run \`sentinel-engine confirm\` to keep`,
        );
    else console.log("Trial: nothing waiting for confirmation");
    const listParts = (o: Record<string, string | undefined> | undefined) =>
        Object.keys(o ?? {})
            .map((k) => PART_LABEL[k as keyof typeof PART_LABEL])
            .join(", ") || "none";
    console.log(`Confirmed: ${listParts(t?.confirmed)}; undone (not confirmed): ${listParts(t?.reverted)}`);
    const adapters = await driver.listAdapters();
    const managed = new Set(selectAdapters(adapters, []).map((a) => a.guid));
    for (const a of adapters.filter((x) => x.status === "Up" || managed.has(x.guid)))
        console.log(
            `Adapter ${a.name}${managed.has(a.guid) ? " (managed)" : ""}: IPv4 DNS ${describeDns(a.dns.v4)}, IPv6 DNS ${describeDns(a.dns.v6)}`,
        );
    const inet = await driver.getWinInetProxy();
    console.log(
        `WinINET proxy: ${inet.enable ? `on ${inet.server ?? ""}` : "off"}${inet.autoConfigUrl ? ` (PAC ${inet.autoConfigUrl})` : ""}`,
    );
    const http = await driver.getWinHttpProxy();
    console.log(`WinHTTP proxy: ${http.mode === "proxy" ? http.server : http.mode}`);
    const rules = (await driver.listFirewallRules()).filter((r) => r.name.startsWith("SentinelProxy-"));
    console.log(`Firewall rules (SentinelProxy-*): ${rules.length}`);
    return EXIT.OK;
}

/** `supervise`: the engine as a child process, restarted and host-restored by the Supervisor. */
async function supervise(forwarded: string[]): Promise<number> {
    const log = createLogger(process.env.LOG_LEVEL?.toLowerCase() === "debug" ? "debug" : "info").child({
        component: "supervisor",
    });
    const dataDir = path.resolve(process.env.DATA_DIR || "data");
    const production = process.env.ENGINE_ENV === "production";
    const kind =
        process.env.SYSTEM_DRIVER === "windows" || (production && process.env.SYSTEM_DRIVER !== "dryrun")
            ? "windows"
            : "dryrun";
    const driver: HostDriver = kind === "windows" ? new WindowsDriver() : new DryRunDriver(log);
    const journal = Journal.forDataDir(dataDir, kind);
    const cli = fileURLToPath(import.meta.url);
    const spawnChild = (): ChildHandle => {
        const child = spawn(process.execPath, [...process.execArgv, cli, "run", ...forwarded], {
            stdio: ["inherit", "inherit", "inherit", "ipc"],
            windowsHide: true,
        });
        return {
            exited: new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal }))),
            requestStop: () => (child.connected ? child.send({ type: "stop" }) : child.kill()),
            kill: () => child.kill(),
        };
    };
    const supervisor = new Supervisor({
        spawn: spawnChild,
        restore: () => restoreFromJournal(driver, journal),
        failMode: () => journal.loadFailMode(),
        log,
        trialDeadline: async () => {
            if (trialSeconds() === 0) return null;
            const p = await new TrialStore(journal.dir, trialSeconds()).pending();
            return p ? Date.parse(p.deadline) : null;
        },
    });
    for (const sig of ["SIGINT", "SIGTERM", "SIGBREAK"] as const)
        process.on(sig, () => void supervisor.stop());
    const run = new RunDir(dataDir);
    await run.announce({ pid: process.pid, startedAt: new Date().toISOString(), hostDriver: kind });
    const poll = setInterval(() => {
        void run.takeStopRequest().then((yes) => {
            if (!yes) return;
            log.info("stop requested (`sentinel-engine stop`)");
            void supervisor.stop();
        });
    }, 1000);
    poll.unref();
    log.info({ hostDriver: kind, dataDir, pid: process.pid }, "supervisor started");
    try {
        return await supervisor.run();
    } finally {
        clearInterval(poll);
        await run.clear().catch(() => {});
    }
}

/** `stop`: ask the running supervisor to stop gracefully and wait until it has. */
async function stop(): Promise<number> {
    const run = new RunDir(path.resolve(process.env.DATA_DIR || "data"));
    const info = await run.running();
    if (!info) {
        console.log("No running supervisor (nothing to stop).");
        return EXIT.OK;
    }
    await run.requestStop();
    console.log(`Stop requested (supervisor pid ${info.pid}, host driver ${info.hostDriver}); waiting...`);
    for (let i = 0; i < 120; i++) {
        await new Promise((r) => setTimeout(r, 500));
        if (!(await run.running())) {
            console.log("Stopped. Check the host with `sentinel-engine status`.");
            return EXIT.OK;
        }
    }
    console.error(
        "The supervisor is still running after 60 s. Check its log; `sentinel-engine restore` if needed.",
    );
    return EXIT.FAILURE;
}

async function main(argv: string[]): Promise<number> {
    const args = [...argv];
    for (const flag of ["--env-file", "--env-file-if-exists"]) {
        const idx = args.indexOf(flag);
        if (idx < 0) continue;
        const file = args[idx + 1];
        if (!file) {
            console.error(`${flag} needs a path`);
            return EXIT.BAD_ENV;
        }
        if (flag === "--env-file" || existsSync(file)) process.loadEnvFile(file);
        args.splice(idx, 2);
    }
    if (args.includes("--production")) {
        args.splice(args.indexOf("--production"), 1);
        process.env.ENGINE_ENV ??= "production"; // real host driver, configured ports (the scheduled task)
    }
    const dev = args.includes("--dev");
    if (dev) {
        args.splice(args.indexOf("--dev"), 1);
        applyDevDefaults();
    }
    switch (args[0] ?? "run") {
        case "run":
            return runEngine();
        case "supervise":
            return supervise([]);
        case "restore":
            return restore(args.slice(1));
        case "check":
            return check();
        case "stop":
            return stop();
        case "confirm":
            return confirm(args.slice(1));
        case "status":
            return status();
        case "ca-generate":
            return caGenerate(args.slice(1));
        case "version":
        case "--version":
            console.log(ENGINE_VERSION);
            return EXIT.OK;
        default:
            console.error(
                "usage: sentinel-engine [run|supervise|stop|restore|confirm|status|check|ca-generate|version] [--dev | --production] [--env-file <path>]",
            );
            return EXIT.BAD_ENV;
    }
}

main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err: unknown) => {
        console.error(err);
        process.exit(EXIT.FAILURE);
    },
);
