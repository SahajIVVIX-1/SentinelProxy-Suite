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
import { Journal } from "./system/journal.js";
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
    });
    for (const sig of ["SIGINT", "SIGTERM", "SIGBREAK"] as const)
        process.on(sig, () => void supervisor.stop());
    log.info({ hostDriver: kind, dataDir }, "supervisor started");
    return supervisor.run();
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
        case "ca-generate":
            return caGenerate(args.slice(1));
        case "version":
        case "--version":
            console.log(ENGINE_VERSION);
            return EXIT.OK;
        default:
            console.error(
                "usage: sentinel-engine [run|supervise|restore|check|ca-generate|version] [--dev | --production] [--env-file <path>]",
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
