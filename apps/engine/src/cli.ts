#!/usr/bin/env node
/**
 * sentinel-engine run      start the engine (DNS + control plane)
 * sentinel-engine check    validate the environment, reach the API, inspect the local cache (no listeners)
 * sentinel-engine ca-generate --dir <dir> [--force]   create the root CA (CA_PASSPHRASE from the environment)
 * sentinel-engine version
 * Options: --env-file <path> loads variables from a .env-style file first (--env-file-if-exists: if present).
 */
import { existsSync } from "node:fs";
import { CA_KEY_BITS, CA_VALIDITY_YEARS, generateRootCa } from "./certs/ca.js";
import { loadEnv, EnvError } from "./config/env.js";
import { ApiClient } from "./control/api-client.js";
import { ENGINE_VERSION } from "./control/heartbeat.js";
import { LocalCache } from "./control/local-cache.js";
import { EXIT, runEngine } from "./main.js";

async function check(): Promise<number> {
    let env;
    try {
        env = loadEnv();
    } catch (err) {
        console.error(err instanceof EnvError ? err.message : err);
        return EXIT.BAD_ENV;
    }
    console.log(
        `environment ok: API_URL=${env.API_URL} DATA_DIR=${env.dataDir} DNS=${env.DNS_HOST}:${env.DNS_PORT ?? "(from API)"}`,
    );
    console.log(`token: ${env.ENGINE_API_TOKEN.length} characters`);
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
    switch (args[0] ?? "run") {
        case "run":
            return runEngine();
        case "check":
            return check();
        case "ca-generate":
            return caGenerate(args.slice(1));
        case "version":
        case "--version":
            console.log(ENGINE_VERSION);
            return EXIT.OK;
        default:
            console.error("usage: sentinel-engine [run|check|ca-generate|version] [--env-file <path>]");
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
