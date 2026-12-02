#!/usr/bin/env node
/**
 * `pnpm demo`: the whole stack with simulated traffic, isolated from your real data.
 *
 *   1. DATA_DIR=data/demo (gitignored), with its own throwaway SESSION_SECRET / ENGINE_API_TOKEN
 *   2. sentinel-api db upgrade
 *   3. demo accounts demo-admin / demo-viewer (passwords generated once into data/demo/credentials.txt)
 *   4. API, fake engine at 15 events/s, Vite dev server, on 127.0.0.1 with the `api` / `web_dev`
 *      ports from shared/ports.json
 *
 * Never touches data/sentinel.db, the real engine, or the host's network settings.
 *
 * Options: --data-dir <path> (its folder name must be "demo"), --api-port, --web-port, --rate,
 *          --fresh (wipe the demo data first), --no-web, --no-engine
 */
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import concurrently from "concurrently";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORTS = JSON.parse(readFileSync(path.join(root, "shared", "ports.json"), "utf8"));
const { values: args } = parseArgs({
  options: {
    "data-dir": { type: "string", default: path.join(root, "data", "demo") },
    "api-port": { type: "string", default: String(PORTS.api) },
    "web-port": { type: "string", default: String(PORTS.web_dev) },
    rate: { type: "string", default: "15" },
    seed: { type: "string" },
    fresh: { type: "boolean", default: false },
    "no-web": { type: "boolean", default: false },
    "no-engine": { type: "boolean", default: false },
  },
});

const dataDir = path.resolve(root, args["data-dir"]);
if (path.basename(dataDir).toLowerCase() !== "demo") {
  console.error(`Refusing to run: the demo data directory must be a folder named "demo" (got ${dataDir}).`);
  process.exit(2);
}
if (args.fresh && existsSync(dataDir)) rmSync(dataDir, { recursive: true, force: true });
// A brand-new demo database gets a day of simulated history so the charts are not empty.
const freshDb = !existsSync(path.join(dataDir, "sentinel.db"));
mkdirSync(dataDir, { recursive: true });

// Throwaway secrets for the demo only (never the real .env values).
const secretsFile = path.join(dataDir, "demo-secrets.json");
let secrets;
try {
  secrets = JSON.parse(readFileSync(secretsFile, "utf8"));
} catch {
  secrets = {
    SESSION_SECRET: randomBytes(48).toString("base64url"),
    ENGINE_API_TOKEN: randomBytes(48).toString("base64url"),
  };
  writeFileSync(secretsFile, JSON.stringify(secrets, null, 2), { mode: 0o600 });
}

const apiUrl = `http://127.0.0.1:${args["api-port"]}`;
const webPort = args["web-port"];
const env = {
  ...process.env,
  ...secrets,
  DATA_DIR: dataDir,
  DATABASE_URL: `sqlite+aiosqlite:///${path.join(dataDir, "sentinel.db").replaceAll("\\", "/")}`,
  COOKIE_SECURE: "false",
  SCHEDULER_ENABLED: "true",
  ALLOWED_ORIGINS: [
    `http://127.0.0.1:${webPort}`,
    `http://localhost:${webPort}`,
    apiUrl,
    `http://localhost:${args["api-port"]}`,
  ].join(","),
  ENVIRONMENT: "development",
  LOG_LEVEL: process.env.LOG_LEVEL ?? "WARNING",
  SENTINEL_API_URL: apiUrl,
  SENTINEL_WEB_PORT: webPort,
  PYTHONUNBUFFERED: "1",
};

const uv = (cmd) => `uv --directory apps/api run ${cmd}`;
function step(title, command) {
  console.log(`\n▸ ${title}`);
  const result = spawnSync(command, { cwd: root, env, stdio: "inherit", shell: true });
  if (result.status !== 0) {
    console.error(`✗ ${title} failed (exit ${result.status})`);
    process.exit(result.status ?? 1);
  }
}

console.log(`SentinelProxy demo · data in ${path.relative(root, dataDir) || dataDir}`);
step("Migrating the demo database", uv("sentinel-api db upgrade"));
step("Preparing demo accounts", uv("sentinel-api demo-users"));

const commands = [
  {
    name: "api",
    command: uv(`sentinel-api serve --host 127.0.0.1 --port ${args["api-port"]}`),
    prefixColor: "cyan",
    env,
  },
];
if (!args["no-engine"]) {
  const seed = args.seed ? ` --seed ${args.seed}` : "";
  commands.push({
    name: "engine",
    command: `node scripts/wait-for.mjs ${apiUrl}/api/v1/health/ready && ${uv(
      `sentinel-api fake-engine --url ${apiUrl} --rate ${args.rate}${seed}${freshDb ? " --backfill-hours 24" : ""}`,
    )}`,
    prefixColor: "magenta",
    env,
  });
}
if (!args["no-web"]) {
  // A second, isolated stack (e.g. Playwright on another port) may run next to a normal `pnpm demo`;
  // Vite 8 refuses that by default, so bypass its per-project lock only for non-default ports.
  const lock = webPort === String(PORTS.web_dev) ? "" : " --bypass-lock";
  commands.push({ name: "web", command: `pnpm --filter @sentinel/web exec vite${lock}`, prefixColor: "green", env });
}

console.log(`\n  Dashboard  http://127.0.0.1:${webPort}${args["no-web"] ? " (disabled)" : ""}`);
console.log(`  API        ${apiUrl}/api/docs`);
console.log(`  Accounts   ${path.join(path.relative(root, dataDir), "credentials.txt")}\n`);

const { result } = concurrently(commands, { cwd: root, killOthersOn: ["failure", "success"], prefix: "name" });
result.then(
  () => process.exit(0),
  () => process.exit(1),
);
