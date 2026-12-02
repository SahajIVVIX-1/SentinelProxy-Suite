/**
 * The gateway in front of the REAL API (apps/api via uv) with a temporary DATA_DIR named "demo" and a
 * temporary test CA: HTTPS login through the gateway sets Secure cookies, the API sees the client
 * address from X-Forwarded-For, and the live WebSocket connects with the dashboard origin.
 * Skipped when `uv` is not available. Everything listens on 127.0.0.1 with random ports.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import tls from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DomainMatcher } from "../src/blocklist/matcher.js";
import { compileConfig } from "../src/config/compiled.js";
import { Gateway } from "../src/gateway/gateway.js";
import { silentLogger } from "../src/util/log.js";
import { makeSnapshot } from "./helpers/fake-api.js";
import { makeCa } from "./helpers/net.js";
import { wsHandshake } from "./helpers/ws.js";

const repo = path.resolve(import.meta.dirname, "..", "..", "..");
const uvOk = spawnSync("uv", ["--version"], { encoding: "utf8" }).status === 0;

let base: string;
let api: ChildProcess | null = null;
let gw: Gateway;
let caPem: string;
let port: number;
let creds: Record<string, string>;

const freePort = () =>
    new Promise<number>((resolve) => {
        const s = net.createServer().listen(0, "127.0.0.1", () => {
            const p = (s.address() as net.AddressInfo).port;
            s.close(() => resolve(p));
        });
    });

function request(
    method: string,
    p: string,
    headers: Record<string, string> = {},
    body?: string,
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
    return new Promise((resolve, reject) => {
        const req = https.request(
            {
                host: "127.0.0.1",
                port,
                method,
                path: p,
                servername: "sentinel.local",
                ca: [caPem],
                agent: false,
                headers: {
                    host: `sentinel.local:${port}`,
                    origin: `https://sentinel.local:${port}`,
                    ...headers,
                },
            },
            (res) => {
                let text = "";
                res.on("data", (c: Buffer) => (text += c.toString()));
                res.on("end", () =>
                    resolve({ status: res.statusCode ?? 0, headers: res.headers, body: text }),
                );
            },
        );
        req.on("error", reject);
        req.end(body);
    });
}

describe.skipIf(!uvOk)("gateway → real API", () => {
    beforeAll(async () => {
        base = mkdtempSync(path.join(tmpdir(), "sentinel-gw-api-"));
        const dataDir = path.join(base, "demo");
        mkdirSync(dataDir, { recursive: true });
        const apiPort = await freePort();
        const env = {
            ...process.env,
            SESSION_SECRET: randomBytes(48).toString("base64url"),
            ENGINE_API_TOKEN: randomBytes(48).toString("base64url"),
            DATA_DIR: dataDir,
            DATABASE_URL: `sqlite+aiosqlite:///${path.join(dataDir, "sentinel.db").replaceAll("\\", "/")}`,
            COOKIE_SECURE: "false",
            SCHEDULER_ENABLED: "false",
            ALLOWED_ORIGINS: `http://127.0.0.1:${apiPort}`,
            ENVIRONMENT: "development",
            LOG_LEVEL: "WARNING",
        };
        for (const cmd of [
            ["sentinel-api", "db", "upgrade"],
            ["sentinel-api", "demo-users"],
        ]) {
            const r = spawnSync("uv", ["--directory", "apps/api", "run", ...cmd], {
                cwd: repo,
                env,
                encoding: "utf8",
            });
            if (r.status !== 0) throw new Error(`${cmd.join(" ")} failed: ${r.stderr}`);
        }
        creds = Object.fromEntries(
            readFileSync(path.join(dataDir, "credentials.txt"), "utf8")
                .split(/\r?\n/)
                .filter((l) => /^demo-\w+: /.test(l))
                .map((l) => l.split(": ") as [string, string]),
        );
        api = spawn(
            "uv",
            [
                "--directory",
                "apps/api",
                "run",
                "uvicorn",
                "--factory",
                "sentinel_api.main:create_app",
                "--host",
                "127.0.0.1",
                "--port",
                String(apiPort),
            ],
            { cwd: repo, env, stdio: "ignore", windowsHide: true },
        );
        const until = Date.now() + 90_000;
        for (;;) {
            try {
                if ((await fetch(`http://127.0.0.1:${apiPort}/api/v1/health/ready`)).ok) break;
            } catch {
                // starting
            }
            if (Date.now() > until) throw new Error("API did not start");
            await new Promise((r) => setTimeout(r, 300));
        }
        const ca = await makeCa(path.join(base, "ca"));
        caPem = ca.certPem;
        const config = compileConfig(makeSnapshot({}) as never);
        gw = new Gateway({
            issuer: ca.issuer,
            apiUrl: `http://127.0.0.1:${apiPort}`,
            state: () => ({ config, dnsBlocklist: DomainMatcher.fromDomains([]) }),
            lanIp: () => null,
            log: silentLogger,
        });
        await gw.start("127.0.0.1", 0, null);
        port = gw.ports().https!;
    }, 180_000);

    afterAll(async () => {
        await gw?.stop();
        if (api?.pid && api.exitCode === null) {
            if (process.platform === "win32")
                spawnSync("taskkill", ["/pid", String(api.pid), "/T", "/F"], { stdio: "ignore" });
            else api.kill();
        }
        if (base) rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
    });

    it("logs in over HTTPS through the gateway: Secure cookies, client IP from X-Forwarded-For, live WebSocket", async () => {
        const [username, password] =
            Object.entries(creds).find(([u]) => u === "demo-admin") ?? Object.entries(creds)[0]!;
        const login = await request(
            "POST",
            "/api/v1/auth/login",
            { "content-type": "application/json", "x-forwarded-for": "6.6.6.6" },
            JSON.stringify({ username, password }),
        );
        expect(login.status).toBe(200);
        const cookies = login.headers["set-cookie"] as string[];
        expect(cookies.length).toBe(2);
        expect(cookies.every((c) => /;\s*Secure/i.test(c))).toBe(true);
        const body = JSON.parse(login.body) as { session: { ip: string }; csrf_token: string };
        expect(body.session.ip).toBe("127.0.0.1"); // the gateway's view of the client, not the spoofed header
        const jar = cookies.map((c) => c.split(";")[0]).join("; ");

        const me = await request("GET", "/api/v1/auth/me", { cookie: jar });
        expect(me.status).toBe(200);
        expect(JSON.parse(me.body).user.username).toBe(username);

        const socket = tls.connect({ host: "127.0.0.1", port, servername: "sentinel.local", ca: [caPem] });
        await new Promise((r) => socket.once("secureConnect", r));
        const ws = await wsHandshake(socket, "/api/v1/ws", {
            Host: `sentinel.local:${port}`,
            Origin: `https://sentinel.local:${port}`,
            Cookie: jar,
        });
        expect(ws.status).toBe(101);
        ws.send(JSON.stringify({ action: "subscribe", channels: ["live.dns"] }));
        expect(JSON.parse(await ws.next())).toMatchObject({ type: "subscribed" });
        ws.close();

        // a foreign origin is still refused by the API
        const other = tls.connect({ host: "127.0.0.1", port, servername: "sentinel.local", ca: [caPem] });
        await new Promise((r) => other.once("secureConnect", r));
        const denied = await wsHandshake(other, "/api/v1/ws", {
            Host: `sentinel.local:${port}`,
            Origin: "https://evil.example",
            Cookie: jar,
        });
        expect(denied.status).not.toBe(101);
        denied.close();
    }, 60_000);
});
