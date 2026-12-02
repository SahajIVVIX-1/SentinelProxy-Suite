#!/usr/bin/env node
/**
 * End-to-end check of the v2 engine against the real API (`pnpm e2e:engine`): DNS, the proxy and the
 * HTTPS dashboard gateway.
 *
 * Safety: everything runs on 127.0.0.1 with the dev ports from shared/ports.json (DNS 5959 UDP/TCP,
 * proxy 5960, gateway 5961/5962; the API on a random port) and a temporary DATA_DIR named "demo" with a temporary test CA (never data/certs). The
 * only DNS upstream is a local fake server and the only web destination a local HTTP server, so nothing
 * leaves this machine. The host driver is the dry run: no system setting (DNS adapters, proxy,
 * firewall, certificate store) is touched.
 *
 * Flow: API (temp DB) → engine token → engine (built from apps/engine) behind a small HTTP gateway that
 * can cut the SSE stream → checks:
 *   1. allowed query answered + dns_query event in /logs/dns within 3 s
 *   2. blocklist entry via the API → blocked within 3 s (SSE path)
 *   3. SSE blocked → a change is still applied within 35 s (30 s polling path)
 *   4. API killed → queries keep working, events spool → API restarted → spool replays, no duplicates
 *   5. a profile assigned to 127.0.0.1 blocks out of schedule
 *   6. /engine/status: online, no drift
 *   7. proxy (curl -x): allowed -> 200, blocklisted -> 403 + event, private destination -> 403
 *   8. gateway: HTTPS login via sentinel.local:<dev_gateway_https> -> Secure cookies, /auth/me, live WebSocket
 * Prints a JSON summary; exit code 1 if any check fails.
 */
import { execFile, spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import dgram from "node:dgram";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import tls from "node:tls";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORTS = JSON.parse(readFileSync(path.join(root, "shared", "ports.json"), "utf8"));
const DNS_PORT = PORTS.dev_dns;
const DNS_HOST = "127.0.0.1";
const PROXY_PORT = PORTS.dev_proxy;
const GATEWAY_HTTPS_PORT = PORTS.dev_gateway_https;
const GATEWAY_HTTP_PORT = PORTS.dev_gateway_http;
const results = {};
const failures = [];
const children = new Set();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...a) => console.log("[e2e]", ...a);

// ------------------------------------------------------------------ helpers

async function freePort() {
    return new Promise((resolve) => {
        const s = net.createServer();
        s.listen(0, "127.0.0.1", () => {
            const { port } = s.address();
            s.close(() => resolve(port));
        });
    });
}

async function assertPortFree(port) {
    const udp = dgram.createSocket("udp4");
    await new Promise((resolve, reject) => {
        udp.once("error", reject);
        udp.bind(port, DNS_HOST, resolve);
    }).catch(() => {
        throw new Error(`UDP ${DNS_HOST}:${port} is in use; stop whatever is listening there first`);
    });
    udp.close();
}

async function assertTcpFree(port) {
    await new Promise((resolve, reject) => {
        const s = net.createServer();
        s.once("error", () => reject(new Error(`TCP ${DNS_HOST}:${port} is in use; stop whatever is listening there first`)));
        s.listen(port, DNS_HOST, () => s.close(resolve));
    });
}

/** curl (Windows ships curl.exe), run asynchronously so the event loop keeps serving; status + body. */
function curl(args) {
    return new Promise((resolve) => {
        execFile("curl", ["-s", "-o", "-", "-w", "\n%{http_code}", "--max-time", "10", ...args], { encoding: "utf8" }, (err, stdout, stderr) => {
            const out = stdout ?? "";
            const i = out.lastIndexOf("\n");
            resolve({ status: Number(out.slice(i + 1)), body: out.slice(0, i), error: err ? stderr || err.message : null });
        });
    });
}

/** HTTPS through the engine's gateway as https://sentinel.local:<dev_gateway_https> (test CA trusted). */
function gatewayRequest(caPem, method, p, headers = {}, body) {
    return new Promise((resolve, reject) => {
        const req = https.request(
            {
                host: "127.0.0.1",
                port: GATEWAY_HTTPS_PORT,
                method,
                path: p,
                servername: "sentinel.local",
                ca: [caPem],
                agent: false,
                headers: { host: `sentinel.local:${GATEWAY_HTTPS_PORT}`, origin: `https://sentinel.local:${GATEWAY_HTTPS_PORT}`, ...headers },
            },
            (res) => {
                let text = "";
                res.on("data", (c) => (text += c));
                res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: text }));
            },
        );
        req.on("error", reject);
        req.end(body);
    });
}

/** Minimal WebSocket client through the gateway: handshake, one masked text frame, the first text frame back. */
function gatewayWebSocket(caPem, cookie, message) {
    return new Promise((resolve) => {
        const sock = tls.connect({ host: "127.0.0.1", port: GATEWAY_HTTPS_PORT, servername: "sentinel.local", ca: [caPem] });
        let status = 0;
        const done = (v) => {
            clearTimeout(timer);
            sock.destroy();
            resolve(v);
        };
        const timer = setTimeout(() => done({ status, reply: null }), 8000);
        let buf = Buffer.alloc(0);
        sock.on("error", () => done({ status, reply: null }));
        sock.on("secureConnect", () =>
            sock.write(
                [
                    "GET /api/v1/ws HTTP/1.1",
                    `Host: sentinel.local:${GATEWAY_HTTPS_PORT}`,
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                    `Sec-WebSocket-Key: ${randomBytes(16).toString("base64")}`,
                    "Sec-WebSocket-Version: 13",
                    `Origin: https://sentinel.local:${GATEWAY_HTTPS_PORT}`,
                    `Cookie: ${cookie}`,
                    "",
                    "",
                ].join("\r\n"),
            ),
        );
        sock.on("data", (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            if (!status) {
                const end = buf.indexOf("\r\n\r\n");
                if (end < 0) return;
                status = Number(buf.subarray(9, 12).toString());
                buf = buf.subarray(end + 4);
                if (status !== 101) return done({ status, reply: null });
                const payload = Buffer.from(message);
                const mask = randomBytes(4);
                const masked = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]));
                sock.write(Buffer.concat([Buffer.from([0x81, 0x80 | payload.length]), mask, masked]));
            }
            if (buf.length >= 2) {
                let len = buf[1] & 0x7f;
                let off = 2;
                if (len === 126) {
                    if (buf.length < 4) return;
                    len = buf.readUInt16BE(2);
                    off = 4;
                }
                if (buf.length >= off + len) done({ status, reply: buf.subarray(off, off + len).toString() });
            }
        });
    });
}

function check(name, ok, detail) {
    results[name] = detail;
    if (!ok) failures.push(`${name}: ${JSON.stringify(detail)}`);
    log(`${ok ? "PASS" : "FAIL"} ${name}`, JSON.stringify(detail));
}

/** Minimal DNS query encoder / response reader (avoids a dependency in this script). */
function encodeQuery(name, type = 1) {
    const id = randomBytes(2).readUInt16BE(0);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(id, 0);
    header.writeUInt16BE(0x0100, 2); // RD
    header.writeUInt16BE(1, 4);
    const labels = name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
    const tail = Buffer.alloc(5);
    tail.writeUInt16BE(type, 1);
    tail.writeUInt16BE(1, 3);
    return { id, buf: Buffer.concat([header, ...labels, tail]) };
}

function dnsAsk(name, timeoutMs = 2000) {
    const { id, buf } = encodeQuery(name);
    const sock = dgram.createSocket("udp4");
    return new Promise((resolve) => {
        const t = setTimeout(() => {
            sock.close();
            resolve({ ok: false, error: "timeout" });
        }, timeoutMs);
        sock.on("message", (msg) => {
            clearTimeout(t);
            sock.close();
            resolve({
                ok: msg.readUInt16BE(0) === id,
                rcode: msg.readUInt16BE(2) & 0x0f,
                answers: msg.readUInt16BE(6),
            });
        });
        sock.send(buf, DNS_PORT, DNS_HOST);
    });
}

async function until(fn, timeoutMs, stepMs = 100) {
    const started = Date.now();
    for (;;) {
        const v = await fn();
        if (v) return { value: v, seconds: (Date.now() - started) / 1000 };
        if (Date.now() - started > timeoutMs) return { value: null, seconds: (Date.now() - started) / 1000 };
        await sleep(stepMs);
    }
}

function killTree(child) {
    if (!child || child.exitCode !== null || child.killed) return;
    if (process.platform === "win32") spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    else child.kill("SIGTERM");
}

function start(name, command, args, env, cwd = root) {
    const child = spawn(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    children.add(child);
    const lines = [];
    const keep = (chunk) => {
        for (const line of String(chunk).split(/\r?\n/)) if (line.trim()) lines.push(line);
        if (lines.length > 400) lines.splice(0, lines.length - 400);
    };
    child.stdout.on("data", keep);
    child.stderr.on("data", keep);
    child.on("exit", () => children.delete(child));
    child.lines = lines;
    child.label = name;
    return child;
}

// ------------------------------------------------------------------ fake upstream (local only)

async function startFakeUpstream() {
    const udp = dgram.createSocket("udp4");
    let served = 0;
    udp.on("message", (msg, rinfo) => {
        if (msg.length < 12) return;
        served++;
        // parse the question name to answer NXDOMAIN for nx.*
        let off = 12;
        const labels = [];
        while (off < msg.length && msg[off] !== 0) {
            labels.push(msg.subarray(off + 1, off + 1 + msg[off]).toString());
            off += msg[off] + 1;
        }
        const qtype = msg.readUInt16BE(off + 1);
        const qEnd = off + 5;
        const nx = labels[0] === "nx";
        const out = Buffer.from(msg.subarray(0, qEnd));
        out.writeUInt16BE(0x8180 | (nx ? 3 : 0), 2); // QR RD RA (+NXDOMAIN)
        out.writeUInt16BE(0, 8);
        out.writeUInt16BE(0, 10);
        if (!nx && qtype === 1) {
            out.writeUInt16BE(1, 6);
            const rr = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 53]);
            udp.send(Buffer.concat([out, rr]), rinfo.port, rinfo.address);
        } else {
            out.writeUInt16BE(0, 6);
            udp.send(out, rinfo.port, rinfo.address);
        }
    });
    await new Promise((r) => udp.bind(0, "127.0.0.1", r));
    return { port: udp.address().port, served: () => served, close: () => udp.close() };
}

// ------------------------------------------------------------------ gateway (can cut the SSE stream)

function startGateway(targetPort) {
    const streams = new Set();
    const gw = {
        blockStream: false,
        blockHeartbeat: false,
        dropStreams() {
            for (const s of streams) s.destroy();
            streams.clear();
        },
    };
    gw.server = http.createServer((req, res) => {
        if (gw.blockHeartbeat && req.url.startsWith("/api/v1/engine/heartbeat")) {
            res.writeHead(503, { "content-type": "application/json" });
            res.end('{"error":{"code":"heartbeat_blocked","message":"blocked by the e2e gateway"}}');
            return;
        }
        if (gw.blockStream && req.url.startsWith("/api/v1/engine/stream")) {
            res.writeHead(503, { "content-type": "application/json" });
            res.end('{"error":{"code":"stream_blocked","message":"blocked by the e2e gateway"}}');
            return;
        }
        const upstream = http.request(
            { host: "127.0.0.1", port: targetPort, path: req.url, method: req.method, headers: req.headers, agent: false },
            (up) => {
                res.writeHead(up.statusCode ?? 502, up.headers);
                up.pipe(res);
                if (req.url.startsWith("/api/v1/engine/stream")) {
                    streams.add(res);
                    res.on("close", () => {
                        streams.delete(res);
                        up.destroy();
                    });
                }
            },
        );
        upstream.on("error", () => {
            if (!res.headersSent) res.writeHead(502);
            res.end();
        });
        req.pipe(upstream);
    });
    // WebSocket upgrades (the dashboard's live feed via the engine's HTTPS gateway) are relayed raw
    gw.server.on("upgrade", (req, socket, head) => {
        const up = net.connect(targetPort, "127.0.0.1", () => {
            const lines = [`${req.method} ${req.url} HTTP/1.1`];
            for (let i = 0; i < req.rawHeaders.length; i += 2) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
            up.write(`${lines.join("\r\n")}\r\n\r\n`);
            if (head.length) up.write(head);
            socket.pipe(up).pipe(socket);
        });
        const close = () => {
            up.destroy();
            socket.destroy();
        };
        up.on("error", close);
        socket.on("error", close);
    });
    return new Promise((resolve) =>
        gw.server.listen(0, "127.0.0.1", () => {
            gw.port = gw.server.address().port;
            resolve(gw);
        }),
    );
}

// ------------------------------------------------------------------ admin session

function makeSession(apiUrl) {
    let cookie = "";
    let csrf = "";
    async function call(method, p, body) {
        const res = await fetch(`${apiUrl}/api/v1${p}`, {
            method,
            headers: {
                cookie,
                ...(csrf && method !== "GET" ? { "x-csrf-token": csrf } : {}),
                ...(body ? { "content-type": "application/json" } : {}),
                origin: apiUrl,
            },
            body: body ? JSON.stringify(body) : undefined,
        });
        const text = await res.text();
        let json = null;
        try {
            json = text ? JSON.parse(text) : null;
        } catch {
            json = text;
        }
        if (!res.ok) throw new Error(`${method} ${p} → ${res.status} ${text.slice(0, 300)}`);
        return { res, json };
    }
    return {
        call,
        async login(username, password) {
            const res = await fetch(`${apiUrl}/api/v1/auth/login`, {
                method: "POST",
                headers: { "content-type": "application/json", origin: apiUrl },
                body: JSON.stringify({ username, password }),
            });
            if (!res.ok) throw new Error(`login failed: ${res.status}`);
            cookie = res.headers
                .getSetCookie()
                .map((c) => c.split(";")[0])
                .join("; ");
            csrf = (await res.json()).csrf_token;
        },
    };
}

// ------------------------------------------------------------------ main

const run = randomBytes(3).toString("hex");
const base = mkdtempSync(path.join(tmpdir(), "sentinel-e2e-engine-"));
const dataDir = path.join(base, "demo");
mkdirSync(dataDir, { recursive: true });
const apiPort = await freePort();
const apiUrl = `http://127.0.0.1:${apiPort}`;
const secrets = {
    SESSION_SECRET: randomBytes(48).toString("base64url"),
    ENGINE_API_TOKEN: randomBytes(48).toString("base64url"),
};
const apiEnv = {
    ...process.env,
    ...secrets,
    DATA_DIR: dataDir,
    DATABASE_URL: `sqlite+aiosqlite:///${path.join(dataDir, "sentinel.db").replaceAll("\\", "/")}`,
    COOKIE_SECURE: "false",
    SCHEDULER_ENABLED: "true",
    ALLOWED_ORIGINS: apiUrl,
    ENVIRONMENT: "development",
    LOG_LEVEL: "WARNING",
    PYTHONUNBUFFERED: "1",
};
const uvArgs = (...a) => ["--directory", "apps/api", "run", ...a];
let api = null;
let engine = null;
let gateway = null;
let upstream = null;
let site = null;

const startApi = async () => {
    api = start(
        "api",
        "uv",
        uvArgs("uvicorn", "--factory", "sentinel_api.main:create_app", "--host", "127.0.0.1", "--port", String(apiPort)),
        apiEnv,
    );
    const ready = await until(async () => {
        try {
            return (await fetch(`${apiUrl}/api/v1/health/ready`)).ok;
        } catch {
            return false;
        }
    }, 90_000, 300);
    if (!ready.value) throw new Error(`API did not start:\n${api.lines.slice(-30).join("\n")}`);
};

async function main() {
    await assertPortFree(DNS_PORT);
    for (const p of [DNS_PORT, PROXY_PORT, GATEWAY_HTTPS_PORT, GATEWAY_HTTP_PORT]) await assertTcpFree(p);
    log(`temp DATA_DIR ${dataDir}`);
    for (const cmd of [["sentinel-api", "db", "upgrade"], ["sentinel-api", "demo-users"]]) {
        const r = spawnSync("uv", uvArgs(...cmd), { cwd: root, env: apiEnv, encoding: "utf8" });
        if (r.status !== 0) throw new Error(`${cmd.join(" ")} failed: ${r.stderr}`);
    }
    const creds = Object.fromEntries(
        readFileSync(path.join(dataDir, "credentials.txt"), "utf8")
            .split(/\r?\n/)
            .filter((l) => /^demo-\w+: /.test(l))
            .map((l) => l.split(": ")),
    );
    log("building the engine");
    const build = spawnSync("pnpm --filter @sentinel/engine build", { cwd: root, encoding: "utf8", shell: true });
    if (build.status !== 0) throw new Error(`engine build failed: ${build.stdout}${build.stderr}`);

    // temporary test CA for the gateway (never the real one in data/certs)
    const caDir = path.join(base, "ca");
    const caPassphrase = randomBytes(24).toString("base64url");
    const caGen = spawnSync(process.execPath, [path.join(root, "apps/engine/dist/cli.js"), "ca-generate", "--dir", caDir], {
        env: { ...process.env, CA_PASSPHRASE: caPassphrase },
        encoding: "utf8",
    });
    if (caGen.status !== 0) throw new Error(`test CA failed: ${caGen.stderr}`);
    const caPem = readFileSync(path.join(caDir, "sentinel-root-ca.crt"), "utf8");

    // the only web destination: a local HTTP server
    site = http.createServer((req, res) => res.end(`site ok ${req.url}`));
    await new Promise((r) => site.listen(0, "127.0.0.1", r));
    const sitePort = site.address().port;

    await startApi();
    upstream = await startFakeUpstream();
    gateway = await startGateway(apiPort);
    const admin = makeSession(apiUrl);
    await admin.login("demo-admin", creds["demo-admin"]);

    // desired state for this test: DNS only, nothing applied to the host, one local upstream
    await admin.call("PATCH", "/system/settings", { set_system_dns_on_start: false, set_system_proxy_on_start: false });
    await admin.call("PATCH", "/proxy/settings", {
        enabled: true,
        port: PROXY_PORT,
        tls_interception: false,
        block_private_destinations: false, // the local test site is on 127.0.0.1; check 7 turns it back on
        allowed_connect_ports: [80, 443, sitePort],
    });
    await admin.call("PATCH", "/dns/settings", { block_response: "nxdomain", listen_port: DNS_PORT });
    for (const u of (await admin.call("GET", "/dns/upstreams")).json) {
        await admin.call("PATCH", `/dns/upstreams/${u.id}`, { enabled: false });
    }
    await admin.call("POST", "/dns/upstreams", { name: "e2e-local", address: "127.0.0.1", port: upstream.port, priority: 1 });

    const engineEnv = {
        ...process.env,
        API_URL: `http://127.0.0.1:${gateway.port}`,
        ENGINE_API_TOKEN: secrets.ENGINE_API_TOKEN,
        DATA_DIR: dataDir,
        DNS_HOST,
        DNS_PORT: String(DNS_PORT),
        ARP_ENABLED: "false",
        HEARTBEAT_SECONDS: "2",
        POLL_SECONDS: "30",
        EVENT_FLUSH_MS: "500",
        LOG_LEVEL: "info",
        PROXY_HOST: DNS_HOST,
        PROXY_PORT: String(PROXY_PORT),
        GATEWAY_ENABLED: "true",
        GATEWAY_HOST: DNS_HOST,
        GATEWAY_HTTPS_PORT: String(GATEWAY_HTTPS_PORT),
        GATEWAY_HTTP_PORT: String(GATEWAY_HTTP_PORT),
        CA_DIR: caDir,
        CA_PASSPHRASE: caPassphrase,
        SYSTEM_DRIVER: "dryrun",
        ENGINE_ENV: "development",
    };
    engine = start("engine", process.execPath, [path.join(root, "apps/engine/dist/cli.js"), "run"], engineEnv);
    const listening = await until(async () => (await dnsAsk(`warmup-${run}.example`, 500)).ok, 20_000, 200);
    if (!listening.value) throw new Error(`engine did not answer DNS:\n${engine.lines.slice(-30).join("\n")}`);

    const dnsLog = async (name) => {
        const { json } = await admin.call("GET", `/logs/dns?domain=${encodeURIComponent(name)}&limit=100`);
        return json.items.filter((e) => e.qname === name);
    };

    // 1. allowed query + event
    {
        const name = `allowed-${run}.example`;
        const r = await dnsAsk(name);
        const ev = await until(async () => (await dnsLog(name)).length > 0, 3000);
        check("allowed+event", r.ok && r.rcode === 0 && r.answers === 1 && !!ev.value, {
            rcode: r.rcode,
            answers: r.answers,
            event_seconds: ev.seconds,
        });
    }

    // 2. blocklist via the API → blocked (SSE path)
    {
        const name = `sse-${run}.example`;
        await admin.call("POST", "/blocklists/entries", { domains: [name], applies_to: "dns" });
        const t = await until(async () => (await dnsAsk(`www.${name}`)).rcode === 3, 3000, 50);
        check("blocklist_sse", !!t.value, { seconds: t.seconds });
    }

    // 7. proxy (curl -x): allowed, blocklisted, private destination
    {
        const proxy = ["-x", `http://127.0.0.1:${PROXY_PORT}`];
        const target = `http://127.0.0.1:${sitePort}/hello`;
        const allowed = await curl([...proxy, target]);
        const blockedHost = `blocked-${run}.e2e.test`;
        await admin.call("POST", "/blocklists/entries", { domains: [blockedHost], applies_to: "proxy" });
        const blocked = await until(async () => {
            const r = await curl([...proxy, `http://www.${blockedHost}:${sitePort}/`]);
            return r.status === 403 ? r : null;
        }, 5000, 100);
        const blockedEvent = await until(async () => {
            const { json } = await admin.call("GET", "/logs/proxy?limit=50");
            return json.items.find((e) => e.host === `www.${blockedHost}` && e.action === "blocked");
        }, 5000, 200);
        await admin.call("PATCH", "/proxy/settings", { block_private_destinations: true });
        const priv = await until(async () => {
            const r = await curl([...proxy, target]);
            return r.status === 403 ? r : null;
        }, 5000, 100);
        const tunnel = await curl([...proxy, "-p", `http://127.0.0.1:${sitePort}/`]); // CONNECT to loopback: refused
        check(
            "proxy_allowed_blocked_private",
            allowed.status === 200 &&
                allowed.body.includes("site ok") &&
                !!blocked.value?.body.includes("This site is blocked") &&
                !!blockedEvent.value &&
                !!priv.value?.body.includes("loopback") &&
                tunnel.status !== 200,
            {
                allowed: allowed.status,
                blocked: blocked.value?.status ?? null,
                blocked_event: blockedEvent.value ? { action: blockedEvent.value.action, reason: blockedEvent.value.reason } : null,
                private_destination: priv.value?.status ?? null,
                connect_to_loopback: tunnel.status || "refused",
                curl_error: allowed.error,
            },
        );
    }

    // 8. HTTPS dashboard via the gateway: login, Secure cookies, live WebSocket
    {
        const login = await gatewayRequest(
            caPem,
            "POST",
            "/api/v1/auth/login",
            { "content-type": "application/json" },
            JSON.stringify({ username: "demo-admin", password: creds["demo-admin"] }),
        );
        const cookies = login.headers["set-cookie"] ?? [];
        const secure = cookies.length === 2 && cookies.every((c) => /;\s*secure/i.test(c));
        const jar = cookies.map((c) => c.split(";")[0]).join("; ");
        const me = await gatewayRequest(caPem, "GET", "/api/v1/auth/me", { cookie: jar });
        const ws = await gatewayWebSocket(caPem, jar, JSON.stringify({ action: "subscribe", channels: ["live.dns"] }));
        const redirect = await curl(["-H", "Host: sentinel.local", `http://127.0.0.1:${GATEWAY_HTTP_PORT}/`]);
        check(
            "gateway_login_cookie_ws",
            login.status === 200 && secure && me.status === 200 && ws.status === 101 && /"subscribed"/.test(ws.reply ?? ""),
            {
                login: login.status,
                secure_cookies: secure,
                me: me.status,
                websocket: ws.status,
                ws_reply: ws.reply?.slice(0, 80) ?? null,
                http_to_https_redirect: redirect.status,
            },
        );
    }

    // 3. SSE blocked → polling fallback (30 s). Heartbeats are blocked too: their acks carry the desired
    //    versions and would otherwise trigger the re-fetch before the poller does.
    {
        gateway.blockStream = true;
        gateway.blockHeartbeat = true;
        gateway.dropStreams();
        await sleep(500);
        const name = `poll-${run}.example`;
        const changedAt = Date.now();
        await admin.call("POST", "/blocklists/entries", { domains: [name], applies_to: "dns" });
        const t = await until(async () => (await dnsAsk(name)).rcode === 3, 35_000, 250);
        check("polling_fallback", !!t.value, { seconds: (Date.now() - changedAt) / 1000 });
        gateway.blockStream = false;
        gateway.blockHeartbeat = false;
    }

    // 4. API down → queries keep working, events spool → restart → replay, no duplicates
    {
        killTree(api);
        await until(async () => {
            try {
                await fetch(`${apiUrl}/api/v1/health/live`);
                return false;
            } catch {
                return true;
            }
        }, 15_000);
        const names = Array.from({ length: 20 }, (_, i) => `spool-${i}-${run}.example`);
        const answers = await Promise.all(names.map((n) => dnsAsk(n)));
        const answered = answers.filter((a) => a.ok && a.rcode === 0 && a.answers === 1).length;
        const spoolDir = path.join(dataDir, "engine-spool");
        const spooled = await until(() => existsSync(spoolDir) && readdirSync(spoolDir).some((f) => f.endsWith(".ndjson")), 15_000);
        await startApi();
        const replayed = await until(async () => {
            const counts = await Promise.all(names.map(async (n) => (await dnsLog(n)).length));
            return counts.every((c) => c >= 1) ? counts : null;
        }, 60_000, 500);
        await sleep(2000); // give a duplicate the chance to show up
        const counts = await Promise.all(names.map(async (n) => (await dnsLog(n)).length));
        const dupes = counts.filter((c) => c > 1).length;
        const spoolLeft = existsSync(spoolDir) ? readdirSync(spoolDir).filter((f) => f.endsWith(".ndjson")).length : 0;
        check("api_down_spool_replay", answered === 20 && !!spooled.value && !!replayed.value && dupes === 0, {
            answered_while_down: answered,
            spooled: !!spooled.value,
            replay_seconds: replayed.seconds,
            events: counts.reduce((a, b) => a + b, 0),
            duplicates: dupes,
            spool_files_left: spoolLeft,
        });
    }

    // 5. schedule: a profile assigned to 127.0.0.1 whose only window is on another weekday
    {
        const days = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        const other = days[(new Date().getUTCDay() + 3) % 7];
        const { json: profile } = await admin.call("POST", "/policies/profiles", {
            name: `e2e-sched-${run}`,
            schedule: { [other]: [{ start: "10:00", end: "11:00" }] },
            timezone: "UTC",
            out_of_schedule_action: "block",
        });
        await admin.call("POST", "/policies/assignments", { ip: "127.0.0.1", label: "e2e loopback", profile_id: profile.id });
        const name = `sched-${run}.example`;
        const t = await until(async () => (await dnsAsk(name)).rcode === 3, 5000, 100);
        const ev = await until(async () => (await dnsLog(name)).find((e) => e.reason === "schedule"), 5000);
        check("schedule_block", !!t.value && !!ev.value, {
            seconds: t.seconds,
            reason: ev.value?.reason,
            rule: ev.value?.rule,
            profile: ev.value?.profile,
        });
    }

    // 6. heartbeat: online, no drift
    {
        const st = await until(async () => {
            const { json } = await admin.call("GET", "/engine/status");
            return json.online && json.drift.length === 0 ? json : null;
        }, 15_000, 500);
        const last = st.value ?? (await admin.call("GET", "/engine/status")).json;
        check("heartbeat_no_drift", !!st.value, {
            online: last.online,
            drift: last.drift,
            applied_config_version: last.applied_config_version,
            applied_blocklist_versions: last.applied_blocklist_versions,
        });
    }
    results.upstream_queries = upstream.served();
}

let exitCode = 0;
try {
    await main();
} catch (err) {
    failures.push(String(err?.stack ?? err));
    console.error(err);
    if (engine?.lines) console.error(`--- engine log (tail) ---\n${engine.lines.slice(-25).join("\n")}`);
} finally {
    killTree(engine);
    killTree(api);
    for (const c of children) killTree(c);
    gateway?.server.closeAllConnections?.();
    gateway?.server.close();
    upstream?.close();
    site?.close();
    await sleep(500);
    try {
        rmSync(base, { recursive: true, force: true });
    } catch {
        /* Windows may hold the DB briefly */
    }
    console.log(JSON.stringify({ ok: failures.length === 0, results, failures }, null, 2));
    exitCode = failures.length ? 1 : 0;
}
process.exitCode = exitCode;
