/**
 * The dashboard gateway against a local fake API (127.0.0.1, random ports, a temporary test CA):
 * reverse proxy with X-Forwarded-*, WebSocket upgrades, block pages for other hosts, HTTP → HTTPS.
 */
import { X509Certificate } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import path from "node:path";
import tls from "node:tls";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DomainMatcher } from "../src/blocklist/matcher.js";
import type { LeafIssuer } from "../src/certs/leaf.js";
import { compileConfig } from "../src/config/compiled.js";
import { Gateway } from "../src/gateway/gateway.js";
import { silentLogger } from "../src/util/log.js";
import { makeSnapshot } from "./helpers/fake-api.js";
import { closeServer, listen, makeCa, upgradeEcho } from "./helpers/net.js";

let dir: string;
let ca: { certPem: string; issuer: LeafIssuer };
beforeAll(async () => {
    dir = mkdtempSync(path.join(tmpdir(), "sentinel-gateway-"));
    ca = await makeCa(path.join(dir, "ca"));
}, 60_000);
afterAll(() => rmSync(dir, { recursive: true, force: true }));

interface Got {
    status: number;
    headers: http.IncomingHttpHeaders;
    body: string;
    cert?: tls.PeerCertificate;
}

function httpsGet(
    port: number,
    host: string,
    p: string,
    opts: {
        servername?: string | null;
        headers?: Record<string, string>;
        method?: string;
        body?: string;
    } = {},
): Promise<Got> {
    return new Promise((resolve, reject) => {
        const req = https.request(
            {
                host: "127.0.0.1",
                port,
                path: p,
                method: opts.method ?? "GET",
                ...(opts.servername === null ? {} : { servername: opts.servername ?? host }),
                // we connect to 127.0.0.1 but check the certificate against the name we asked for
                checkServerIdentity: (_h: string, cert: tls.PeerCertificate) =>
                    tls.checkServerIdentity(host, cert),
                headers: { host: `${host}:${port}`, ...opts.headers },
                ca: [ca.certPem],
                agent: false,
            },
            (res) => {
                let body = "";
                const cert = (res.socket as tls.TLSSocket).getPeerCertificate();
                res.on("data", (c: Buffer) => (body += c.toString()));
                res.on("end", () =>
                    resolve({ status: res.statusCode ?? 0, headers: res.headers, body, cert }),
                );
            },
        );
        req.on("error", reject);
        req.end(opts.body);
    });
}

function httpGet(port: number, host: string, p: string): Promise<Got> {
    return new Promise((resolve, reject) => {
        http.get({ host: "127.0.0.1", port, path: p, headers: { host }, agent: false }, (res) => {
            let body = "";
            res.on("data", (c: Buffer) => (body += c.toString()));
            res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
        }).on("error", reject);
    });
}

let api: http.Server;
let apiPort: number;
let gw: Gateway;
let ports: { https: number; http: number };

beforeEach(async () => {
    api = http.createServer((req, res) => {
        let body = "";
        req.on("data", (c: Buffer) => (body += c.toString()));
        req.on("end", () => {
            res.writeHead(200, {
                "content-type": "application/json",
                "set-cookie": "sp_session=abc; HttpOnly; Secure; SameSite=Strict",
            });
            res.end(JSON.stringify({ url: req.url, method: req.method, headers: req.headers, body }));
        });
    });
    api.on("upgrade", upgradeEcho);
    apiPort = await listen(api);
    const config = compileConfig(makeSnapshot({}) as never);
    gw = new Gateway({
        issuer: ca.issuer,
        apiUrl: `http://127.0.0.1:${apiPort}`,
        state: () => ({ config, dnsBlocklist: DomainMatcher.fromDomains(["ads.example"]) }),
        lanIp: () => "192.168.1.5",
        log: silentLogger,
    });
    await gw.start("127.0.0.1", 0, 0);
    ports = gw.ports() as { https: number; http: number };
});
afterEach(async () => {
    await gw.stop();
    await closeServer(api);
});

describe("gateway", () => {
    it("serves the dashboard host over HTTPS with a CA-signed certificate (hostname + LAN IP)", async () => {
        const r = await httpsGet(ports.https, "sentinel.local", "/api/v1/health/ready?x=1");
        expect(r.status).toBe(200);
        const seen = JSON.parse(r.body);
        expect(seen.url).toBe("/api/v1/health/ready?x=1");
        const san = new X509Certificate(r.cert!.raw).subjectAltName ?? "";
        expect(san).toContain("DNS:sentinel.local");
        expect(san).toContain("IP Address:192.168.1.5");
        expect(r.headers["set-cookie"]?.[0]).toContain("Secure");
        expect(gw.counters.gateway_dashboard).toBe(1);
    });

    it("sets X-Forwarded-For/-Proto/-Host and drops client-supplied forwarding headers", async () => {
        const r = await httpsGet(ports.https, "sentinel.local", "/api/v1/auth/login", {
            method: "POST",
            body: '{"u":1}',
            headers: {
                "x-forwarded-for": "6.6.6.6",
                "x-real-ip": "6.6.6.6",
                forwarded: "for=6.6.6.6",
                "x-forwarded-proto": "http",
                "content-type": "application/json",
            },
        });
        const h = JSON.parse(r.body).headers as Record<string, string>;
        expect(h["x-forwarded-for"]).toBe("127.0.0.1");
        expect(h["x-forwarded-proto"]).toBe("https");
        expect(h["x-forwarded-host"]).toBe(`sentinel.local:${ports.https}`);
        expect(h["x-real-ip"]).toBeUndefined();
        expect(h.forwarded).toBeUndefined();
        expect(JSON.parse(r.body).body).toBe('{"u":1}');
    });

    it("also serves the dashboard by LAN IP and to clients without SNI", async () => {
        const byIp = await httpsGet(ports.https, "192.168.1.5", "/", { servername: null });
        expect(byIp.status).toBe(200);
        expect(byIp.cert?.subject.CN).toBe("sentinel.local");
    });

    it("answers other hosts (DNS block_page mode) with the block page, using their own certificate", async () => {
        const r = await httpsGet(ports.https, "x.ads.example", "/some/page");
        expect(r.status).toBe(403);
        expect(r.cert?.subject.CN).toBe("x.ads.example");
        expect(r.body).toContain("This site is blocked");
        expect(r.body).toContain("The site is on a blocklist");
        expect(r.body).toContain(`https://sentinel.local:${ports.https}/`);
        const stale = await httpsGet(ports.https, "no-longer-blocked.test", "/");
        expect(stale.status).toBe(403);
        expect(stale.body).toContain("no-longer-blocked.test");
        expect(gw.counters.gateway_block_pages).toBe(2);
    });

    it("redirects the dashboard host from HTTP to HTTPS and shows block pages to others", async () => {
        const r = await httpGet(ports.http, "sentinel.local", "/login?next=%2F");
        expect(r.status).toBe(301);
        expect(r.headers.location).toBe(`https://sentinel.local:${ports.https}/login?next=%2F`);
        const other = await httpGet(ports.http, "ads.example", "/");
        expect(other.status).toBe(403);
        expect(other.body).toContain("ads.example");
    });

    it("proxies WebSocket upgrades to the API; refuses them for other hosts", async () => {
        const t = tls.connect({
            host: "127.0.0.1",
            port: ports.https,
            servername: "sentinel.local",
            ca: [ca.certPem],
        });
        await new Promise((r) => t.once("secureConnect", r));
        t.write(
            "GET /api/v1/ws HTTP/1.1\r\nHost: sentinel.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        );
        const head = await new Promise<string>((r) => t.once("data", (d: Buffer) => r(d.toString())));
        expect(head).toContain("101 Switching Protocols");
        const echo = new Promise<string>((r) => t.once("data", (d: Buffer) => r(d.toString())));
        t.write("frame-bytes");
        expect(await echo).toBe("frame-bytes");
        t.destroy();

        const o = tls.connect({
            host: "127.0.0.1",
            port: ports.https,
            servername: "evil.test",
            ca: [ca.certPem],
        });
        await new Promise((r) => o.once("secureConnect", r));
        o.write("GET / HTTP/1.1\r\nHost: evil.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
        const denied = await new Promise<string>((r) => o.once("data", (d: Buffer) => r(d.toString())));
        expect(denied).toContain("403");
        o.destroy();
    });

    it("shows an error page when the API is down", async () => {
        await closeServer(api);
        const r = await httpsGet(ports.https, "sentinel.local", "/");
        expect(r.status).toBe(502);
        expect(r.body).toContain("console is not reachable");
        const t = tls.connect({
            host: "127.0.0.1",
            port: ports.https,
            servername: "sentinel.local",
            ca: [ca.certPem],
        });
        await new Promise((r2) => t.once("secureConnect", r2));
        t.write(
            "GET /api/v1/ws HTTP/1.1\r\nHost: sentinel.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
        expect(await new Promise<string>((r2) => t.once("data", (d: Buffer) => r2(d.toString())))).toContain(
            "502",
        );
        t.destroy();
        expect(gw.counters.gateway_errors).toBeGreaterThanOrEqual(2);
    });

    it("follows a dashboard hostname change", async () => {
        let hostname = "sentinel.local";
        const base = makeSnapshot({});
        const g = new Gateway({
            issuer: ca.issuer,
            apiUrl: `http://127.0.0.1:${apiPort}`,
            state: () => ({
                config: compileConfig({
                    ...base,
                    system: { ...base.system, dashboard_hostname: hostname },
                } as never),
                dnsBlocklist: DomainMatcher.fromDomains([]),
            }),
            lanIp: () => null,
            log: silentLogger,
        });
        await g.start("127.0.0.1", 0, null);
        const port = g.ports().https!;
        expect(g.ports().http).toBeNull();
        hostname = "filter.home";
        await g.refreshDefaultCert();
        const r = await httpsGet(port, "filter.home", "/");
        expect(r.status).toBe(200);
        const old = await httpsGet(port, "sentinel.local", "/");
        expect(old.status).toBe(403);
        await g.stop();
    });
    it("also takes connections on the standard ports (block page + port-less dashboard URL)", async () => {
        const base = makeSnapshot({});
        const config = compileConfig(base as never);
        const g = new Gateway({
            issuer: ca.issuer,
            apiUrl: `http://127.0.0.1:${apiPort}`,
            state: () => ({ config, dnsBlocklist: DomainMatcher.fromDomains(["ads.example"]) }),
            lanIp: () => null,
            log: silentLogger,
        });
        // random ports stand in for 443/80 (tests never bind privileged ports)
        await g.start("127.0.0.1", 0, 0, { https: 0, http: 0 });
        const std = g.standardPorts() as { https: number; http: number };
        expect(std.https).toBeGreaterThan(0);
        expect(std.http).toBeGreaterThan(0);
        expect(g.publicHttpsPort).toBe(std.https);
        // a blocked name sent here by DNS gets the block page on the "standard" ports too
        const blocked = await httpsGet(std.https, "ads.example", "/");
        expect(blocked.status).toBe(403);
        expect(blocked.body).toContain("ads.example");
        expect((await httpGet(std.http, "ads.example", "/")).status).toBe(403);
        // the dashboard still works there, and HTTP redirects to the public HTTPS port
        expect((await httpsGet(std.https, "sentinel.local", "/x")).status).toBe(200);
        const redirect = await httpGet(std.http, "sentinel.local", "/x");
        expect(redirect.headers.location).toBe(`https://sentinel.local:${std.https}/x`);
        await g.stop();
        expect(g.standardPorts()).toEqual({ https: null, http: null });
    });

    it("keeps the main ports when a standard port cannot be bound", async () => {
        const g = new Gateway({
            issuer: ca.issuer,
            apiUrl: `http://127.0.0.1:${apiPort}`,
            state: () => null,
            lanIp: () => null,
            log: silentLogger,
        });
        // the shared gateway already holds ports.https: binding it again fails
        await g.start("127.0.0.1", 0, null, { https: ports.https, http: ports.http });
        expect(g.listening).toBe(true);
        expect(g.standardPorts()).toEqual({ https: null, http: null });
        expect(g.publicHttpsPort).toBe(g.ports().https);
        await g.stop();
    });
});
