/**
 * The HTTP/HTTPS proxy against local servers only (127.0.0.1, random ports, a stub resolver, temporary
 * test CAs). Covers forwarding, CONNECT, port allowlist, private destinations (incl. rebinding),
 * interception with upstream verification, no-intercept passthrough, SafeSearch, log redaction,
 * WebSockets, block pages and bad input.
 */
import { X509Certificate } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DomainMatcher } from "../src/blocklist/matcher.js";
import type { LeafIssuer } from "../src/certs/leaf.js";
import { compileConfig } from "../src/config/compiled.js";
import { DestinationError, resolveDestination, restrictedKind } from "../src/proxy/guards.js";
import { hostOnly, parseAuthority, rawRequestHead, stripHopByHop } from "../src/proxy/http-util.js";
import { defaultTrustStore, isCertificateError } from "../src/proxy/mitm.js";
import { escapeHtml, renderPage } from "../src/proxy/pages.js";
import { eventPath, redactPath } from "../src/proxy/redact.js";
import { safeSearchFor } from "../src/proxy/safesearch.js";
import { ProxyServer } from "../src/proxy/server.js";
import type { EngineEvent, ProxyRequestEvent } from "../src/telemetry/events.js";
import { silentLogger } from "../src/util/log.js";
import { makeSnapshot, merge, waitFor } from "./helpers/fake-api.js";
import {
    closeServer,
    connectVia,
    echoHandler,
    httpsOver,
    listen,
    makeCa,
    type Seen,
    selfSigned,
    upgradeEcho,
    upgradeOn,
    viaProxy,
} from "./helpers/net.js";

// ------------------------------------------------------------------ pure helpers

describe("redaction (AUDIT #26)", () => {
    it("redacts every sensitive parameter, keeps the rest, drops the fragment", () => {
        expect(redactPath("/cb?code=abc&state=x")).toBe("/cb?code=REDACTED&state=x");
        expect(
            redactPath("/x?TOKEN=1&access_token=2&apikey=3&key=4&Password=5&pass=6&session=7&sid=8&auth=9"),
        ).toBe(
            "/x?TOKEN=REDACTED&access_token=REDACTED&apikey=REDACTED&key=REDACTED&Password=REDACTED&pass=REDACTED&session=REDACTED&sid=REDACTED&auth=REDACTED",
        );
        expect(redactPath("/p?keyboard=1&monkey=2;sid=3")).toBe("/p?keyboard=1&monkey=2;sid=REDACTED");
        expect(redactPath("/plain")).toBe("/plain");
        expect(redactPath("/f?a=1#token=x")).toBe("/f?a=1");
        expect(redactPath("/flag?token")).toBe("/flag?token");
    });
    it("host_only never logs a path; full_url logs it redacted and clipped", () => {
        expect(eventPath("/a?token=1", "host_only")).toBeNull();
        expect(eventPath(null, "full_url")).toBeNull();
        expect(eventPath("/a?token=1", "full_url")).toBe("/a?token=REDACTED");
        expect(eventPath(`/${"x".repeat(3000)}`, "full_url")).toHaveLength(2048);
    });
});

describe("SafeSearch rules (AUDIT #27)", () => {
    const o = "https://h";
    it("adds the safe parameter per engine, redirecting GETs and rewriting other methods", () => {
        expect(safeSearchFor("www.google.com", "/search?q=cats", "GET", o)).toEqual({
            engine: "google",
            redirect: "https://h/search?q=cats&safe=active",
        });
        expect(safeSearchFor("google.co.in", "/search?q=a&safe=off", "GET", o)?.redirect).toBe(
            "https://h/search?q=a&safe=active",
        );
        expect(safeSearchFor("www.google.com", "/search?q=a&safe=active", "GET", o)).toBeNull();
        expect(safeSearchFor("www.google.com", "/maps?q=a", "GET", o)).toBeNull();
        expect(safeSearchFor("www.bing.com", "/search?q=a", "POST", o)).toEqual({
            engine: "bing",
            path: "/search?q=a&adlt=strict",
        });
        expect(safeSearchFor("duckduckgo.com", "/?q=a", "GET", o)?.redirect).toBe("https://h/?q=a&kp=1");
        expect(safeSearchFor("duckduckgo.com", "/about", "GET", o)).toBeNull();
        expect(safeSearchFor("m.youtube.com", "/watch?v=1", "GET", o)).toEqual({
            engine: "youtube",
            headers: { "YouTube-Restrict": "Strict" },
        });
        expect(safeSearchFor("example.com", "/search?q=a", "GET", o)).toBeNull();
    });
});

describe("pages", () => {
    it("escapes every value and loads nothing external", () => {
        const html = renderPage({
            kind: "blocked",
            title: "Blocked <b>",
            message: "m & m",
            host: `<script>alert("x")</script>.example`,
            rule: `a'b"c`,
            reason: "blocklist",
            client: "10.0.0.1",
            dashboardUrl: "javascript:alert(1)",
        });
        expect(html).not.toContain("<script>");
        expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;.example");
        expect(html).toContain("a&#39;b&quot;c");
        expect(html).toContain("The site is on a blocklist");
        expect(html).not.toContain("javascript:"); // only http(s) dashboard links
        expect(html).not.toMatch(/<(script|link|img|iframe)\b/i);
        expect(html).not.toMatch(/https?:\/\/(?!h)/); // no external URL at all
        expect(escapeHtml(`&<>"'`)).toBe("&amp;&lt;&gt;&quot;&#39;");
    });
});

describe("guards (AUDIT #25)", () => {
    const policy = { allowedPorts: new Set([80, 443]), blockPrivateDestinations: true };
    it("classifies restricted addresses", () => {
        for (const [ip, kind] of [
            ["127.0.0.1", "loopback"],
            ["10.1.2.3", "private"],
            ["172.31.0.1", "private"],
            ["192.168.1.1", "private"],
            ["169.254.169.254", "link-local"],
            ["100.64.0.1", "private"],
            ["0.0.0.0", "unspecified"],
            ["224.0.0.251", "multicast"],
            ["255.255.255.255", "reserved"],
            ["::1", "loopback"],
            ["::", "unspecified"],
            ["fe80::1", "link-local"],
            ["fd00::1", "private"],
            ["ff02::1", "multicast"],
            ["::ffff:127.0.0.1", "loopback"],
            ["[::1]", "loopback"],
            ["nonsense", "invalid"],
        ] as const) {
            expect([ip, restrictedKind(ip)]).toEqual([ip, kind]);
        }
        expect(restrictedKind("93.184.216.34")).toBeNull();
        expect(restrictedKind("2606:4700::1111")).toBeNull();
    });
    it("checks the port, the host syntax and the resolved address", async () => {
        const resolve = async (h: string) =>
            h === "public.test"
                ? [{ address: "93.184.216.34", family: 4 as const }]
                : h === "empty.test"
                  ? []
                  : Promise.reject(new Error("ENOTFOUND"));
        await expect(resolveDestination("public.test", 443, policy, resolve)).resolves.toEqual({
            address: "93.184.216.34",
            family: 4,
        });
        await expect(resolveDestination("public.test", 25, policy, resolve)).rejects.toMatchObject({
            code: "port_not_allowed",
        });
        await expect(resolveDestination("bad host!", 443, policy, resolve)).rejects.toMatchObject({
            code: "bad_host",
        });
        await expect(resolveDestination("missing.test", 443, policy, resolve)).rejects.toMatchObject({
            code: "resolve_failed",
        });
        await expect(resolveDestination("empty.test", 443, policy, resolve)).rejects.toMatchObject({
            code: "resolve_failed",
        });
        await expect(resolveDestination("10.0.0.5", 443, policy, resolve)).rejects.toMatchObject({
            code: "private_destination",
        });
        await expect(resolveDestination("[::1]", 443, policy, resolve)).rejects.toBeInstanceOf(
            DestinationError,
        );
        await expect(
            resolveDestination("10.0.0.5", 443, { ...policy, blockPrivateDestinations: false }, resolve),
        ).resolves.toEqual({ address: "10.0.0.5", family: 4 });
    });
});

describe("http utilities", () => {
    it("strips hop-by-hop headers and anything named in Connection", () => {
        const out = stripHopByHop({
            connection: "keep-alive, x-secret",
            "keep-alive": "timeout=5",
            "x-secret": "1",
            "proxy-authorization": "Basic x",
            "proxy-connection": "keep-alive",
            te: "trailers",
            upgrade: "websocket",
            "transfer-encoding": "chunked",
            accept: "*/*",
        });
        expect(out).toEqual({ accept: "*/*" });
        expect(stripHopByHop({ connection: "Upgrade", upgrade: "websocket" }, { keepUpgrade: true })).toEqual(
            {
                connection: "Upgrade",
                upgrade: "websocket",
            },
        );
    });
    it("parses authorities and hosts; never forwards header injection", () => {
        expect(parseAuthority("example.com:443")).toEqual({ host: "example.com", port: 443 });
        expect(parseAuthority("[::1]:8443")).toEqual({ host: "::1", port: 8443 });
        expect(parseAuthority("example.com")).toBeNull();
        expect(parseAuthority("example.com:0")).toBeNull();
        expect(parseAuthority("a b:80")).toBeNull();
        expect(hostOnly("Example.COM.:5990")).toBe("example.com");
        expect(hostOnly("[::1]:80")).toBe("::1");
        expect(rawRequestHead("GET", "/", { a: "1", b: "x\r\nInjected: 1", c: ["2", "3"] })).toBe(
            "GET / HTTP/1.1\r\na: 1\r\nc: 2\r\nc: 3\r\n\r\n",
        );
    });
    it("recognises certificate errors and loads a trust store", () => {
        expect(isCertificateError({ code: "DEPTH_ZERO_SELF_SIGNED_CERT" })).toBe(true);
        expect(isCertificateError({ code: "ERR_TLS_CERT_ALTNAME_INVALID" })).toBe(true);
        expect(isCertificateError({ code: "ECONNREFUSED" })).toBe(false);
        expect(isCertificateError(null)).toBe(false);
        expect(defaultTrustStore().length).toBeGreaterThan(10);
    });
});

// ------------------------------------------------------------------ the proxy server

let dir: string;
let mitmCa: { certPem: string; issuer: LeafIssuer };
let upstreamCa: { certPem: string; issuer: LeafIssuer };

beforeAll(async () => {
    dir = mkdtempSync(path.join(tmpdir(), "sentinel-proxy-"));
    [mitmCa, upstreamCa] = await Promise.all([
        makeCa(path.join(dir, "mitm")),
        makeCa(path.join(dir, "upstream")),
    ]);
}, 60_000);
afterAll(() => rmSync(dir, { recursive: true, force: true }));

let seen: Seen[];
let events: EngineEvent[];
let plain: http.Server;
let plainPort: number;
let secure: https.Server;
let securePort: number;
let bad: https.Server;
let badPort: number;
let proxy: ProxyServer;
let proxyPort: number;
let resolveCalls: string[];
let over: Record<string, unknown>;
let issuerOn: boolean;
let resolveMap: Record<string, string[]>;

const upstreamFingerprint = async (host: string) =>
    new X509Certificate((await upstreamCa.issuer.getOrIssue(host)).cert.cert).fingerprint256;

const proxyEvents = () => events.filter((e): e is ProxyRequestEvent => e.type === "proxy_request");

function state() {
    const config = compileConfig(
        merge(
            makeSnapshot({}),
            merge(
                {
                    proxy: {
                        enabled: true,
                        allowed_connect_ports: [80, 443, plainPort, securePort, badPort],
                        block_private_destinations: false,
                    },
                    safesearch: { enabled: true, rewrites: [] },
                },
                over,
            ),
        ) as never,
    );
    return { config, blocklist: DomainMatcher.fromDomains(["ads.example", "blocked.test"]) };
}

beforeEach(async () => {
    seen = [];
    events = [];
    resolveCalls = [];
    over = {};
    issuerOn = true;
    resolveMap = {};
    plain = http.createServer(echoHandler(seen));
    plain.on("upgrade", upgradeEcho);
    plainPort = await listen(plain);
    const leaf = (await upstreamCa.issuer.getOrIssue("secure.test")).cert;
    secure = https.createServer({ key: leaf.key, cert: leaf.cert }, echoHandler(seen));
    secure.on("upgrade", upgradeEcho);
    securePort = await listen(secure);
    const self = selfSigned("selfsigned.test");
    bad = https.createServer({ key: self.key, cert: self.cert }, echoHandler(seen));
    badPort = await listen(bad);
    proxy = new ProxyServer({
        state,
        emit: (e) => events.push(e),
        log: silentLogger,
        issuer: () => (issuerOn ? mitmCa.issuer : null),
        trustStore: () => [upstreamCa.certPem],
        dashboardUrl: () => "https://sentinel.local/",
        resolve: async (host) => {
            resolveCalls.push(host);
            const mapped = resolveMap[host];
            if (mapped) {
                const address =
                    mapped[Math.min(resolveCalls.filter((h) => h === host).length - 1, mapped.length - 1)]!;
                return [{ address, family: address.includes(":") ? 6 : 4 }];
            }
            return [{ address: "127.0.0.1", family: 4 }];
        },
        upstreamTimeoutMs: 1500,
    });
    await proxy.start("127.0.0.1", 0);
    proxyPort = proxy.address()!.port;
});

afterEach(async () => {
    await proxy.stop();
    await Promise.all([closeServer(plain), closeServer(secure), closeServer(bad)]);
});

describe("forward proxy (plain HTTP)", () => {
    it("forwards absolute-form requests, strips hop-by-hop headers both ways, logs host only", async () => {
        const r = await viaProxy(proxyPort, `http://allowed.test:${plainPort}/path?token=abc&q=1`, {
            method: "POST",
            headers: {
                connection: "keep-alive, x-private",
                "x-private": "secret",
                "proxy-authorization": "Basic abc",
                "x-normal": "1",
                "content-type": "text/plain",
            },
            body: "hello",
        });
        expect(r.status).toBe(200);
        expect(JSON.parse(r.body)).toMatchObject({
            method: "POST",
            url: "/path?token=abc&q=1",
            host: `allowed.test:${plainPort}`,
        });
        const got = seen[0]!;
        expect(got.body).toBe("hello");
        expect(got.headers["x-normal"]).toBe("1");
        expect(got.headers["x-private"]).toBeUndefined();
        expect(got.headers["proxy-authorization"]).toBeUndefined();
        expect(r.headers["x-hop"]).toBe("1");
        expect(r.headers["x-upstream-private"]).toBeUndefined(); // named in the upstream's Connection header
        await waitFor(() => proxyEvents().length === 1);
        expect(proxyEvents()[0]).toMatchObject({
            action: "allowed",
            method: "POST",
            host: "allowed.test",
            port: plainPort,
            path: null,
            status: 200,
            intercepted: false,
            client_ip: "127.0.0.1",
            bytes_out: 5,
        });
        expect(resolveCalls).toEqual(["allowed.test"]);
    });

    it("full_url mode keeps the path with secrets redacted (AUDIT #26)", async () => {
        over = { proxy: { log_mode: "full_url" } };
        await viaProxy(proxyPort, `http://allowed.test:${plainPort}/cb?code=xyz&state=1&token=t`);
        await waitFor(() => proxyEvents().length === 1);
        expect(proxyEvents()[0]!.path).toBe("/cb?code=REDACTED&state=1&token=REDACTED");
    });

    it("blocks blocklisted hosts with an escaped block page and a blocked event", async () => {
        const r = await viaProxy(proxyPort, `http://x.ads.example:${plainPort}/`);
        expect(r.status).toBe(403);
        expect(r.headers["content-security-policy"]).toContain("default-src 'none'");
        expect(r.body).toContain("This site is blocked");
        expect(r.body).toContain("x.ads.example");
        expect(r.body).toContain("ads.example");
        expect(r.body).toContain("https://sentinel.local/");
        expect(seen).toHaveLength(0);
        expect(resolveCalls).toHaveLength(0); // never resolved, never contacted
        expect(proxyEvents()[0]).toMatchObject({ action: "blocked", reason: "blocklist", status: 403 });
        expect(proxy.counters.proxy_blocked).toBe(1);
    });

    it("applies profile policy on the request host itself, independent of DNS (AUDIT #41)", async () => {
        over = {
            policies: {
                profiles: [
                    {
                        id: 9,
                        name: "kids",
                        builtin: false,
                        description: "",
                        safe_search: true,
                        block_trackers: true,
                        block_suspicious_tlds: true,
                        blocked_categories: [],
                        blocked_domains: ["games.test"],
                        schedule: {},
                        timezone: "UTC",
                        out_of_schedule_action: "block",
                    },
                ],
                assignments: [
                    { id: 1, mac: null, ip: "127.0.0.1", label: "me", profile_id: 9, privacy_shield: false },
                ],
            },
        };
        const r = await viaProxy(proxyPort, `http://play.games.test:${plainPort}/`);
        expect(r.status).toBe(403);
        expect(r.body).toContain("kids");
        expect(proxyEvents()[0]).toMatchObject({ action: "blocked", reason: "profile_domain" });
        const tracker = await viaProxy(proxyPort, `http://ads-track.test:${plainPort}/`);
        expect(tracker.status).toBe(403);
    });

    it("privacy shield: still filtered, but no traffic record for the device (v1 behaviour)", async () => {
        over = {
            policies: {
                profiles: [],
                assignments: [
                    { id: 1, mac: null, ip: "127.0.0.1", label: "me", profile_id: 1, privacy_shield: true },
                ],
            },
        };
        expect((await viaProxy(proxyPort, `http://allowed.test:${plainPort}/`)).status).toBe(200);
        expect((await viaProxy(proxyPort, `http://blocked.test:${plainPort}/`)).status).toBe(403);
        await new Promise((r) => setTimeout(r, 50));
        expect(proxyEvents()).toHaveLength(0);
        expect(proxy.counters.proxy_blocked).toBe(1); // counters still count
    });

    it("refuses ports outside allowed_connect_ports", async () => {
        over = { proxy: { allowed_connect_ports: [80, 443] } };
        const r = await viaProxy(proxyPort, `http://allowed.test:${plainPort}/`);
        expect(r.status).toBe(403);
        expect(r.body).toContain("not an allowed destination port");
        expect(proxyEvents()[0]).toMatchObject({ action: "blocked", reason: "port_not_allowed" });
    });

    it("refuses private destinations, and a rebinding resolver cannot slip through", async () => {
        over = { proxy: { block_private_destinations: true } };
        resolveMap["internal.test"] = ["127.0.0.1"];
        const r = await viaProxy(proxyPort, `http://internal.test:${plainPort}/`);
        expect(r.status).toBe(403);
        expect(r.body).toContain("loopback");
        expect(seen).toHaveLength(0);

        // first answer public, every later answer loopback: the proxy resolves once and connects
        // to exactly the checked (public, unroutable) address, never to 127.0.0.1
        resolveMap["rebind.test"] = ["192.0.2.1", "127.0.0.1"];
        const rebind = await viaProxy(proxyPort, `http://rebind.test:${plainPort}/`);
        expect([502, 504]).toContain(rebind.status);
        expect(resolveCalls.filter((h) => h === "rebind.test")).toHaveLength(1);
        expect(seen).toHaveLength(0);
        // CONNECT gets the same treatment
        const c = await connectVia(proxyPort, `internal.test:${plainPort}`);
        expect(c.status).toBe(403);
        c.socket.destroy();
    });

    it("reports unknown hosts and dead upstreams as errors", async () => {
        resolveMap = {};
        const p = proxy as unknown as { d: { resolve: unknown } };
        const original = p.d.resolve;
        p.d.resolve = async () => {
            throw new Error("ENOTFOUND");
        };
        const r = await viaProxy(proxyPort, `http://nowhere.test:${plainPort}/`);
        expect(r.status).toBe(502);
        expect(r.body).toContain("Site not found");
        p.d.resolve = original;
        const dead = new net.Server();
        const deadPort = await listen(dead);
        await closeServer(dead);
        over = { proxy: { allowed_connect_ports: [deadPort] } };
        const r2 = await viaProxy(proxyPort, `http://dead.test:${deadPort}/`);
        expect(r2.status).toBe(502);
        expect(r2.body).toContain("could not be reached");
        await waitFor(() => proxyEvents().some((e) => e.reason === "upstream_error"));
    });

    it("SafeSearch over plain HTTP: redirects searches, adds the YouTube header", async () => {
        const g = await viaProxy(proxyPort, `http://www.google.com:${plainPort}/search?q=cats`);
        expect(g.status).toBe(302);
        expect(g.headers.location).toBe(`http://www.google.com:${plainPort}/search?q=cats&safe=active`);
        const b = await viaProxy(proxyPort, `http://www.bing.com:${plainPort}/search?q=a`, {
            method: "POST",
            body: "x",
        });
        expect(b.status).toBe(200);
        expect(seen.at(-1)!.url).toBe("/search?q=a&adlt=strict");
        const d = await viaProxy(proxyPort, `http://duckduckgo.com:${plainPort}/?q=a`);
        expect(d.headers.location).toContain("kp=1");
        await viaProxy(proxyPort, `http://www.youtube.com:${plainPort}/watch?v=1`);
        expect(seen.at(-1)!.headers["youtube-restrict"]).toBe("Strict");
        expect(proxy.counters.proxy_safesearch).toBe(4);

        over = { safesearch: { enabled: false, rewrites: [] } };
        const off = await viaProxy(proxyPort, `http://www.google.com:${plainPort}/search?q=cats`);
        expect(off.status).toBe(200);
    });

    it("answers bad input without crashing", async () => {
        const origin = await viaProxy(proxyPort, "/not-absolute");
        expect(origin.status).toBe(400);
        expect(origin.body).toContain("This is a proxy");
        const raw = await new Promise<string>((resolve) => {
            const s = net.connect(proxyPort, "127.0.0.1", () => s.write("GARBAGE\r\n\r\n"));
            let out = "";
            s.on("data", (d) => (out += d.toString()));
            s.on("close", () => resolve(out));
        });
        expect(raw).toContain("400");
        const longHeader = await new Promise<string>((resolve) => {
            const s = net.connect(proxyPort, "127.0.0.1", () =>
                s.write(
                    `GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX-Big: ${"a".repeat(20_000)}\r\n\r\n`,
                ),
            );
            let out = "";
            s.on("data", (d) => (out += d.toString()));
            s.on("close", () => resolve(out));
            s.on("error", () => resolve(out));
        });
        expect(longHeader).toMatch(/^HTTP\/1\.1 4\d\d/);
        const c = await connectVia(proxyPort, "no-port-here");
        expect(c.status).toBe(400);
        c.socket.destroy();
        // still serving
        expect((await viaProxy(proxyPort, `http://allowed.test:${plainPort}/`)).status).toBe(200);
    });

    it("passes WebSocket upgrades through (ws:// via absolute-form)", async () => {
        const s = net.connect(proxyPort, "127.0.0.1");
        await new Promise((r) => s.once("connect", r));
        const up = await upgradeOn(s, `http://ws.test:${plainPort}/socket`, `ws.test:${plainPort}`);
        expect(up.status).toBe(101);
        expect(await up.echo("ping-1")).toBe("ping-1");
        s.destroy();
        const blocked = net.connect(proxyPort, "127.0.0.1");
        await new Promise((r) => blocked.once("connect", r));
        const denied = await new Promise<string>((resolve) => {
            let out = "";
            blocked.on("data", (d) => (out += d.toString()));
            blocked.on("close", () => resolve(out));
            blocked.write(
                `GET http://blocked.test:${plainPort}/ HTTP/1.1\r\nHost: blocked.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n`,
            );
        });
        expect(denied).toContain("403");
    });
});

describe("CONNECT", () => {
    it("tunnels when interception is off; the client sees the real upstream certificate", async () => {
        const c = await connectVia(proxyPort, `secure.test:${securePort}`);
        expect(c.status).toBe(200);
        const r = await httpsOver(c.socket, "secure.test", [upstreamCa.certPem], "/hello");
        expect(r.status).toBe(200);
        // verified against the upstream CA only, and it is exactly the upstream's own certificate
        expect(r.peerCert.fingerprint256).toBe(await upstreamFingerprint("secure.test"));
        expect(JSON.parse(r.body).url).toBe("/hello");
        c.socket.destroy();
        await waitFor(() => proxyEvents().some((e) => e.method === "CONNECT" && e.action === "allowed"));
        expect(proxy.counters.proxy_tunnels).toBe(1);
    });

    it("blocks CONNECT to blocklisted hosts and disallowed ports", async () => {
        const blocked = await connectVia(proxyPort, `blocked.test:${securePort}`);
        expect(blocked.status).toBe(403);
        expect(blocked.text).toContain("Blocked by SentinelProxy");
        blocked.socket.destroy();
        const port = await connectVia(proxyPort, "secure.test:25");
        expect(port.status).toBe(403);
        port.socket.destroy();
        await waitFor(() => proxyEvents().filter((e) => e.action === "blocked").length === 2);
    });

    describe("with TLS interception", () => {
        beforeEach(() => {
            over = { proxy: { tls_interception: true, no_intercept_hosts: ["bank.test"] } };
        });

        it("intercepts, verifies the upstream against the trust store, issues one cert per host", async () => {
            const [a, b] = await Promise.all([
                connectVia(proxyPort, `secure.test:${securePort}`),
                connectVia(proxyPort, `secure.test:${securePort}`),
            ]);
            const [ra, rb] = await Promise.all([
                httpsOver(a.socket, "secure.test", [mitmCa.certPem], "/x?token=1"),
                httpsOver(b.socket, "secure.test", [mitmCa.certPem], "/y"),
            ]);
            expect(ra.status).toBe(200);
            expect(rb.status).toBe(200);
            // the client saw a SentinelProxy leaf (signed by the MITM CA), not the upstream's certificate
            expect(ra.peerCert.subject.CN).toBe("secure.test");
            expect(ra.peerCert.fingerprint256).not.toBe(await upstreamFingerprint("secure.test"));
            expect(seen.map((s) => s.url).sort()).toEqual(["/x?token=1", "/y"]);
            a.socket.destroy();
            b.socket.destroy();
            const certs = events.filter((e) => e.type === "cert_issued");
            expect(certs).toHaveLength(1); // concurrent requests share one issuance (AUDIT #43)
            const again = await connectVia(proxyPort, `secure.test:${securePort}`);
            await httpsOver(again.socket, "secure.test", [mitmCa.certPem], "/z");
            again.socket.destroy();
            expect(events.filter((e) => e.type === "cert_issued")).toHaveLength(1); // cache hit: no event
            await waitFor(
                () => proxyEvents().filter((e) => e.intercepted && e.method === "GET").length === 3,
            );
            expect(proxy.counters.proxy_intercepted).toBe(3);
        });

        it("refuses an upstream with a self-signed certificate and explains why (AUDIT #22)", async () => {
            const c = await connectVia(proxyPort, `selfsigned.test:${badPort}`);
            const r = await httpsOver(c.socket, "selfsigned.test", [mitmCa.certPem], "/");
            expect(r.status).toBe(502);
            expect(r.body).toContain("certificate could not be verified");
            expect(r.body).toContain("SELF_SIGNED");
            expect(seen).toHaveLength(0);
            c.socket.destroy();
            await waitFor(() => proxyEvents().some((e) => e.reason?.startsWith("upstream_cert:")));
            expect(proxy.counters.proxy_upstream_cert_errors).toBe(1);
        });

        it("tunnels no_intercept hosts untouched", async () => {
            resolveMap["bank.test"] = ["127.0.0.1"];
            const leaf = (await upstreamCa.issuer.getOrIssue("bank.test")).cert;
            const bank = https.createServer({ key: leaf.key, cert: leaf.cert }, echoHandler(seen));
            const bankPort = await listen(bank);
            over = {
                proxy: {
                    tls_interception: true,
                    no_intercept_hosts: ["bank.test"],
                    allowed_connect_ports: [bankPort],
                },
            };
            const c = await connectVia(proxyPort, `www.bank.test:${bankPort}`);
            const r = await httpsOver(c.socket, "bank.test", [upstreamCa.certPem], "/");
            expect(r.status).toBe(200);
            c.socket.destroy();
            await closeServer(bank);
            expect(events.filter((e) => e.type === "cert_issued")).toHaveLength(0);
        });

        it("shows the block page inside an intercepted tunnel", async () => {
            const c = await connectVia(proxyPort, `blocked.test:${securePort}`);
            expect(c.status).toBe(200);
            const r = await httpsOver(c.socket, "blocked.test", [mitmCa.certPem], "/");
            expect(r.status).toBe(403);
            expect(r.body).toContain("This site is blocked");
            c.socket.destroy();
        });

        it("applies SafeSearch to intercepted HTTPS (AUDIT #27)", async () => {
            resolveMap["www.google.com"] = ["127.0.0.1"];
            const leaf = (await upstreamCa.issuer.getOrIssue("www.google.com")).cert;
            const g = https.createServer({ key: leaf.key, cert: leaf.cert }, echoHandler(seen));
            const gPort = await listen(g);
            over = { proxy: { tls_interception: true, allowed_connect_ports: [gPort] } };
            const c = await connectVia(proxyPort, `www.google.com:${gPort}`);
            const r = await httpsOver(c.socket, "www.google.com", [mitmCa.certPem], "/search?q=cats");
            expect(r.status).toBe(302);
            expect(r.headers.location).toBe(`https://www.google.com:${gPort}/search?q=cats&safe=active`);
            c.socket.destroy();
            await closeServer(g);
        });

        it("passes WebSocket upgrades through an intercepted tunnel (wss://)", async () => {
            const c = await connectVia(proxyPort, `secure.test:${securePort}`);
            const { connect } = await import("node:tls");
            const t = connect({ socket: c.socket, servername: "secure.test", ca: [mitmCa.certPem] });
            await new Promise((r) => t.once("secureConnect", r));
            const up = await upgradeOn(t, "/live", "secure.test");
            expect(up.status).toBe(101);
            expect(await up.echo("hello-wss")).toBe("hello-wss");
            t.destroy();
        });

        it("falls back to tunnelling when no CA is loaded", async () => {
            issuerOn = false;
            const c = await connectVia(proxyPort, `secure.test:${securePort}`);
            const r = await httpsOver(c.socket, "secure.test", [upstreamCa.certPem], "/");
            expect(r.status).toBe(200);
            c.socket.destroy();
        });
    });
});

describe("dashboard through the proxy", () => {
    it("routes the dashboard hostname to the local gateway, even with private destinations blocked", async () => {
        over = {
            proxy: {
                block_private_destinations: true,
                tls_interception: true,
                allowed_connect_ports: [80, 443],
            },
        };
        const leaf = (await upstreamCa.issuer.getOrIssue("sentinel.local")).cert;
        const gw = https.createServer({ key: leaf.key, cert: leaf.cert }, echoHandler(seen));
        const gwPort = await listen(gw);
        const p = proxy as unknown as { d: { dashboard?: () => unknown } };
        p.d.dashboard = () => ({ httpsPort: gwPort, httpPort: plainPort });
        const c = await connectVia(proxyPort, "sentinel.local:443");
        expect(c.status).toBe(200);
        // tunnelled, not intercepted: the client sees the gateway's own certificate
        const r = await httpsOver(c.socket, "sentinel.local", [upstreamCa.certPem], "/login");
        expect(r.status).toBe(200);
        expect(JSON.parse(r.body).url).toBe("/login");
        c.socket.destroy();
        const plainReply = await viaProxy(proxyPort, "http://sentinel.local/");
        expect(plainReply.status).toBe(200);
        expect(resolveCalls).not.toContain("sentinel.local"); // never resolved, never refused
        expect(events.filter((e) => e.type === "cert_issued")).toHaveLength(0);
        await closeServer(gw);
    });
});

describe("proxy lifecycle", () => {
    it("answers 503 until a configuration exists and stops cleanly", async () => {
        const p = new ProxyServer({ state: () => null, emit: () => {}, log: silentLogger });
        await p.start("127.0.0.1", 0);
        const port = p.address()!.port;
        expect(p.listening).toBe(true);
        expect((await viaProxy(port, "http://a.test/")).status).toBe(503);
        const c = await connectVia(port, "a.test:443");
        expect(c.status).toBe(503);
        c.socket.destroy();
        await p.stop();
        expect(p.listening).toBe(false);
        await p.stop(); // idempotent
    });
});
