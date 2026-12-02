/** Pure units: answer cache, ARP parsing, matcher, decision pipeline, env, events. */
import dnsPacket, { type Packet } from "dns-packet";
import { describe, expect, it, vi } from "vitest";
import { DomainMatcher } from "../src/blocklist/matcher.js";
import { cidrList, compileConfig } from "../src/config/compiled.js";
import { DEV_DEFAULTS, EnvError, loadEnv } from "../src/config/env.js";
import { PORTS } from "../src/config/ports.js";
import { ArpTable, neighborCommand, normalizeMac, parseNeighborTable } from "../src/devices/arp.js";
import { cacheTtl, DnsCache } from "../src/dns/cache.js";
import { decide } from "../src/policy/decide.js";
import { normalizeDomain, covers, candidateParents, InvalidDomainError } from "../src/policy/rules.js";
import { compileSchedule, isAllowedAt } from "../src/policy/schedule.js";
import { dnsQueryEvent, engineLogEvent, uuidv7 } from "../src/telemetry/events.js";
import { makeSnapshot, merge, TOKEN } from "./helpers/fake-api.js";

const R = dnsPacket.RECURSION_AVAILABLE;
const answer = (name: string, ttl: number, data = "192.0.2.1") =>
    ({ name, type: "A", class: "IN", ttl, data }) as never;
const soa = (ttl: number, minimum: number) =>
    ({
        name: "example",
        type: "SOA",
        class: "IN",
        ttl,
        data: { mname: "ns", rname: "h", serial: 1, refresh: 1, retry: 1, expire: 1, minimum },
    }) as never;
const resp = (flags: number, answers: never[] = [], authorities: never[] = []): Packet => ({
    type: "response",
    id: 1,
    flags,
    questions: [{ name: "a.example", type: "A", class: "IN" }],
    answers,
    authorities,
    additionals: [],
});

describe("dns cache", () => {
    it("respects TTLs and ages served records", () => {
        let now = 1_000_000;
        const cache = new DnsCache({ maxEntries: 10, minTtl: 0, maxTtl: 86400 }, () => now);
        const key = DnsCache.key("A.Example.", "A");
        expect(key).toBe("a.example|A|IN");
        expect(cache.set(key, resp(R, [answer("a.example", 120), answer("a.example", 60)]))).toBe(60);
        now += 10_500;
        const hit = cache.get(key)!;
        expect((hit.answers![0] as { ttl: number }).ttl).toBe(110);
        expect((hit.answers![1] as { ttl: number }).ttl).toBe(50);
        now += 50_000; // past the 60 s minimum
        expect(cache.get(key)).toBeUndefined();
        expect(cache.hits).toBe(1);
        expect(cache.misses).toBe(1);
    });

    it("keys include the query type", () => {
        const cache = new DnsCache({ maxEntries: 10, minTtl: 0, maxTtl: 86400 });
        cache.set(DnsCache.key("a.example", "A"), resp(R, [answer("a.example", 60)]));
        expect(cache.get(DnsCache.key("a.example", "AAAA"))).toBeUndefined();
        expect(cache.get(DnsCache.key("a.example", "A"))).toBeDefined();
    });

    it("caches NXDOMAIN and NODATA for min(SOA TTL, MINIMUM) per RFC 2308, never without an SOA", () => {
        expect(cacheTtl(resp(R | 3, [], [soa(900, 300)]))).toBe(300);
        expect(cacheTtl(resp(R | 3, [], [soa(30, 300)]))).toBe(30);
        expect(cacheTtl(resp(R, [], [soa(900, 120)]))).toBe(120); // NODATA
        expect(cacheTtl(resp(R | 3))).toBeNull();
        expect(cacheTtl(resp(R | 2))).toBeNull(); // SERVFAIL
        expect(cacheTtl(resp(R | 0x0200, [answer("a.example", 60)]))).toBeNull(); // truncated
    });

    it("clamps TTLs and caps the size (LRU)", () => {
        const cache = new DnsCache({ maxEntries: 2, minTtl: 30, maxTtl: 100 });
        expect(cache.set("k1", resp(R, [answer("a", 5)]))).toBe(30);
        expect(cache.set("k2", resp(R, [answer("a", 5000)]))).toBe(100);
        cache.get("k1"); // k1 most recently used
        cache.set("k3", resp(R, [answer("a", 50)]));
        expect(cache.size).toBe(2);
        expect(cache.get("k2")).toBeUndefined();
        expect(cache.get("k1")).toBeDefined();
        cache.configure({ maxEntries: 0, minTtl: 0, maxTtl: 100 });
        expect(cache.size).toBe(0);
        expect(cache.set("k4", resp(R, [answer("a", 50)]))).toBeNull();
    });

    it("does not store zero-TTL answers", () => {
        const cache = new DnsCache({ maxEntries: 2, minTtl: 0, maxTtl: 100 });
        expect(cache.set("k", resp(R, [answer("a", 0)]))).toBeNull();
    });
});

const WINDOWS_ARP = `
Interface: 192.168.1.20 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           a4-2b-b0-12-34-56     dynamic
  192.168.1.33          00-1a-2b-3c-4d-5e     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static

Interface: 172.29.96.1 --- 0x2c
  Internet Address      Physical Address      Type
  172.29.100.250        00-15-5d-aa-bb-cc     dynamic
`;
const LINUX_NEIGH = `192.168.1.1 dev eth0 lladdr a4:2b:b0:12:34:56 REACHABLE
192.168.1.40 dev eth0  FAILED
192.168.1.41 dev eth0 lladdr 3c:22:fb:01:02:03 STALE
fe80::1 dev eth0 lladdr a4:2b:b0:12:34:56 router REACHABLE`;
const MAC_ARP = `? (192.168.1.1) at a4:2b:b0:12:34:56 on en0 ifscope [ethernet]
? (192.168.1.9) at 0:1b:63:4:5:6 on en0 ifscope [ethernet]
? (192.168.1.77) at (incomplete) on en0 ifscope [ethernet]`;

describe("arp", () => {
    it("parses Windows `arp -a` and skips broadcast/multicast", () => {
        const t = parseNeighborTable(WINDOWS_ARP);
        expect(Object.fromEntries(t)).toEqual({
            "192.168.1.1": "a4:2b:b0:12:34:56",
            "192.168.1.33": "00:1a:2b:3c:4d:5e",
            "172.29.100.250": "00:15:5d:aa:bb:cc",
        });
    });

    it("parses Linux `ip neigh` and macOS `arp -a`", () => {
        expect(Object.fromEntries(parseNeighborTable(LINUX_NEIGH))).toEqual({
            "192.168.1.1": "a4:2b:b0:12:34:56",
            "192.168.1.41": "3c:22:fb:01:02:03",
        });
        expect(Object.fromEntries(parseNeighborTable(MAC_ARP))).toEqual({
            "192.168.1.1": "a4:2b:b0:12:34:56",
            "192.168.1.9": "00:1b:63:04:05:06",
        });
    });

    it("normalizes MACs", () => {
        expect(normalizeMac("A4-2B-B0-12-34-56")).toBe("a4:2b:b0:12:34:56");
        expect(normalizeMac("ff:ff:ff:ff:ff:ff")).toBeNull();
        expect(normalizeMac("00:00:00:00:00:00")).toBeNull();
        expect(normalizeMac("33:33:00:00:00:01")).toBeNull();
        expect(normalizeMac("zz:zz")).toBeNull();
    });

    it("uses execFile-style commands, never a shell string", () => {
        expect(neighborCommand("win32")).toEqual({ file: "arp", args: ["-a"] });
        expect(neighborCommand("linux")).toEqual({ file: "ip", args: ["neigh", "show"] });
    });

    it("looks up from cache, refreshes in the background, throttled", async () => {
        let now = 0;
        const runner = vi.fn(async () => WINDOWS_ARP);
        const arp = new ArpTable({ runner, now: () => now, minRefreshMs: 30_000, ttlMs: 300_000 });
        expect(arp.lookup("192.168.1.33")).toBeNull(); // first miss triggers a refresh
        await arp.refresh();
        expect(arp.lookup("192.168.1.33")).toBe("00:1a:2b:3c:4d:5e");
        expect(arp.lookup("192.168.1.99")).toBeNull(); // miss, but throttled
        expect(runner).toHaveBeenCalledTimes(1);
        now = 31_000;
        arp.lookup("192.168.1.99");
        await vi.waitFor(() => expect(runner).toHaveBeenCalledTimes(2));
        expect(arp.lookup("127.0.0.1")).toBeNull();
        expect(arp.lookup("::1")).toBeNull();
        expect(new ArpTable({ enabled: false, runner }).lookup("192.168.1.1")).toBeNull();
    });

    it("reports refresh errors without throwing", async () => {
        const onError = vi.fn();
        const arp = new ArpTable({ runner: async () => Promise.reject(new Error("no arp")), onError });
        await arp.refresh();
        expect(onError).toHaveBeenCalled();
    });
});

describe("matcher", () => {
    it("matches suffixes on label boundaries, most specific first", () => {
        const m = DomainMatcher.fromDomains(["example.com", "a.example.com", "", "# comment", "Tracker.NET"]);
        expect(m.size).toBe(3);
        expect(m.match("x.a.example.com")).toBe("a.example.com");
        expect(m.match("b.example.com.")).toBe("example.com");
        expect(m.match("badexample.com")).toBeNull();
        expect(m.match("tracker.net")).toBe("tracker.net");
        expect(m.match("com")).toBeNull();
        expect(m.match("")).toBeNull();
        expect(m.has("example.com")).toBe(true);
    });

    it("builds large lists in chunks and reports stats", async () => {
        const text = Array.from({ length: 120_000 }, (_, i) => `d${i}.example`).join("\n");
        const m = await DomainMatcher.build(text, 10_000);
        expect(m.size).toBe(120_000);
        expect(m.stats.entries).toBe(120_000);
        expect(m.stats.buildMs).toBeGreaterThanOrEqual(0);
        expect(m.match("x.d119999.example")).toBe("d119999.example");
    });

    it("rules helpers", () => {
        expect(covers("example.com", "a.example.com")).toBe(true);
        expect(covers("example.com", "badexample.com")).toBe(false);
        expect(candidateParents("a.b.example.com")).toEqual([
            "a.b.example.com",
            "b.example.com",
            "example.com",
        ]);
        expect(() => normalizeDomain("not valid")).toThrow(InvalidDomainError);
    });
});

const PROFILES = [
    {
        id: 1,
        name: "kids",
        builtin: true,
        description: "",
        safe_search: true,
        block_trackers: true,
        block_suspicious_tlds: true,
        blocked_categories: [],
        blocked_domains: ["games.example"],
        schedule: { mon: [{ start: "08:00", end: "20:00" }] },
        timezone: "Asia/Kolkata",
        out_of_schedule_action: "block",
    },
    {
        id: 2,
        name: "work",
        builtin: true,
        description: "",
        safe_search: false,
        block_trackers: false,
        block_suspicious_tlds: false,
        blocked_categories: [],
        blocked_domains: [],
        schedule: {},
        timezone: "UTC",
        out_of_schedule_action: "allow",
    },
];
const MON_NOON_IST = Date.parse("2026-12-07T06:30:00Z"); // Monday 12:00 in Kolkata
const MON_NIGHT_IST = Date.parse("2026-12-07T16:30:00Z"); // Monday 22:00 in Kolkata

function cfg(over: Record<string, unknown> = {}) {
    const base = makeSnapshot({
        safesearch: {
            enabled: false,
            rewrites: [
                {
                    id: 1,
                    host: "www.google.com",
                    target: "forcesafesearch.google.com",
                    enabled: true,
                    builtin: true,
                    comment: "",
                },
                {
                    id: 2,
                    host: "www.bing.com",
                    target: "strict.bing.com",
                    enabled: false,
                    builtin: true,
                    comment: "",
                },
            ],
        },
        policies: {
            profiles: PROFILES,
            assignments: [
                {
                    id: 1,
                    mac: "aa:bb:cc:dd:ee:01",
                    ip: null,
                    label: "tablet",
                    profile_id: 1,
                    privacy_shield: false,
                },
                {
                    id: 2,
                    mac: null,
                    ip: "192.168.1.50",
                    label: "laptop",
                    profile_id: 2,
                    privacy_shield: true,
                },
            ],
        },
    });
    return compileConfig(merge(base as never, over) as never);
}

describe("decide pipeline", () => {
    const list = DomainMatcher.fromDomains(["ads.example", "www.google.com"]);
    const ask = (
        c: ReturnType<typeof cfg>,
        qname: string,
        ip = "192.168.1.20",
        mac: string | null = null,
        now = MON_NOON_IST,
    ) => decide(c, list, { clientIp: ip, clientMac: mac, qname, qtype: "A", now });

    it("1. access: lan_open uses the CIDRs; outsiders are refused", () => {
        const c = cfg();
        expect(ask(c, "example.com", "203.0.113.9")).toMatchObject({
            action: "refuse",
            reason: "access",
            rule: "lan_open",
        });
        expect(ask(c, "example.com", "192.168.1.20").action).toBe("allow");
        expect(ask(c, "example.com", "fd12::5").action).toBe("allow");
        expect(ask(c, "example.com", "::ffff:10.1.2.3").action).toBe("allow");
        expect(ask(c, "example.com", "2001:db8::5").action).toBe("refuse");
        expect(ask(c, "example.com", "not-an-ip").action).toBe("refuse");
    });

    it("1. access: allowlist admits assigned devices, bound MACs and this host only", () => {
        const c = cfg({
            system: { access_mode: "allowlist" },
            access: { allowed_macs: ["aa:bb:cc:dd:ee:99"] },
        });
        expect(ask(c, "example.com", "192.168.1.20").action).toBe("refuse");
        expect(ask(c, "example.com", "192.168.1.20", "aa:bb:cc:dd:ee:99").action).toBe("allow"); // login binding
        expect(ask(c, "example.com", "192.168.1.21", "aa:bb:cc:dd:ee:01").action).not.toBe("refuse"); // assignment by MAC
        expect(ask(c, "example.com", "192.168.1.50").action).toBe("allow"); // assignment by IP
        expect(ask(c, "example.com", "127.0.0.1").action).toBe("allow"); // this host
        expect(ask(c, "example.com", "::1").action).toBe("allow");
    });

    it("1. access: allowlist needs BOTH an allowed range and a known device", () => {
        const c = cfg({
            system: { access_mode: "allowlist", allowed_client_cidrs: ["192.168.1.0/24"] },
            access: { allowed_macs: ["aa:bb:cc:dd:ee:99"] },
        });
        // known device (bound MAC) but outside the ranges → refused
        expect(ask(c, "example.com", "10.9.9.9", "aa:bb:cc:dd:ee:99")).toMatchObject({
            action: "refuse",
            rule: "allowlist",
        });
        // inside the ranges but unknown → refused
        expect(ask(c, "example.com", "192.168.1.77").action).toBe("refuse");
        // inside and known → allowed
        expect(ask(c, "example.com", "192.168.1.77", "aa:bb:cc:dd:ee:99").action).toBe("allow");
        expect(ask(c, "example.com", "192.168.1.50").action).toBe("allow"); // assignment by IP, in range
        // loopback is always allowed, even outside the ranges
        expect(ask(c, "example.com", "127.0.0.1").action).toBe("allow");
    });

    it("2. SafeSearch rewrites before the blocklist, globally or per profile", () => {
        const global = cfg({ safesearch: { enabled: true } });
        expect(ask(global, "WWW.GOOGLE.COM.")).toMatchObject({
            action: "rewrite",
            target: "forcesafesearch.google.com",
            reason: "safesearch",
        });
        expect(ask(global, "www.bing.com").action).toBe("allow"); // disabled rewrite
        const off = cfg();
        expect(ask(off, "www.google.com")).toMatchObject({ action: "block", reason: "blocklist" }); // no rewrite → list
        expect(ask(off, "www.google.com", "192.168.1.21", "aa:bb:cc:dd:ee:01")).toMatchObject({
            action: "rewrite",
        }); // kids
    });

    it("3. blocklist entries block the domain and its subdomains", () => {
        const c = cfg();
        expect(ask(c, "x.ads.example")).toMatchObject({
            action: "block",
            reason: "blocklist",
            rule: "ads.example",
        });
        expect(ask(c, "downloads.example").action).toBe("allow");
    });

    it("4. profile: schedule, extra domains, trackers, TLDs (MAC before IP)", () => {
        const c = cfg();
        const kid = (q: string, now = MON_NOON_IST) => ask(c, q, "192.168.1.21", "aa:bb:cc:dd:ee:01", now);
        expect(kid("example.com", MON_NIGHT_IST)).toMatchObject({
            action: "block",
            reason: "schedule",
            rule: "profile:kids",
        });
        expect(kid("example.com").action).toBe("allow");
        expect(kid("www.games.example")).toMatchObject({ reason: "profile_domain", rule: "games.example" });
        expect(kid("my-ads.cdn.example")).toMatchObject({ reason: "tracker", rule: "ads" });
        expect(kid("downloads.cdn.example").action).toBe("allow");
        expect(kid("evil.zip")).toMatchObject({ reason: "suspicious_tld", rule: "zip" });
        expect(kid("example.com").profile).toBe("kids");
        // the work laptop (by IP) allows out of schedule and has privacy shield on
        const work = ask(c, "evil.zip", "192.168.1.50", null, MON_NIGHT_IST);
        expect(work).toMatchObject({ action: "allow", profile: "work", privacyShield: true });
    });

    it("compiles schedules with an unknown timezone as an error", () => {
        expect(() => compileSchedule({}, "Mars/Olympus")).toThrow(/time ?zone/i);
        expect(isAllowedAt(compileSchedule({}, "UTC"), 0)).toBe(true);
    });

    it("cidrList handles single addresses and both families", () => {
        const l = cidrList(["192.168.1.7", "2001:db8::/32", "garbage/8"]);
        expect(l.check("192.168.1.7", "ipv4")).toBe(true);
        expect(l.check("192.168.1.8", "ipv4")).toBe(false);
        expect(l.check("2001:db8::1", "ipv6")).toBe(true);
    });

    it("compiles only enabled, selected udp upstreams", () => {
        const c = compileConfig(
            makeSnapshot({
                dns: {
                    upstreams: [
                        {
                            id: 1,
                            name: "a",
                            address: "1.1.1.1",
                            port: 53,
                            protocol: "udp",
                            priority: 1,
                            enabled: true,
                            selected: true,
                        },
                        {
                            id: 2,
                            name: "b",
                            address: "8.8.8.8",
                            port: 53,
                            protocol: "udp",
                            priority: 2,
                            enabled: false,
                            selected: true,
                        },
                        {
                            id: 3,
                            name: "c",
                            address: "9.9.9.9",
                            port: 53,
                            protocol: "doh",
                            priority: 3,
                            enabled: true,
                            selected: true,
                        },
                    ],
                },
            }),
        );
        expect(c.dns.upstreams.map((u) => u.name)).toEqual(["a"]);
    });
});

describe("ports", () => {
    it("reads shared/ports.json: 5953 and up, DNS 53 in production, dev defaults never 53/80/443", () => {
        const { dns_production, ...rest } = PORTS;
        expect(dns_production).toBe(53);
        const values = Object.entries(rest)
            .filter(([k]) => !k.startsWith("_"))
            .map(([, v]) => v as number);
        expect(values.every((v) => v >= 5953)).toBe(true);
        expect(new Set(values).size).toBe(values.length);
        expect(DEV_DEFAULTS).toMatchObject({
            DNS_PORT: "5959",
            PROXY_PORT: "5960",
            GATEWAY_HTTPS_PORT: "5961",
            GATEWAY_HTTP_PORT: "5962",
            GATEWAY_STANDARD_PORTS: "false",
            SYSTEM_DRIVER: "dryrun",
        });
    });

    it("compiles gateway settings, with defaults for a snapshot cached before they existed", () => {
        const snap = makeSnapshot();
        expect(compileConfig(snap).gateway).toEqual({
            httpsPort: 5955,
            httpPort: 5956,
            useStandardPorts: false,
        });
        const old = { ...snap } as Record<string, unknown>;
        delete old.gateway;
        delete (old.proxy as Record<string, unknown>).port;
        const c = compileConfig(old as never);
        expect(c.gateway).toEqual({
            httpsPort: PORTS.gateway_https,
            httpPort: PORTS.gateway_http,
            useStandardPorts: false,
        });
        expect(c.proxy.port).toBe(PORTS.proxy);
    });
});

describe("env", () => {
    it("validates and defaults", () => {
        const env = loadEnv({
            ENGINE_API_TOKEN: TOKEN,
            DNS_PORT: "5959",
            ENGINE_SSE: "false",
            DATA_DIR: "x",
        });
        expect(env.API_URL).toBe(`http://127.0.0.1:${PORTS.api}`);
        expect(PORTS.api).toBe(5953);
        expect(env.DNS_PORT).toBe(5959);
        // gateway/proxy ports come from the API unless overridden
        expect(env.PROXY_PORT).toBeUndefined();
        expect(env.GATEWAY_HTTPS_PORT).toBeUndefined();
        expect(env.GATEWAY_STANDARD_PORTS).toBeUndefined();
        expect(env.ENGINE_SSE).toBe(false);
        expect(env.HEARTBEAT_SECONDS).toBe(10);
        expect(env.dataDir).toMatch(/x$/);
        expect(env.LOG_LEVEL).toBe("info");
        expect(loadEnv({ ENGINE_API_TOKEN: TOKEN, LOG_LEVEL: "WARNING" }).LOG_LEVEL).toBe("warn");
        expect(loadEnv({ ENGINE_API_TOKEN: TOKEN, LOG_LEVEL: "INFO" }).LOG_LEVEL).toBe("info");
    });

    it("reports problems without echoing the token", () => {
        const bad = () =>
            loadEnv({ ENGINE_API_TOKEN: "short-secret", DNS_PORT: "99999", API_URL: "ftp://x" });
        expect(bad).toThrow(EnvError);
        expect(bad).toThrow(/ENGINE_API_TOKEN[\s\S]*/);
        const msg = (() => {
            try {
                bad();
                return "";
            } catch (err) {
                return (err as Error).message;
            }
        })();
        expect(msg).toContain("DNS_PORT");
        expect(msg).toContain("API_URL");
        expect(msg).not.toContain("short-secret");
    });
});

describe("telemetry events", () => {
    it("uuid v7 is time-ordered and well-formed", () => {
        const a = uuidv7(1_700_000_000_000);
        const b = uuidv7(1_700_000_000_001);
        expect(a).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
        expect(a < b).toBe(true);
    });

    it("dns_query events follow the contract limits", () => {
        const e = dnsQueryEvent({
            clientIp: "192.168.1.2",
            clientMac: null,
            qname: "x".repeat(300),
            qtype: "aaaa",
            action: "allowed",
            rcode: "noerror",
            latencyMs: 1.23456,
            reason: "r".repeat(100),
        });
        expect(e.qname).toHaveLength(253);
        expect(e.qtype).toBe("AAAA");
        expect(e.rcode).toBe("NOERROR");
        expect(e.latency_ms).toBe(1.23);
        expect(e.reason).toHaveLength(64);
        expect(e.ts).toMatch(/Z$/);
        const log = engineLogEvent("warn", "", "");
        expect(log).toMatchObject({ type: "engine_log", component: "engine", message: "error" });
    });
});
