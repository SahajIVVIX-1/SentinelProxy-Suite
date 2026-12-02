/** Resolver against fake upstreams on random ports, and the DNS server (UDP + TCP) end to end. */
import dgram from "node:dgram";
import dnsPacket, { type Packet } from "dns-packet";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { DomainMatcher } from "../src/blocklist/matcher.js";
import { compileConfig, type Upstream } from "../src/config/compiled.js";
import { DnsCache } from "../src/dns/cache.js";
import { Resolver, tcpQuery } from "../src/dns/resolver.js";
import { DnsServer } from "../src/dns/server.js";
import { DnsService, type RuntimeState } from "../src/dns/service.js";
import type { DnsQueryEvent } from "../src/telemetry/events.js";
import { silentLogger } from "../src/util/log.js";
import { makeSnapshot, merge, upstream } from "./helpers/fake-api.js";
import {
    defaultBehaviour,
    type FakeUpstream,
    query,
    startFakeUpstream,
    tcpAsk,
    udpAsk,
} from "./helpers/fake-upstream.js";

const up = (u: FakeUpstream, name = `u${u.port}`): Upstream => ({
    id: u.port,
    name,
    address: "127.0.0.1",
    port: u.port,
});
const rcode = (buf: Buffer) => buf.readUInt16BE(2) & 0x0f;

describe("resolver", () => {
    const upstreams: FakeUpstream[] = [];
    afterEach(async () => {
        await Promise.all(upstreams.splice(0).map((u) => u.close()));
    });
    const start = async (b = defaultBehaviour) => {
        const u = await startFakeUpstream(b);
        upstreams.push(u);
        return u;
    };

    it("forwards and returns the upstream answer", async () => {
        const u = await start();
        const r = new Resolver({ timeoutMs: 1000 });
        r.setUpstreams([up(u)]);
        const res = await r.resolve({ name: "example.com", type: "A" });
        const p = dnsPacket.decode(res.response);
        expect(p.answers?.[0]).toMatchObject({ type: "A", data: "192.0.2.10" });
        expect(res.upstream.port).toBe(u.port);
        expect(res.viaTcp).toBe(false);
        r.close();
    });

    it("passes NXDOMAIN and SERVFAIL through with their sections", async () => {
        const u = await start();
        const r = new Resolver({ timeoutMs: 1000 });
        r.setUpstreams([up(u)]);
        const nx = await r.resolve({ name: "nx.example", type: "A" });
        expect(nx.rcode).toBe(3);
        expect(dnsPacket.decode(nx.response).authorities?.[0]?.type).toBe("SOA");
        const fail = await r.resolve({ name: "fail.example", type: "A" });
        expect(fail.rcode).toBe(2);
        r.close();
    });

    it("ignores replies with a wrong ID or question, and spoofed replies from another source", async () => {
        const upSock = dgram.createSocket("udp4");
        const spoofer = dgram.createSocket("udp4");
        await new Promise<void>((res) => upSock.bind(0, "127.0.0.1", () => res()));
        await new Promise<void>((res) => spoofer.bind(0, "127.0.0.1", () => res()));
        upSock.on("message", (msg, rinfo) => {
            const q = dnsPacket.decode(msg);
            const good = defaultBehaviour(q, "udp") as Packet;
            const first = good.answers![0]!;
            // 1) wrong ID from the right source, 2) wrong question, 3) right reply from another port, 4) the real one
            const wrongId = {
                ...good,
                id: ((q.id ?? 0) + 1) & 0xffff,
                answers: [{ ...first, data: "6.6.6.6" }],
            } as Packet;
            const wrongQ = {
                ...good,
                questions: [{ name: "evil.example", type: "A", class: "IN" }],
                answers: [{ name: "evil.example", type: "A", class: "IN", ttl: 1, data: "6.6.6.7" }],
            } as Packet;
            const spoof = { ...good, answers: [{ ...first, data: "6.6.6.8" }] } as Packet;
            upSock.send(dnsPacket.encode(wrongId), rinfo.port, rinfo.address);
            upSock.send(dnsPacket.encode(wrongQ), rinfo.port, rinfo.address);
            spoofer.send(dnsPacket.encode(spoof), rinfo.port, rinfo.address);
            setTimeout(() => upSock.send(dnsPacket.encode(good), rinfo.port, rinfo.address), 80);
        });
        const r = new Resolver({ timeoutMs: 2000 });
        r.setUpstreams([{ id: 1, name: "raw", address: "127.0.0.1", port: upSock.address().port }]);
        try {
            const res = await r.resolve({ name: "example.com", type: "A" });
            expect(dnsPacket.decode(res.response).answers?.[0]).toMatchObject({ data: "192.0.2.10" });
            expect(r.stats.spoofedReplies).toBe(1);
            expect(r.stats.mismatchedReplies).toBe(2);
        } finally {
            spoofer.close();
            upSock.close();
            r.close();
        }
    });

    it("fails over to the next upstream on timeout, then demotes the dead one", async () => {
        const dead = await start(() => "drop");
        const alive = await start();
        const r = new Resolver({ timeoutMs: 150, failureThreshold: 2, downMs: 60_000 });
        r.setUpstreams([up(dead, "dead"), up(alive, "alive")]);
        const first = await r.resolve({ name: "example.com", type: "A" });
        expect(first.upstream.name).toBe("alive");
        expect(r.stats.timeouts).toBe(1);
        await r.resolve({ name: "example.org", type: "A" });
        const before = dead.queries.length;
        const third = await r.resolve({ name: "example.net", type: "A" }); // dead one is now tried last
        expect(third.upstream.name).toBe("alive");
        expect(dead.queries.length).toBe(before);
        r.close();
    });

    it("throws when every upstream fails, and when none are configured", async () => {
        const dead = await start(() => "drop");
        const r = new Resolver({ timeoutMs: 100 });
        r.setUpstreams([up(dead)]);
        await expect(r.resolve({ name: "example.com", type: "A" })).rejects.toMatchObject({
            name: "ResolveError",
        });
        r.setUpstreams([]);
        await expect(r.resolve({ name: "example.com", type: "A" })).rejects.toThrow(/no upstream/);
        r.close();
    });

    it("retries over TCP when the UDP answer is truncated", async () => {
        const u = await start((q, transport) => {
            const good = defaultBehaviour(q, transport) as Packet;
            return transport === "udp"
                ? { ...good, flags: (good.flags ?? 0) | dnsPacket.TRUNCATED_RESPONSE, answers: [] }
                : good;
        });
        const r = new Resolver({ timeoutMs: 1000 });
        r.setUpstreams([up(u)]);
        const res = await r.resolve({ name: "big.example", type: "A" });
        expect(res.viaTcp).toBe(true);
        expect(r.stats.tcpFallbacks).toBe(1);
        expect(dnsPacket.decode(res.response).answers).toHaveLength(1);
        expect(u.queries.map((q) => q.transport)).toEqual(["udp", "tcp"]);
        r.close();
    });

    it("rejects a TCP reply that does not match the query", async () => {
        const u = await start((q) => ({
            ...(defaultBehaviour(q, "tcp") as Packet),
            id: ((q.id ?? 0) + 7) & 0xffff,
        }));
        await expect(
            tcpQuery(up(u), { name: "a.example", type: "A" }, { cd: false, dnssecOk: false }, 1000),
        ).rejects.toThrow(/does not match/);
    });
});

// ------------------------------------------------------------------ server + service

describe("dns server", () => {
    let upstreamSrv: FakeUpstream;
    let server: DnsServer;
    let service: DnsService;
    let state: RuntimeState;
    const events: DnsQueryEvent[] = [];
    const resolver = new Resolver({ timeoutMs: 1000 });
    const cache = new DnsCache({ maxEntries: 100, minTtl: 0, maxTtl: 3600 });
    let port = 0;

    const configure = (over: Record<string, unknown> = {}) => {
        const snap = merge(
            makeSnapshot({
                dns: { upstreams: [upstream(upstreamSrv.port)] },
                safesearch: {
                    enabled: true,
                    rewrites: [
                        {
                            id: 1,
                            host: "www.google.com",
                            target: "forcesafesearch.google.com",
                            enabled: true,
                            builtin: true,
                            comment: "",
                        },
                    ],
                },
                policies: {
                    profiles: [],
                    assignments: [
                        {
                            id: 1,
                            mac: null,
                            ip: "127.0.0.2",
                            label: "shielded",
                            profile_id: 99,
                            privacy_shield: true,
                        },
                    ],
                },
            }) as never,
            over,
        );
        const config = compileConfig(snap as never);
        resolver.setUpstreams(config.dns.upstreams);
        state = { config, dnsBlocklist: DomainMatcher.fromDomains(["ads.example"]) };
        cache.clear();
    };

    beforeAll(async () => {
        upstreamSrv = await startFakeUpstream();
        configure();
        service = new DnsService({
            state: () => state,
            resolver,
            cache,
            arp: null,
            emit: (e) => events.push(e),
            lanIps: () => ({ v4: "192.168.1.5", v6: null }),
        });
        server = new DnsServer(service.handle, silentLogger);
        await server.start("127.0.0.1", 0);
        port = server.address()!.port;
    });
    afterAll(async () => {
        await server.stop();
        resolver.close();
        await upstreamSrv.close();
    });
    afterEach(() => {
        events.length = 0;
        configure();
    });

    it("answers over UDP and TCP and reports an allowed event", async () => {
        const viaUdp = dnsPacket.decode(await udpAsk(port, query("example.com")));
        expect(viaUdp.answers?.[0]).toMatchObject({ data: "192.0.2.10" });
        const q = query("example.org", "AAAA");
        const viaTcp = dnsPacket.decode(await tcpAsk(port, q));
        expect(viaTcp.id).toBe(q.id);
        expect(viaTcp.answers?.[0]).toMatchObject({ type: "AAAA", data: "2001:db8::1" });
        expect(server.stats.tcpQueries).toBeGreaterThanOrEqual(1);
        expect(events.map((e) => [e.qname, e.action, e.upstream])).toEqual([
            ["example.com", "allowed", `fake-${upstreamSrv.port}`],
            ["example.org", "allowed", `fake-${upstreamSrv.port}`],
        ]);
    });

    it("serves repeats from the cache", async () => {
        await udpAsk(port, query("cached.example"));
        const n = upstreamSrv.queries.length;
        const again = dnsPacket.decode(await udpAsk(port, query("cached.example")));
        expect(again.answers?.[0]).toMatchObject({ data: "192.0.2.10" });
        expect(upstreamSrv.queries.length).toBe(n);
        expect(service.counters.dns_cache_hits).toBeGreaterThanOrEqual(1);
        expect(events.at(-1)).toMatchObject({ reason: "cache", upstream: null });
    });

    it("answers garbage with FORMERR (or silence for tiny packets) and keeps running", async () => {
        const garbage = Buffer.from([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff]);
        const res = await udpAsk(port, garbage);
        expect(res.readUInt16BE(0)).toBe(0x1234);
        expect(rcode(res)).toBe(1);
        await expect(udpAsk(port, Buffer.from([1, 2, 3]), "127.0.0.1", 300)).rejects.toThrow(/timeout/);
        expect(rcode(await tcpAsk(port, garbage))).toBe(1);
        expect(dnsPacket.decode(await udpAsk(port, query("still.example"))).answers).toHaveLength(1);
    });

    it.each([
        ["nxdomain", 3, undefined],
        ["null_ip", 0, "0.0.0.0"],
        ["block_page", 0, "192.168.1.5"],
    ] as const)("block mode %s", async (mode, code, data) => {
        configure({ dns: { settings: { block_response: mode } } });
        const res = await udpAsk(port, query("x.ads.example"));
        expect(rcode(res)).toBe(code);
        expect((dnsPacket.decode(res).answers?.[0] as { data?: string } | undefined)?.data).toBe(data);
        expect(events.at(-1)).toMatchObject({ action: "blocked", reason: "blocklist", rule: "ads.example" });
    });

    it("null_ip answers AAAA with ::", async () => {
        configure({ dns: { settings: { block_response: "null_ip" } } });
        const p = dnsPacket.decode(await udpAsk(port, query("ads.example", "AAAA")));
        expect(p.answers?.[0]).toMatchObject({ type: "AAAA", data: "::" });
    });

    it("SafeSearch answers a CNAME plus the target's addresses", async () => {
        const p = dnsPacket.decode(await udpAsk(port, query("www.google.com")));
        expect(p.answers?.[0]).toMatchObject({ type: "CNAME", data: "forcesafesearch.google.com" });
        expect(p.answers?.[1]).toMatchObject({ type: "A", data: "192.0.2.10" });
        expect(events.at(-1)).toMatchObject({
            action: "rewritten",
            reason: "safesearch",
            rule: "forcesafesearch.google.com",
        });
    });

    it("passes upstream NXDOMAIN through", async () => {
        const p = dnsPacket.decode(await udpAsk(port, query("nx.example")));
        expect((p as { rcode?: string }).rcode).toBe("NXDOMAIN");
        expect(events.at(-1)).toMatchObject({ action: "allowed", rcode: "NXDOMAIN" });
    });

    it("refuses clients outside the allowed ranges", async () => {
        configure({ system: { allowed_client_cidrs: ["10.0.0.0/8"] } });
        // loopback is always allowed, so force a non-loopback view through the handler
        const out = await service.handle(query("example.com"), Buffer.alloc(0), {
            ip: "203.0.113.5",
            port: 1,
            transport: "udp",
        });
        expect(rcode(out!)).toBe(5);
        expect(events.at(-1)).toMatchObject({ action: "blocked", reason: "access", rcode: "REFUSED" });
    });

    it("SERVFAIL with an error event when upstreams fail", async () => {
        configure({ dns: { upstreams: [] } });
        const res = await udpAsk(port, query("example.com"));
        expect(rcode(res)).toBe(2);
        expect(events.at(-1)).toMatchObject({ action: "error", reason: "no_upstreams", rcode: "SERVFAIL" });
    });

    it("does not report privacy-shielded clients or when query logging is off", async () => {
        const out = await service.handle(query("example.com"), Buffer.alloc(0), {
            ip: "127.0.0.2",
            port: 1,
            transport: "udp",
        });
        expect(out).not.toBeNull();
        expect(events).toHaveLength(0);
        configure({ dns: { settings: { query_logging: false } } });
        await udpAsk(port, query("example.com"));
        expect(events).toHaveLength(0);
    });

    it("answers the dashboard hostname locally", async () => {
        const p = dnsPacket.decode(await udpAsk(port, query("sentinel.local")));
        expect(p.answers?.[0]).toMatchObject({ type: "A", data: "127.0.0.1" });
        expect(p.flag_aa).toBe(true);
    });

    it("answers PTR for 127.0.0.1 and this host's LAN IP with the dashboard hostname (v1 parity)", async () => {
        for (const name of ["1.0.0.127.in-addr.arpa", "5.1.168.192.in-addr.arpa"]) {
            const p = dnsPacket.decode(await udpAsk(port, query(name, "PTR")));
            expect(p.answers?.[0]).toMatchObject({ type: "PTR", data: "sentinel.local" });
        }
    });

    it("truncates large UDP answers so the client retries over TCP", async () => {
        upstreamSrv.setBehaviour((q) => {
            const name = q.questions![0]!.name;
            const answers = Array.from({ length: 60 }, (_, i) => ({
                name,
                type: "TXT",
                class: "IN",
                ttl: 60,
                data: `record-${i}-${"x".repeat(40)}`,
            }));
            return {
                type: "response",
                id: q.id,
                flags: dnsPacket.RECURSION_AVAILABLE,
                questions: q.questions,
                answers: answers as never,
            };
        });
        try {
            const viaUdp = dnsPacket.decode(await udpAsk(port, query("big.example", "TXT")));
            expect(viaUdp.flag_tc).toBe(true);
            expect(viaUdp.answers).toHaveLength(0);
            const viaTcp = dnsPacket.decode(await tcpAsk(port, query("big.example", "TXT")));
            expect(viaTcp.answers).toHaveLength(60);
        } finally {
            upstreamSrv.setBehaviour(defaultBehaviour);
        }
    });

    it("rejects unsupported opcodes and multi-question messages", async () => {
        const notify = dnsPacket.encode({ ...query("example.com"), flags: 4 << 11 });
        expect(rcode(await udpAsk(port, notify))).toBe(4);
        const two = dnsPacket.encode({
            ...query("a.example"),
            questions: [
                { name: "a.example", type: "A", class: "IN" },
                { name: "b.example", type: "A", class: "IN" },
            ],
        });
        expect(rcode(await udpAsk(port, two))).toBe(1);
    });

    it("answers SERVFAIL before any configuration is loaded", async () => {
        const bare = new DnsService({
            state: () => null,
            resolver,
            cache,
            arp: null,
            emit: () => {},
            lanIps: () => ({ v4: null, v6: null }),
        });
        const out = await bare.handle(query("example.com"), Buffer.alloc(0), {
            ip: "127.0.0.1",
            port: 1,
            transport: "udp",
        });
        expect(rcode(out!)).toBe(2);
    });
});
