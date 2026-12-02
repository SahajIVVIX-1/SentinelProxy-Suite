/** Control plane against a fake API: event sink, config + blocklist sync (ETag, SSE, polling, cache), heartbeat. */
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DomainMatcher } from "../src/blocklist/matcher.js";
import { ApiClient, ApiError } from "../src/control/api-client.js";
import { BlocklistSync } from "../src/control/blocklist-sync.js";
import { ConfigSync, NoConfigurationError, parseSse } from "../src/control/config-sync.js";
import { EventSink } from "../src/control/event-sink.js";
import { counterMap, HeartbeatLoop, RecentErrors } from "../src/control/heartbeat.js";
import { LocalCache } from "../src/control/local-cache.js";
import { dnsQueryEvent, type EngineEvent } from "../src/telemetry/events.js";
import { silentLogger } from "../src/util/log.js";
import { type FakeApi, startFakeApi, TOKEN, waitFor } from "./helpers/fake-api.js";

const ev = (i: number): EngineEvent =>
    dnsQueryEvent({
        clientIp: "192.168.1.2",
        clientMac: null,
        qname: `q${i}.example`,
        qtype: "A",
        action: "allowed",
    });

let dir: string;
let api: FakeApi;
let client: ApiClient;
beforeEach(async () => {
    dir = mkdtempSync(path.join(tmpdir(), "sentinel-engine-"));
    api = await startFakeApi();
    client = new ApiClient({ baseUrl: api.url, token: TOKEN, timeoutMs: 2000 });
});
afterEach(async () => {
    await api.close();
    rmSync(dir, { recursive: true, force: true });
});

describe("api client", () => {
    it("sends the bearer token and maps errors", async () => {
        const bad = new ApiClient({ baseUrl: api.url, token: "nope-nope-nope-nope" });
        await expect(bad.getConfig()).rejects.toMatchObject({
            status: 401,
            code: "engine_unauthenticated",
            retryable: false,
        });
        api.down = 503;
        await expect(client.getConfig()).rejects.toMatchObject({ status: 503, retryable: true });
        api.down = 0;
        const res = await client.getConfig();
        expect(res.status).toBe(200);
        const etag = res.status === 200 ? res.etag : null;
        expect(await client.getConfig(etag)).toEqual({ status: 304 });
        const dead = new ApiClient({ baseUrl: "http://127.0.0.1:1", token: TOKEN, timeoutMs: 500 });
        await expect(dead.getConfig()).rejects.toMatchObject({ status: 0, retryable: true });
    });
});

describe("event sink", () => {
    const sink = (over: Partial<ConstructorParameters<typeof EventSink>[0]> = {}) =>
        new EventSink({
            client,
            spoolDir: path.join(dir, "spool"),
            log: silentLogger,
            flushMs: 50,
            batchSize: 100,
            backoffMinMs: 50,
            backoffMaxMs: 200,
            ...over,
        });

    it("batches, gzips and delivers", async () => {
        const posted: number[] = [];
        const s = sink({
            client: {
                postEvents: async (body) => {
                    const parsed = JSON.parse(gunzipSync(body).toString()) as { events: unknown[] };
                    posted.push(parsed.events.length);
                    return client.postEvents(body);
                },
            },
        });
        s.start();
        for (let i = 0; i < 250; i++) s.push(ev(i));
        await waitFor(() => api.events.length === 250);
        expect(Math.max(...posted)).toBeLessThanOrEqual(100);
        expect(s.stats).toMatchObject({ sent: 250, accepted: 250, dropped: 0 });
        await s.stop();
    });

    it("never blocks: push is O(1) and drops the oldest past the bound", () => {
        const s = sink({ maxQueue: 1000 });
        const started = performance.now();
        for (let i = 0; i < 50_000; i++) s.push(ev(i));
        expect(performance.now() - started).toBeLessThan(2000);
        expect(s.size).toBe(1000);
        expect(s.stats.dropped).toBe(49_000);
    });

    it("spools while the API is down, replays on recovery, without duplicates", async () => {
        api.down = -1;
        const s = sink();
        s.start();
        for (let i = 0; i < 300; i++) s.push(ev(i));
        await waitFor(() => s.stats.spooled === 300, 5000);
        expect(readdirSync(path.join(dir, "spool")).length).toBeGreaterThan(0);
        expect(s.backingOff).toBe(true);
        api.down = 0;
        await waitFor(() => api.events.length === 300, 8000);
        expect(api.uuids.size).toBe(300);
        expect(s.stats.replayed).toBe(300);
        await waitFor(() => readdirSync(path.join(dir, "spool")).length === 0);
        await s.stop();
    });

    it("replays a spool left by a previous run", async () => {
        api.down = 503;
        const first = sink();
        first.start();
        for (let i = 0; i < 40; i++) first.push(ev(i));
        await first.stop(); // nothing delivered: everything is on disk
        expect(first.stats.spooled).toBe(40);
        api.down = 0;
        const second = sink();
        second.start();
        await waitFor(() => api.events.length === 40, 5000);
        await second.stop();
    });

    it("caps the spool, dropping (and counting) the oldest files", async () => {
        api.down = -1;
        const s = sink({ spoolMaxBytes: 20_000, batchSize: 50 });
        s.start();
        for (let round = 0; round < 6; round++) {
            for (let i = 0; i < 50; i++) s.push(ev(round * 50 + i));
            await s.flush();
        }
        await waitFor(() => s.stats.dropped > 0, 5000);
        expect(s.stats.spoolBytes).toBeLessThanOrEqual(20_000 + 15_000);
        await s.stop();
    });

    it("drops batches the API refuses as invalid, and splits on 413", async () => {
        let calls = 0;
        const s = sink({
            client: {
                postEvents: async (body) => {
                    calls++;
                    const n = (JSON.parse(gunzipSync(body).toString()) as { events: unknown[] }).events
                        .length;
                    if (n > 30) throw new ApiError(413, "too_large", "too large");
                    if (n === 1) throw new ApiError(422, "bad", "bad");
                    return { accepted: n, duplicate: 0, rejected: 0, errors: [] };
                },
            },
        });
        for (let i = 0; i < 100; i++) s.push(ev(i));
        await s.flush();
        expect(s.stats.accepted).toBe(100);
        expect(calls).toBeGreaterThan(3);
        s.push(ev(1));
        await s.flush();
        expect(s.stats.rejected).toBe(1);
    });
});

describe("config sync", () => {
    const setup = (opts: { sse?: boolean; pollMs?: number; useCache?: boolean } = {}) => {
        const cache = new LocalCache(dir);
        const applied: number[] = [];
        const blocklists = new BlocklistSync(client, cache, silentLogger);
        const sync = new ConfigSync({
            client,
            blocklists,
            cache: opts.useCache === false ? null : cache,
            log: silentLogger,
            apply: (s) => {
                if ((s as { bad?: boolean }).bad) throw new Error("invalid snapshot");
                applied.push(s.version);
            },
            pollMs: opts.pollMs ?? 30_000,
            sse: opts.sse ?? true,
            backoffMinMs: 50,
            backoffMaxMs: 100,
        });
        return { sync, applied, blocklists, cache };
    };

    it("initial pull, then ETag 304s", async () => {
        api.setList("dns", ["ads.example"]);
        const { sync, applied, blocklists } = setup({ sse: false });
        expect(await sync.start()).toBe("api");
        expect(applied).toEqual([1]);
        expect(blocklists.matcher("dns").match("x.ads.example")).toBe("ads.example");
        await sync.refreshAll();
        expect(applied).toEqual([1]); // 304: not applied again
        expect(api.requests.filter((r) => r.status === 304).length).toBe(3);
        await sync.stop();
    });

    it("SSE events trigger a re-pull", async () => {
        const { sync, applied, blocklists } = setup();
        await sync.start();
        await waitFor(() => sync.streamConnected);
        api.setConfig({ dns: { settings: { block_response: "null_ip" } } });
        await waitFor(() => applied.includes(2), 3000);
        api.setList("dns", ["tracker.example"]);
        await waitFor(() => blocklists.matcher("dns").match("tracker.example"), 3000);
        expect(blocklists.versions().dns).toBe(api.lists.dns.version);
        await sync.stop();
    });

    it("falls back to polling when the stream drops, and reconnects", async () => {
        const { sync, applied } = setup({ pollMs: 200 });
        await sync.start();
        await waitFor(() => sync.streamConnected);
        api.streamBlocked = true;
        api.dropStreams();
        await waitFor(() => !sync.streamConnected);
        api.snapshot = { ...api.snapshot, version: 5 }; // change without any SSE event
        await waitFor(() => applied.includes(5), 3000);
        expect(sync.stats.polls).toBeGreaterThan(0);
        api.streamBlocked = false;
        await waitFor(() => sync.streamConnected, 3000);
        expect(sync.stats.streamConnects).toBeGreaterThanOrEqual(2);
        await sync.stop();
    });

    it("keeps the previous configuration when a snapshot is rejected", async () => {
        const { sync, applied } = setup({ sse: false });
        await sync.start();
        api.snapshot = { ...api.snapshot, version: 2, bad: true } as never;
        await sync.refreshAll();
        expect(applied).toEqual([1]);
        expect(sync.appliedConfigVersion).toBe(1);
        expect(sync.stats.configRejected).toBe(1);
        await sync.stop();
    });

    it("starts from the local cache when the API is down, and catches up later", async () => {
        api.setList("dns", ["cached.example"]);
        const first = setup({ sse: false });
        await first.sync.start();
        await first.sync.stop();

        api.down = -1;
        const second = setup({ sse: false, pollMs: 100 });
        expect(await second.sync.start()).toBe("cache");
        expect(second.applied).toEqual([1]);
        expect(second.blocklists.matcher("dns").match("cached.example")).toBe("cached.example");
        api.down = 0;
        api.snapshot = { ...api.snapshot, version: 3 };
        await waitFor(() => second.applied.includes(3), 3000);
        await second.sync.stop();
    });

    it("throws NoConfigurationError when the API is down and nothing is cached", async () => {
        api.down = -1;
        const { sync } = setup({ sse: false, useCache: false });
        await expect(sync.start()).rejects.toBeInstanceOf(NoConfigurationError);
    });

    it("re-fetches when a heartbeat says the API is ahead", async () => {
        const { sync, applied } = setup({ sse: false });
        await sync.start();
        api.snapshot = { ...api.snapshot, version: 9 };
        sync.onDesired({ config_version: 9, blocklist_versions: { dns: 1, proxy: 1 } });
        await waitFor(() => applied.includes(9));
        expect(sync.appliedConfigVersion).toBe(9);
        await sync.stop();
    });

    it("parses SSE blocks", () => {
        expect(parseSse('event: config_changed\ndata: {"version":3}')).toEqual({
            event: "config_changed",
            data: '{"version":3}',
        });
        expect(parseSse(": comment\ndata: a\ndata: b")).toEqual({ event: "message", data: "a\nb" });
    });
});

describe("blocklist sync", () => {
    it("uses ETags and swaps in a new matcher without blocking lookups", async () => {
        const swaps: string[] = [];
        const sync = new BlocklistSync(client, new LocalCache(dir), silentLogger, (t) => swaps.push(t));
        api.setList(
            "dns",
            Array.from({ length: 200_000 }, (_, i) => `d${i}.example`),
        );
        const old = sync.matcher("dns");
        let lookups = 0;
        const timer = setInterval(() => {
            sync.matcher("dns").match("d5.example");
            lookups++;
        }, 1);
        expect(await sync.refresh("dns")).toBe(true);
        clearInterval(timer);
        expect(lookups).toBeGreaterThan(0); // the event loop kept running during the build
        expect(old).toBe(DomainMatcher.empty);
        expect(sync.matcher("dns").size).toBe(200_000);
        expect(await sync.refresh("dns")).toBe(false); // 304
        expect(swaps).toEqual(["dns"]);
        const cached = await new LocalCache(dir).loadBlocklist("dns");
        expect(cached?.version).toBe(api.lists.dns.version);
    });
});

describe("heartbeat", () => {
    it("posts a payload that matches the contract and reacts to desired versions", async () => {
        const schema = JSON.parse(
            readFileSync(new URL("../../api/openapi.json", import.meta.url), "utf8"),
        ) as {
            components: {
                schemas: Record<string, { properties: Record<string, unknown>; required?: string[] }>;
            };
        };
        const hbSchema = schema.components.schemas.Heartbeat!;
        const componentKeys = Object.keys(schema.components.schemas.EngineComponents!.properties);
        const desired = vi.fn();
        const errors = new RecentErrors(3);
        ["a", "b", "a", "c", "d"].forEach((m) => errors.add(m));
        expect(errors.list()).toEqual(["d", "c", "a"]);
        const loop = new HeartbeatLoop({
            client,
            log: silentLogger,
            intervalMs: 50,
            build: () => ({
                engine_version: "2.0.0-dev",
                applied_config_version: 1,
                applied_blocklist_versions: { dns: 1, proxy: 1 },
                uptime_seconds: 3,
                components: {
                    dns_listening: true,
                    proxy_listening: false,
                    system_dns_applied: false,
                    system_proxy_applied: false,
                    kill_switch_active: false,
                },
                counters: counterMap({ dns_queries: 5, bad: Number.NaN }),
                last_errors: errors.list(),
            }),
            onAck: (ack) => desired(ack.desired),
        });
        loop.start();
        await waitFor(() => api.heartbeats.length >= 2);
        await loop.stop();
        const body = api.heartbeats[0]!;
        for (const key of Object.keys(body)) expect(Object.keys(hbSchema.properties)).toContain(key);
        for (const key of hbSchema.required ?? []) expect(body).toHaveProperty(key);
        for (const key of Object.keys(body.components as object)) expect(componentKeys).toContain(key);
        expect(body.counters).toEqual({ dns_queries: 5 });
        expect(desired).toHaveBeenCalledWith({ config_version: 1, blocklist_versions: { dns: 1, proxy: 1 } });

        api.down = -1;
        await loop.beat();
        expect(loop.failures).toBe(1);
    });
});
