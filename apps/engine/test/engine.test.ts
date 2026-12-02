/** The whole engine against a fake API and a fake upstream (random ports, temp DATA_DIR). */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Writable } from "node:stream";
import dnsPacket from "dns-packet";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Env } from "../src/config/env.js";
import { Engine } from "../src/engine.js";
import { type FakeApi, makeSnapshot, startFakeApi, TOKEN, upstream, waitFor } from "./helpers/fake-api.js";
import { type FakeUpstream, query, startFakeUpstream, udpAsk } from "./helpers/fake-upstream.js";

let dir: string;
let api: FakeApi;
let up: FakeUpstream;
const engines: Engine[] = [];
const logs: string[] = [];

const env = (over: Partial<Env> = {}): Env => ({
    API_URL: api.url,
    ENGINE_API_TOKEN: TOKEN,
    DATA_DIR: dir,
    dataDir: dir,
    DNS_HOST: "127.0.0.1",
    DNS_PORT: 0 as never, // random port
    LOG_LEVEL: "info",
    HEARTBEAT_SECONDS: 1,
    POLL_SECONDS: 1,
    ENGINE_SSE: true,
    EVENT_FLUSH_MS: 100,
    EVENT_BATCH_SIZE: 500,
    EVENT_QUEUE_MAX: 10_000,
    SPOOL_MAX_MB: 5,
    UPSTREAM_TIMEOUT_MS: 1000,
    API_TIMEOUT_MS: 2000,
    ARP_ENABLED: false,
    ...over,
});

const sinkStream = new Writable({
    write(chunk, _enc, cb) {
        logs.push(String(chunk));
        cb();
    },
});

const startEngine = async (over: Partial<Env> = {}) => {
    const engine = new Engine(env(over), { logDestination: sinkStream });
    engines.push(engine);
    const source = await engine.start(100);
    return { engine, source };
};

beforeEach(async () => {
    dir = mkdtempSync(path.join(tmpdir(), "sentinel-engine-e-"));
    up = await startFakeUpstream();
    api = await startFakeApi(makeSnapshot({ dns: { upstreams: [upstream(up.port)] } }));
});
afterEach(async () => {
    await Promise.all(engines.splice(0).map((e) => e.stop()));
    await api.close();
    await up.close();
    rmSync(dir, { recursive: true, force: true });
    logs.length = 0;
});

describe("engine", () => {
    it("resolves, reports events, heartbeats with applied versions, and never logs the token", async () => {
        const { engine, source } = await startEngine();
        expect(source).toBe("api");
        const port = engine.dnsPort!;
        const p = dnsPacket.decode(await udpAsk(port, query("example.com")));
        expect(p.answers?.[0]).toMatchObject({ data: "192.0.2.10" });
        await waitFor(
            () => api.events.some((e) => e.qname === "example.com" && e.type === "dns_query"),
            3000,
        );
        await waitFor(() => api.heartbeats.some((h) => h.applied_config_version === 1), 3000);
        const hb = api.heartbeats.findLast((h) => h.applied_config_version === 1)!;
        expect(hb).toMatchObject({
            applied_config_version: 1,
            applied_blocklist_versions: { dns: 1, proxy: 1 },
            components: { dns_listening: true, proxy_listening: false },
        });
        expect((hb.counters as Record<string, number>).dns_queries).toBeGreaterThanOrEqual(1);
        expect(logs.join("")).not.toContain(TOKEN);
    });

    it("applies a blocklist change from SSE and reports the block", async () => {
        const { engine } = await startEngine();
        await waitFor(() => engine.sync.streamConnected);
        api.setList("dns", ["ads.example"]);
        await waitFor(() => engine.matcher("dns").match("x.ads.example"), 3000);
        const res = await udpAsk(engine.dnsPort!, query("x.ads.example"));
        expect(res.readUInt16BE(2) & 0x0f).toBe(3); // nxdomain mode in the fake snapshot
        await waitFor(
            () => api.events.some((e) => e.qname === "x.ads.example" && e.action === "blocked"),
            3000,
        );
    });

    it("starts from the local cache when the API is down, spools events, then delivers them", async () => {
        const first = await startEngine();
        await first.engine.stop();

        api.down = -1;
        const { engine, source } = await startEngine();
        expect(source).toBe("cache");
        const p = dnsPacket.decode(await udpAsk(engine.dnsPort!, query("offline.example")));
        expect(p.answers?.[0]).toMatchObject({ data: "192.0.2.10" });
        await waitFor(() => engine.sink.stats.spooled > 0, 5000);
        api.down = 0;
        await waitFor(() => api.events.some((e) => e.qname === "offline.example"), 10_000);
        const uuids = api.events.map((e) => e.uuid);
        expect(new Set(uuids).size).toBe(uuids.length);
    });

    it("stops and restarts the listener when DNS is disabled and re-enabled", async () => {
        const { engine } = await startEngine();
        await waitFor(() => engine.sync.streamConnected);
        api.setConfig({ dns: { settings: { enabled: false } } });
        await waitFor(() => !engine.server.listening, 3000);
        expect(engine.dnsPort).toBeNull();
        api.setConfig({ dns: { settings: { enabled: true } } });
        await waitFor(() => engine.server.listening, 3000);
        expect(engine.dnsPort).toBeGreaterThan(0);
    });

    it("forwards warnings as engine_log events (deduplicated) and lists them in last_errors", async () => {
        const { engine } = await startEngine();
        engine.log.child({ component: "dns" }).warn("upstream 1.2.3.4 timed out");
        engine.log.child({ component: "dns" }).warn("upstream 1.2.3.4 timed out");
        await waitFor(() => api.events.some((e) => e.type === "engine_log"), 3000);
        expect(
            api.events.filter((e) => e.type === "engine_log" && e.message === "upstream 1.2.3.4 timed out"),
        ).toHaveLength(1);
        await waitFor(() => (api.heartbeats.at(-1)?.last_errors as string[] | undefined)?.length, 3000);
        expect(api.heartbeats.at(-1)!.last_errors).toContain("dns: upstream 1.2.3.4 timed out");
    });

    it("waits for the API when there is no cache, then starts", async () => {
        api.down = -1;
        const engine = new Engine(env(), { logDestination: sinkStream });
        engines.push(engine);
        const started = engine.start(100);
        await new Promise((r) => setTimeout(r, 300));
        expect(engine.server.listening).toBe(false);
        api.down = 0;
        expect(await started).toBe("api");
        expect(engine.server.listening).toBe(true);
    });
});
