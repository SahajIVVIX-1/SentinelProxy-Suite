/** The whole engine against a fake API and a fake upstream (random ports, temp DATA_DIR). */
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { Writable } from "node:stream";
import tls from "node:tls";
import dnsPacket from "dns-packet";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Env } from "../src/config/env.js";
import { Engine } from "../src/engine.js";
import { DryRunDriver } from "../src/system/dryrun.js";
import { connectVia, makeCa, TEST_PASSPHRASE } from "./helpers/net.js";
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
    ENGINE_ENV: "development",
    PROXY_HOST: "127.0.0.1",
    PROXY_PORT: 0 as never, // random port
    GATEWAY_ENABLED: false,
    GATEWAY_HOST: "127.0.0.1",
    GATEWAY_HTTPS_PORT: 0 as never,
    GATEWAY_HTTP_PORT: 0 as never,
    SYSTEM_ADAPTERS: [],
    HOST_RECONCILE_SECONDS: 60,
    HOST_TRIAL_SECONDS: 0, // trial mode has its own tests
    caDir: path.join(dir, "ca"),
    systemDriver: "dryrun",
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

    it("runs the proxy, reconciles the (dry-run) host, reports drift, restores on stop (fail_open)", async () => {
        const host = new DryRunDriver(null);
        const original = structuredClone(host.host);
        api.setConfig({
            proxy: { enabled: true },
            system: {
                set_system_dns_on_start: true,
                set_system_proxy_on_start: true,
                kill_switch_mode: "proxy_only",
            },
        });
        const engine = new Engine(env(), { logDestination: sinkStream, hostDriver: host });
        engines.push(engine);
        await engine.start(100);
        expect(engine.proxy.listening).toBe(true);
        const proxyPort = engine.proxyPort!;
        // the proxy answers (origin-form request → the "this is a proxy" page) and the host points at it
        const res = await fetch(`http://127.0.0.1:${proxyPort}/`);
        expect(res.status).toBe(400);
        expect(host.host.winInet).toMatchObject({ enable: true, server: `127.0.0.1:${proxyPort}` });
        expect(host.host.rules.length).toBe(6);
        // DNS is on a random high port, so system DNS is (correctly) not applied
        expect(host.host.adapters[0]!.dns.v4).toEqual({ mode: "dhcp" });
        await waitFor(
            () => api.heartbeats.some((h) => (h.components as Record<string, boolean>).system_proxy_applied),
            3000,
        );
        const hb = api.heartbeats.findLast(
            (h) => (h.components as Record<string, boolean>).system_proxy_applied,
        )!;
        expect(hb.components).toMatchObject({
            proxy_listening: true,
            system_proxy_applied: true,
            system_dns_applied: false,
            kill_switch_active: true,
        });
        expect((hb.host_drift as Array<{ message: string }>)[0]!.message).toContain(
            "Windows can only use DNS servers on port 53",
        );
        expect(engine.dashboardUrl()).toMatch(/^https:\/\/sentinel\.local(:\d+)?\/$/);

        // turning the system proxy off via the API restores that part
        api.setConfig({ system: { set_system_proxy_on_start: false } });
        await waitFor(() => !host.host.winInet.enable, 5000);
        await engine.stop();
        expect(host.host).toEqual(original);
        expect(host.commands.some((c) => c.file === "netsh" && c.args[0] === "winhttp")).toBe(true);
    });

    it("trial mode: reports the pending change, keeps it when the dashboard confirms, undoes it otherwise", async () => {
        const host = new DryRunDriver(null);
        const original = structuredClone(host.host);
        api.setConfig({ proxy: { enabled: true }, system: { set_system_proxy_on_start: true } });
        const engine = new Engine(env({ HOST_TRIAL_SECONDS: 2 }), {
            logDestination: sinkStream,
            hostDriver: host,
        });
        engines.push(engine);
        await engine.start(100);
        expect(host.host.winInet.enable).toBe(true);
        await waitFor(() => api.heartbeats.some((h) => h.host_trial), 3000);
        const trial = api.heartbeats.findLast((h) => h.host_trial)!.host_trial as {
            id: string;
            parts: string[];
        };
        expect(trial.parts).toEqual(["proxy"]);
        // not confirmed: undone at the deadline (checked every second), and reported
        await waitFor(() => !host.host.winInet.enable, 5000);
        expect(host.host).toEqual(original);
        await waitFor(() => api.heartbeats.at(-1)!.host_trial === null, 3000);
        expect(logs.join("")).toContain("trial expired");
        // off and on again: a new trial, confirmed via the heartbeat ack this time
        api.setConfig({ system: { set_system_proxy_on_start: false } });
        await waitFor(() => engine.compiled?.host.setSystemProxy === false, 3000);
        await engine.reconcileHost();
        api.setConfig({ system: { set_system_proxy_on_start: true } });
        await waitFor(() => host.host.winInet.enable, 5000);
        const second = engine.host.status.trial!;
        expect(second.id).not.toBe(trial.id);
        api.confirmHostTrial = second.id;
        await waitFor(() => engine.host.status.trial === null, 3000);
        await new Promise((r) => setTimeout(r, 2500)); // past the old deadline: still applied
        expect(host.host.winInet.enable).toBe(true);
        expect(logs.join("")).toContain("host changes confirmed");
        await engine.stop();
        expect(host.host).toEqual(original);
    });

    it("loads the root CA for the HTTPS gateway; reports a missing CA instead of creating one", async () => {
        const caDir = path.join(dir, "ca");
        const ca = await makeCa(caDir);
        api.setConfig({ proxy: { enabled: true } });
        const engine = new Engine(env({ GATEWAY_ENABLED: true, CA_PASSPHRASE: TEST_PASSPHRASE, caDir }), {
            logDestination: sinkStream,
        });
        engines.push(engine);
        await engine.start(100);
        expect(engine.gateway?.listening).toBe(true);
        expect(engine.issuer).not.toBeNull();
        const port = engine.gateway!.ports().https!;
        expect(engine.dashboardUrl()).toBe(`https://sentinel.local:${port}/`);
        // the dashboard through the engine's own proxy lands on its gateway (private-destination guard on)
        const c = await connectVia(engine.proxyPort!, "sentinel.local:443");
        expect(c.status).toBe(200);
        const t = tls.connect({ socket: c.socket, servername: "sentinel.local", ca: [ca.certPem] });
        await new Promise((r) => t.once("secureConnect", r));
        expect(t.getPeerCertificate().subject.CN).toBe("sentinel.local");
        t.destroy();
        await engine.stop();

        const missing = new Engine(
            env({ GATEWAY_ENABLED: true, CA_PASSPHRASE: TEST_PASSPHRASE, caDir: path.join(dir, "nope") }),
            { logDestination: sinkStream },
        );
        engines.push(missing);
        await missing.start(100);
        expect(missing.gateway).toBeNull();
        expect(logs.join("")).toContain("cannot load the root CA");
        expect(existsSync(path.join(dir, "nope"))).toBe(false); // never generated implicitly
        const nopass = new Engine(env({ GATEWAY_ENABLED: true }), { logDestination: sinkStream });
        engines.push(nopass);
        await nopass.start(100);
        expect(logs.join("")).toContain("CA_PASSPHRASE is not set");
        expect(logs.join("")).not.toContain(TEST_PASSPHRASE);
    });

    it("listens on the gateway ports from the API and moves when they change", async () => {
        const free = async () => {
            const s = net.createServer();
            await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
            const port = (s.address() as net.AddressInfo).port;
            await new Promise((r) => s.close(r));
            return port;
        };
        const [a, b, c, d] = [await free(), await free(), await free(), await free()];
        const caDir = path.join(dir, "ca");
        const ca = await makeCa(caDir);
        api.setConfig({ proxy: { enabled: true }, gateway: { https_port: a, http_port: b } });
        const engine = new Engine(
            env({
                GATEWAY_ENABLED: true,
                CA_PASSPHRASE: TEST_PASSPHRASE,
                caDir,
                GATEWAY_HTTPS_PORT: undefined,
                GATEWAY_HTTP_PORT: undefined,
                GATEWAY_STANDARD_PORTS: false, // never 443/80 in tests
            }),
            { logDestination: sinkStream },
        );
        engines.push(engine);
        await engine.start(100);
        expect(engine.gateway!.ports()).toEqual({ https: a, http: b });
        expect(engine.dashboardUrl()).toBe(`https://sentinel.local:${a}/`);

        await waitFor(() => engine.sync.streamConnected);
        api.setConfig({ gateway: { https_port: c, http_port: d } });
        await waitFor(() => engine.gateway!.ports().https === c, 5000);
        expect(engine.gateway!.ports().http).toBe(d);
        expect(engine.dashboardUrl()).toBe(`https://sentinel.local:${c}/`);
        // CONNECT to the dashboard on its configured port lands on the gateway
        const tunnel = await connectVia(engine.proxyPort!, `sentinel.local:${c}`);
        expect(tunnel.status).toBe(200);
        const t = tls.connect({ socket: tunnel.socket, servername: "sentinel.local", ca: [ca.certPem] });
        await new Promise((r) => t.once("secureConnect", r));
        t.destroy();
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
