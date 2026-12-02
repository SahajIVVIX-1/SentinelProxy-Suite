/**
 * A fake control-plane API implementing the engine contract (config with ETag, blocklist export, SSE,
 * events with UUID dedupe, heartbeat) for engine tests. Can be put "down" (connections refused with 503
 * or destroyed) and can block the SSE stream.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { gunzipSync, gzipSync } from "node:zlib";
import type { ConfigSnapshot } from "../../src/config/compiled.js";

export const TOKEN = "test-engine-token-0123456789abcdef";

type DeepPartial<T> = { [K in keyof T]?: T[K] extends object ? DeepPartial<T[K]> : T[K] };

export function makeSnapshot(over: Record<string, unknown> = {}, version = 1): ConfigSnapshot {
    const base = {
        version,
        generated_at: new Date().toISOString(),
        dns: {
            settings: {
                enabled: true,
                listen_port: 53,
                block_response: "nxdomain",
                cache_enabled: true,
                cache_max_entries: 1000,
                cache_min_ttl_seconds: 0,
                cache_max_ttl_seconds: 86400,
                query_logging: true,
            },
            upstreams: [] as unknown[],
        },
        safesearch: { enabled: false, rewrites: [] as unknown[] },
        proxy: {
            enabled: false,
            port: 5954,
            tls_interception: false,
            no_intercept_hosts: [],
            allowed_connect_ports: [80, 443, 8443],
            block_private_destinations: true,
            log_mode: "host_only",
            safesearch_enabled: true,
        },
        gateway: { https_port: 5955, http_port: 5956, use_standard_ports: false },
        policies: { profiles: [] as unknown[], assignments: [] as unknown[] },
        blocklists: { sources: [], stats: { total: 0, custom: 0, by_applies_to: {}, by_source: [] } },
        adaptive: {
            settings: {
                nxdomain_window_minutes: 10,
                nxdomain_threshold: 5,
                suspicious_tlds: ["zip", "top"],
                tracker_keywords: ["ads", "track"],
            },
            ignored_domains: [],
        },
        system: {
            set_system_dns_on_start: false,
            set_system_proxy_on_start: false,
            kill_switch_mode: "off",
            log_retention_days: 30,
            max_log_rows: 1_000_000,
            dashboard_hostname: "sentinel.local",
            access_mode: "lan_open",
            allowed_client_cidrs: [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "127.0.0.0/8",
                "::1/128",
                "fc00::/7",
            ],
            fail_mode: "fail_open",
        },
        access: { allowed_macs: [] as string[] },
    };
    return merge(base, over) as unknown as ConfigSnapshot;
}

export function merge(a: Record<string, unknown>, b: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = { ...a };
    for (const [k, v] of Object.entries(b)) {
        const prev = out[k];
        out[k] =
            v &&
            typeof v === "object" &&
            !Array.isArray(v) &&
            prev &&
            typeof prev === "object" &&
            !Array.isArray(prev)
                ? merge(prev as Record<string, unknown>, v as Record<string, unknown>)
                : v;
    }
    return out;
}

export function upstream(port: number, over: Record<string, unknown> = {}): Record<string, unknown> {
    return {
        id: port,
        name: `fake-${port}`,
        address: "127.0.0.1",
        port,
        protocol: "udp",
        priority: 10,
        enabled: true,
        selected: true,
        ...over,
    };
}

export interface FakeApi {
    url: string;
    server: Server;
    snapshot: ConfigSnapshot;
    lists: Record<"dns" | "proxy", { version: number; text: string }>;
    events: Array<Record<string, unknown>>;
    uuids: Set<string>;
    heartbeats: Array<Record<string, unknown>>;
    requests: Array<{ method: string; path: string; status: number }>;
    /** 0 = up, 503 = answer 503, -1 = destroy connections */
    down: number;
    streamBlocked: boolean;
    /** Handed to the engine in the next heartbeat ack (the dashboard's "Keep these changes"). */
    confirmHostTrial: string | null;
    setConfig(over: DeepPartial<ConfigSnapshot> | Record<string, unknown>): void;
    setList(target: "dns" | "proxy", domains: string[]): void;
    emit(event: string, data: unknown): void;
    dropStreams(): void;
    streams: number;
    close(): Promise<void>;
}

export async function startFakeApi(initial: ConfigSnapshot = makeSnapshot()): Promise<FakeApi> {
    const streams = new Set<ServerResponse>();
    const api: FakeApi = {
        url: "",
        server: null as unknown as Server,
        snapshot: initial,
        lists: { dns: { version: 1, text: "" }, proxy: { version: 1, text: "" } },
        events: [],
        uuids: new Set(),
        heartbeats: [],
        requests: [],
        down: 0,
        streamBlocked: false,
        confirmHostTrial: null,
        get streams() {
            return streams.size;
        },
        setConfig(over) {
            api.snapshot = makeSnapshotFrom(api.snapshot, over as Record<string, unknown>);
            api.emit("config_changed", { version: api.snapshot.version });
        },
        setList(target, domains) {
            api.lists[target] = {
                version: api.lists[target].version + 1,
                text: domains.join("\n") + (domains.length ? "\n" : ""),
            };
            api.emit("blocklist_changed", { applies_to: target, version: api.lists[target].version });
        },
        emit(event, data) {
            for (const s of streams) s.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
        },
        dropStreams() {
            for (const s of streams) s.destroy();
            streams.clear();
        },
        close: async () => {
            api.dropStreams();
            api.server.closeAllConnections();
            await new Promise<void>((r) => api.server.close(() => r()));
        },
    };

    const body = (req: IncomingMessage): Promise<Buffer> =>
        new Promise((resolve) => {
            const chunks: Buffer[] = [];
            req.on("data", (c: Buffer) => chunks.push(c));
            req.on("end", () => resolve(Buffer.concat(chunks)));
        });

    api.server = createServer(async (req, res) => {
        const url = new URL(req.url ?? "/", "http://x");
        const send = (status: number, payload?: unknown, headers: Record<string, string> = {}): void => {
            api.requests.push({ method: req.method ?? "GET", path: url.pathname, status });
            res.writeHead(status, { "content-type": "application/json", ...headers });
            res.end(payload === undefined ? undefined : JSON.stringify(payload));
        };
        if (api.down === -1) {
            req.socket.destroy();
            return;
        }
        if (api.down) return send(api.down, { error: { code: "down", message: "down" } });
        if (req.headers.authorization !== `Bearer ${TOKEN}`)
            return send(401, { error: { code: "engine_unauthenticated" } });

        if (url.pathname === "/api/v1/engine/config") {
            const etag = `"${api.snapshot.version}"`;
            if (req.headers["if-none-match"] === etag) return send(304, undefined, { etag });
            return send(200, api.snapshot, { etag, "x-config-version": String(api.snapshot.version) });
        }
        if (url.pathname === "/api/v1/engine/blocklist/export") {
            const target = url.searchParams.get("applies_to") as "dns" | "proxy";
            const list = api.lists[target];
            const etag = `"bl-${target}-${list.version}"`;
            if (req.headers["if-none-match"] === etag) return send(304, undefined, { etag });
            api.requests.push({ method: "GET", path: url.pathname, status: 200 });
            res.writeHead(200, {
                "content-type": "text/plain; charset=utf-8",
                "content-encoding": "gzip",
                etag,
                "x-blocklist-version": String(list.version),
            });
            res.end(gzipSync(list.text));
            return;
        }
        if (url.pathname === "/api/v1/engine/stream") {
            if (api.streamBlocked) return send(503, { error: { code: "blocked" } });
            api.requests.push({ method: "GET", path: url.pathname, status: 200 });
            res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
            res.write(
                `event: hello\ndata: ${JSON.stringify({ config_version: api.snapshot.version, blocklist_versions: { dns: api.lists.dns.version, proxy: api.lists.proxy.version } })}\n\n`,
            );
            streams.add(res);
            req.on("close", () => streams.delete(res));
            return;
        }
        if (url.pathname === "/api/v1/engine/events" && req.method === "POST") {
            let raw = await body(req);
            if (req.headers["content-encoding"] === "gzip") raw = gunzipSync(raw);
            const parsed = JSON.parse(raw.toString("utf8")) as { events: Array<Record<string, unknown>> };
            let accepted = 0;
            let duplicate = 0;
            for (const e of parsed.events) {
                if (api.uuids.has(e.uuid as string)) duplicate++;
                else {
                    api.uuids.add(e.uuid as string);
                    api.events.push(e);
                    accepted++;
                }
            }
            return send(200, { accepted, duplicate, rejected: 0, errors: [] });
        }
        if (url.pathname === "/api/v1/engine/heartbeat" && req.method === "POST") {
            api.heartbeats.push(JSON.parse((await body(req)).toString("utf8")) as Record<string, unknown>);
            return send(200, {
                received_at: new Date().toISOString(),
                desired: {
                    config_version: api.snapshot.version,
                    blocklist_versions: { dns: api.lists.dns.version, proxy: api.lists.proxy.version },
                },
                confirm_host_trial: api.confirmHostTrial,
            });
        }
        send(404, { error: { code: "not_found" } });
    });
    await new Promise<void>((resolve) => api.server.listen(0, "127.0.0.1", () => resolve()));
    api.url = `http://127.0.0.1:${(api.server.address() as AddressInfo).port}`;
    return api;
}

function makeSnapshotFrom(prev: ConfigSnapshot, over: Record<string, unknown>): ConfigSnapshot {
    const next = merge(prev as unknown as Record<string, unknown>, over) as unknown as ConfigSnapshot;
    next.version = prev.version + 1;
    return next;
}

export async function waitFor<T>(
    fn: () => T | Promise<T>,
    timeoutMs = 5000,
    stepMs = 20,
): Promise<NonNullable<T>> {
    const until = Date.now() + timeoutMs;
    for (;;) {
        const v = await fn();
        if (v) return v as NonNullable<T>;
        if (Date.now() > until) throw new Error(`waitFor timed out after ${timeoutMs} ms`);
        await new Promise((r) => setTimeout(r, stepMs));
    }
}
