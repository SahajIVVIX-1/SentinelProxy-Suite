/** Wires the engine together: control plane (sync, events, heartbeat) + DNS data plane. */
import { isIPv6 } from "node:net";
import path from "node:path";
import type { DomainMatcher } from "./blocklist/matcher.js";
import { compileConfig, type CompiledConfig } from "./config/compiled.js";
import type { Env } from "./config/env.js";
import { ApiClient } from "./control/api-client.js";
import { BlocklistSync } from "./control/blocklist-sync.js";
import { ConfigSync, NoConfigurationError } from "./control/config-sync.js";
import { EventSink } from "./control/event-sink.js";
import { counterMap, ENGINE_VERSION, HeartbeatLoop, RecentErrors } from "./control/heartbeat.js";
import { LocalCache } from "./control/local-cache.js";
import { ArpTable } from "./devices/arp.js";
import { DnsCache } from "./dns/cache.js";
import { Resolver } from "./dns/resolver.js";
import { detectLanIps } from "./dns/responder.js";
import { DnsServer } from "./dns/server.js";
import { DnsService, type RuntimeState } from "./dns/service.js";
import { engineLogEvent } from "./telemetry/events.js";
import { createLogger, type Logger } from "./util/log.js";

export interface EngineDeps {
    fetch?: typeof fetch;
    logDestination?: Parameters<typeof createLogger>[2];
    now?: () => number;
}

export class Engine {
    readonly log: Logger;
    readonly client: ApiClient;
    readonly cache: LocalCache;
    readonly sink: EventSink;
    readonly blocklists: BlocklistSync;
    readonly sync: ConfigSync;
    readonly resolver: Resolver;
    readonly dnsCache: DnsCache;
    readonly dns: DnsService;
    readonly server: DnsServer;
    readonly heartbeat: HeartbeatLoop;
    readonly arp: ArpTable;
    readonly errors = new RecentErrors();
    private config: CompiledConfig | null = null;
    private readonly startedAt = Date.now();
    private stopping = false;
    private dnsReconcile: Promise<void> = Promise.resolve();
    private boundPort: number | null = null;
    private readonly lastForwarded = new Map<string, number>();
    private lanIps: { v4: string | null; v6: string | null };

    constructor(
        readonly env: Env,
        deps: EngineDeps = {},
    ) {
        this.log = createLogger(
            env.LOG_LEVEL,
            (level, component, message) => this.onLog(level, component, message),
            deps.logDestination,
        );
        this.client = new ApiClient({
            baseUrl: env.API_URL,
            token: env.ENGINE_API_TOKEN,
            timeoutMs: env.API_TIMEOUT_MS,
            ...(deps.fetch ? { fetch: deps.fetch } : {}),
        });
        this.cache = new LocalCache(env.dataDir);
        this.sink = new EventSink({
            client: this.client,
            spoolDir: path.join(env.dataDir, "engine-spool"),
            log: this.log.child({ component: "events" }),
            flushMs: env.EVENT_FLUSH_MS,
            batchSize: env.EVENT_BATCH_SIZE,
            maxQueue: env.EVENT_QUEUE_MAX,
            spoolMaxBytes: env.SPOOL_MAX_MB * 1024 * 1024,
        });
        this.dnsCache = new DnsCache({ maxEntries: 10_000, minTtl: 0, maxTtl: 86_400 });
        this.blocklists = new BlocklistSync(
            this.client,
            this.cache,
            this.log.child({ component: "blocklist" }),
            (target) => {
                if (target === "dns") this.dnsCache.clear(); // cached answers may now be blocked
            },
        );
        this.resolver = new Resolver({ timeoutMs: env.UPSTREAM_TIMEOUT_MS });
        this.arp = new ArpTable({
            enabled: env.ARP_ENABLED,
            onError: (err) =>
                this.log.child({ component: "arp" }).debug({ err }, "neighbour table refresh failed"),
        });
        const detected = detectLanIps();
        this.lanIps = env.ENGINE_LAN_IP
            ? isIPv6(env.ENGINE_LAN_IP)
                ? { v4: detected.v4, v6: env.ENGINE_LAN_IP }
                : { v4: env.ENGINE_LAN_IP, v6: detected.v6 }
            : detected;
        this.dns = new DnsService({
            state: () => this.state(),
            resolver: this.resolver,
            cache: this.dnsCache,
            arp: this.arp,
            emit: (e) => this.sink.push(e),
            lanIps: () => this.lanIps,
            ...(deps.now ? { now: deps.now } : {}),
        });
        this.server = new DnsServer(this.dns.handle, this.log.child({ component: "dns" }));
        this.sync = new ConfigSync({
            client: this.client,
            blocklists: this.blocklists,
            cache: this.cache,
            log: this.log.child({ component: "sync" }),
            apply: (snapshot) => this.applyConfig(compileConfig(snapshot)),
            pollMs: env.POLL_SECONDS * 1000,
            sse: env.ENGINE_SSE,
        });
        this.heartbeat = new HeartbeatLoop({
            client: this.client,
            log: this.log.child({ component: "heartbeat" }),
            intervalMs: env.HEARTBEAT_SECONDS * 1000,
            build: () => this.heartbeatBody(),
            onAck: (ack) => this.sync.onDesired(ack.desired),
        });
    }

    state(): RuntimeState | null {
        return this.config ? { config: this.config, dnsBlocklist: this.blocklists.matcher("dns") } : null;
    }

    get dnsPort(): number | null {
        return this.server.address()?.port ?? null;
    }

    /** Atomic swap: everything derived from the snapshot is built before this runs. */
    private applyConfig(next: CompiledConfig): void {
        const prev = this.config;
        this.config = next;
        this.resolver.setUpstreams(next.dns.upstreams);
        this.dnsCache.configure({
            maxEntries: next.dns.cache.enabled ? next.dns.cache.maxEntries : 0,
            minTtl: next.dns.cache.minTtl,
            maxTtl: next.dns.cache.maxTtl,
        });
        if (prev) this.dnsCache.clear(); // policy or upstream changes invalidate cached decisions
        this.dnsReconcile = this.dnsReconcile.then(() => this.reconcileDns()).catch(() => {});
    }

    /** Start, stop or move the DNS listener to match dns.enabled / listen_port (DNS_PORT overrides). */
    private async reconcileDns(): Promise<void> {
        const config = this.config;
        if (!config || this.stopping) return;
        const port = this.env.DNS_PORT ?? config.dns.listenPort;
        const want = config.dns.enabled;
        if (this.server.listening && (!want || this.boundPort !== port)) {
            await this.server.stop();
            this.boundPort = null;
            this.log.info("dns listener stopped");
        }
        if (want && !this.server.listening) {
            try {
                await this.server.start(this.env.DNS_HOST, port);
                this.boundPort = port;
            } catch (err) {
                this.log
                    .child({ component: "dns" })
                    .error({ err, host: this.env.DNS_HOST, port }, "cannot start the DNS listener");
            }
        }
    }

    private heartbeatBody(): Parameters<ApiClient["heartbeat"]>[0] {
        const s = this.sink.stats;
        return {
            engine_version: ENGINE_VERSION,
            applied_config_version: this.sync.appliedConfigVersion,
            applied_blocklist_versions: this.blocklists.versions(),
            uptime_seconds: Math.floor((Date.now() - this.startedAt) / 1000),
            components: {
                dns_listening: this.server.listening,
                proxy_listening: false, // Step 6b
                system_dns_applied: false, // Step 6b (host reconciler)
                system_proxy_applied: false,
                kill_switch_active: false,
            },
            counters: counterMap(
                { ...this.dns.counters },
                {
                    dns_cache_entries: this.dnsCache.size,
                    upstream_timeouts: this.resolver.stats.timeouts,
                    upstream_spoofed_replies: this.resolver.stats.spoofedReplies,
                    upstream_mismatched_replies: this.resolver.stats.mismatchedReplies,
                    upstream_tcp_fallbacks: this.resolver.stats.tcpFallbacks,
                    events_queued: s.queued,
                    events_sent: s.sent,
                    events_dropped: s.dropped,
                    events_spooled: s.spooled,
                    events_replayed: s.replayed,
                    events_rejected: s.rejected,
                    blocklist_dns_entries: this.blocklists.matcher("dns").size,
                    blocklist_proxy_entries: this.blocklists.matcher("proxy").size,
                    sse_connected: this.sync.streamConnected ? 1 : 0,
                },
            ),
            last_errors: this.errors.list(),
        };
    }

    private onLog(level: "warn" | "error", component: string, message: string): void {
        this.errors.add(`${component}: ${message}`);
        // forward at most one copy of the same message per minute as an engine_log event
        const key = `${component}|${message}`;
        const now = Date.now();
        if ((this.lastForwarded.get(key) ?? 0) > now - 60_000) return;
        this.lastForwarded.set(key, now);
        if (this.lastForwarded.size > 500) this.lastForwarded.delete(this.lastForwarded.keys().next().value!);
        this.sink?.push(engineLogEvent(level, component, message));
    }

    /**
     * Start: configuration (API or cache; waits and retries while neither is available), DNS listener,
     * event delivery and heartbeats.
     */
    async start(retryMs = 5000): Promise<"api" | "cache"> {
        this.sink.start();
        this.heartbeat.start();
        for (;;) {
            try {
                const source = await this.sync.start();
                await this.dnsReconcile;
                this.log.info(
                    { source, version: this.sync.appliedConfigVersion, dnsPort: this.dnsPort },
                    "engine started",
                );
                return source;
            } catch (err) {
                if (!(err instanceof NoConfigurationError) || this.stopping) throw err;
                this.log.warn({ err }, "waiting for the API (no cached configuration yet)");
                await new Promise((r) => setTimeout(r, retryMs));
                if (this.stopping) throw err;
            }
        }
    }

    async stop(): Promise<void> {
        if (this.stopping) return;
        this.stopping = true;
        this.log.info("engine stopping");
        await this.sync.stop();
        await this.dnsReconcile;
        await this.server.stop();
        this.resolver.close();
        await this.heartbeat.stop();
        await this.sink.stop(); // last delivery attempt; the rest is spooled for the next start
        this.log.info({ events: this.sink.stats }, "engine stopped");
    }

    /** For tests and benchmarks. */
    get compiled(): CompiledConfig | null {
        return this.config;
    }

    matcher(target: "dns" | "proxy"): DomainMatcher {
        return this.blocklists.matcher(target);
    }
}
