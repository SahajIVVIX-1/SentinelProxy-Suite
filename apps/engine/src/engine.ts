/**
 * Wires the engine together: control plane (sync, events, heartbeat), DNS, the HTTP/HTTPS proxy, the
 * dashboard gateway and the host reconciler (system DNS, system proxy, kill switch).
 */
import { isIPv6 } from "node:net";
import path from "node:path";
import type { DomainMatcher } from "./blocklist/matcher.js";
import { CaError, caFilePaths, loadRootCa } from "./certs/ca.js";
import { LeafIssuer } from "./certs/leaf.js";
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
import { Gateway } from "./gateway/gateway.js";
import type { Resolve } from "./proxy/guards.js";
import { ProxyServer } from "./proxy/server.js";
import type { HostDriver } from "./system/driver.js";
import { DryRunDriver } from "./system/dryrun.js";
import { Journal } from "./system/journal.js";
import { type HostDesired, HostReconciler } from "./system/reconciler.js";
import { TrialStore } from "./system/trial.js";
import { dnsSelfTest } from "./system/selftest.js";
import { WindowsDriver } from "./system/windows.js";
import { certIssuedEvent, engineLogEvent } from "./telemetry/events.js";
import { createLogger, type Logger } from "./util/log.js";

export interface EngineDeps {
    fetch?: typeof fetch;
    logDestination?: Parameters<typeof createLogger>[2];
    now?: () => number;
    /** Destination resolver for the proxy (tests). */
    resolve?: Resolve;
    /** CA certificates trusted for upstream TLS (tests); default: the OS store. */
    trustStore?: () => readonly string[];
    /** Host driver (tests); default from SYSTEM_DRIVER. */
    hostDriver?: HostDriver;
    /** DNS self-test override (tests). */
    selfTest?: () => Promise<string | null>;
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
    readonly proxy: ProxyServer;
    gateway: Gateway | null = null;
    issuer: LeafIssuer | null = null;
    readonly journal: Journal;
    readonly hostDriver: HostDriver;
    readonly host: HostReconciler;
    readonly errors = new RecentErrors();
    private config: CompiledConfig | null = null;
    private readonly startedAt = Date.now();
    private stopping = false;
    private dnsReconcile: Promise<void> = Promise.resolve();
    private boundPort: number | null = null;
    private proxyReconcile: Promise<void> = Promise.resolve();
    private boundProxyPort: number | null = null;
    private boundGateway: string | null = null;
    private hostTimer: NodeJS.Timeout | null = null;
    private trialTimer: NodeJS.Timeout | null = null;
    readonly trial: TrialStore | null;
    private caChecked = false;
    private readonly lastForwarded = new Map<string, number>();
    private lanIps: { v4: string | null; v6: string | null };

    constructor(
        readonly env: Env,
        private readonly deps: EngineDeps = {},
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
        this.proxy = new ProxyServer({
            state: () =>
                this.config ? { config: this.config, blocklist: this.blocklists.matcher("proxy") } : null,
            emit: (e) => this.sink.push(e),
            log: this.log.child({ component: "proxy" }),
            arp: this.arp,
            issuer: () => this.issuer,
            dashboardUrl: () => this.dashboardUrl(),
            dashboard: () => {
                if (!this.gateway?.listening) return null;
                const p = this.gateway.ports();
                return { httpsPort: p.https, httpPort: p.http };
            },
            ...(deps.resolve ? { resolve: deps.resolve } : {}),
            ...(deps.trustStore ? { trustStore: deps.trustStore } : {}),
            ...(deps.now ? { now: deps.now } : {}),
        });
        this.hostDriver =
            deps.hostDriver ??
            (env.systemDriver === "windows"
                ? new WindowsDriver()
                : new DryRunDriver(this.log.child({ component: "host-dryrun" })));
        this.journal = Journal.forDataDir(env.dataDir, this.hostDriver.kind);
        this.trial =
            env.HOST_TRIAL_SECONDS > 0 ? new TrialStore(this.journal.dir, env.HOST_TRIAL_SECONDS) : null;
        this.host = new HostReconciler({
            driver: this.hostDriver,
            journal: this.journal,
            log: this.log.child({ component: "host" }),
            selfTest:
                deps.selfTest ??
                (() =>
                    dnsSelfTest({
                        listenHost: env.DNS_HOST,
                        port: this.dnsPort ?? 53,
                        dashboardHostname: this.config?.dashboardHostname ?? "sentinel.local",
                    })),
            adapterNames: env.SYSTEM_ADAPTERS,
            ...(this.trial ? { trial: this.trial } : {}),
        });
        this.heartbeat = new HeartbeatLoop({
            client: this.client,
            log: this.log.child({ component: "heartbeat" }),
            intervalMs: env.HEARTBEAT_SECONDS * 1000,
            build: () => this.heartbeatBody(),
            onAck: (ack) => {
                this.sync.onDesired(ack.desired);
                if (ack.confirm_host_trial) void this.confirmTrial(ack.confirm_host_trial, "dashboard");
            },
        });
    }

    state(): RuntimeState | null {
        return this.config ? { config: this.config, dnsBlocklist: this.blocklists.matcher("dns") } : null;
    }

    get dnsPort(): number | null {
        return this.server.address()?.port ?? null;
    }

    get proxyPort(): number | null {
        return this.proxy.address()?.port ?? null;
    }

    /** Where the gateway should listen: API settings, overridden by GATEWAY_* (development). */
    private gatewayBinding(config: CompiledConfig): { https: number; http: number; standard: boolean } {
        return {
            https: this.env.GATEWAY_HTTPS_PORT ?? config.gateway.httpsPort,
            http: this.env.GATEWAY_HTTP_PORT ?? config.gateway.httpPort,
            standard: this.env.GATEWAY_STANDARD_PORTS ?? config.gateway.useStandardPorts,
        };
    }

    /** https://<dashboard hostname>[:port]/ as served by the gateway (no port on 443). */
    dashboardUrl(): string | null {
        if (!this.config) return null;
        const want = this.gatewayBinding(this.config);
        const port = this.gateway?.listening
            ? this.gateway.publicHttpsPort
            : want.standard
              ? 443
              : want.https;
        return `https://${this.config.dashboardHostname}${port === 443 ? "" : `:${port}`}/`;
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
        this.proxyReconcile = this.proxyReconcile
            .then(() => this.reconcileProxyAndGateway())
            .catch((err: unknown) => this.log.error({ err }, "proxy/gateway reconcile failed"));
        if (prev) void this.reconcileHost();
    }

    /** Load the root CA once (needed for interception and the HTTPS gateway). Never generates one. */
    private async loadCa(): Promise<void> {
        if (this.caChecked) return;
        this.caChecked = true;
        const wanted = this.env.GATEWAY_ENABLED || this.config?.proxy.tlsInterception;
        if (!this.env.CA_PASSPHRASE) {
            if (wanted) {
                this.log.warn(
                    "CA_PASSPHRASE is not set: TLS interception and the HTTPS dashboard gateway are off",
                );
            }
            return;
        }
        try {
            const ca = await loadRootCa({
                ...caFilePaths(this.env.caDir),
                passphrase: this.env.CA_PASSPHRASE,
            });
            this.issuer = new LeafIssuer({ caCert: ca.cert, caKey: ca.key });
            this.log.info({ fingerprint256: ca.fingerprint256 }, "root CA loaded");
        } catch (err) {
            this.log.error(
                {
                    code: err instanceof CaError ? err.code : "CA_ERROR",
                    dir: this.env.caDir,
                    reason: err instanceof Error ? err.message : String(err),
                },
                "cannot load the root CA: TLS interception and the HTTPS gateway are off (create one with `pnpm ca:generate`)",
            );
        }
    }

    /** Start, stop or move the proxy (proxy.enabled / proxy.port; PROXY_PORT overrides); start the gateway. */
    private async reconcileProxyAndGateway(): Promise<void> {
        const config = this.config;
        if (!config || this.stopping) return;
        await this.loadCa();
        const port = this.env.PROXY_PORT ?? config.proxy.port;
        const want = config.proxy.enabled;
        if (this.proxy.listening && (!want || this.boundProxyPort !== port)) {
            await this.proxy.stop();
            this.boundProxyPort = null;
        }
        if (want && !this.proxy.listening) {
            try {
                await this.proxy.start(this.env.PROXY_HOST, port);
                this.boundProxyPort = port;
            } catch (err) {
                this.log
                    .child({ component: "proxy" })
                    .error({ err, host: this.env.PROXY_HOST, port }, "cannot start the proxy listener");
            }
        }
        if (config.proxy.tlsInterception && !this.issuer) {
            this.log.warn(
                "TLS interception is on but no root CA is loaded: HTTPS is tunnelled without inspection",
            );
        }
        if (!this.env.GATEWAY_ENABLED || !this.issuer) return;
        if (!this.gateway) {
            this.gateway = new Gateway({
                issuer: this.issuer,
                apiUrl: this.env.API_URL,
                state: () =>
                    this.config
                        ? { config: this.config, dnsBlocklist: this.blocklists.matcher("dns") }
                        : null,
                lanIp: () => this.lanIps.v4,
                log: this.log.child({ component: "gateway" }),
                arp: this.arp,
                onIssued: (host, cert) =>
                    this.sink.push(certIssuedEvent(host, cert.serialNumber, cert.validityEnd)),
                ...(this.deps.now ? { now: this.deps.now } : {}),
            });
        }
        const gw = this.gatewayBinding(config);
        const key = JSON.stringify(gw);
        if (this.gateway.listening && this.boundGateway === key) {
            await this.gateway.refreshDefaultCert();
            return;
        }
        if (this.gateway.listening) await this.gateway.stop(); // ports changed in the API
        this.boundGateway = null;
        try {
            await this.gateway.start(
                this.env.GATEWAY_HOST,
                gw.https,
                gw.http,
                gw.standard ? { https: 443, http: 80 } : null,
            );
            this.boundGateway = key;
        } catch (err) {
            this.log
                .child({ component: "gateway" })
                .error({ err, https: gw.https, http: gw.http }, "cannot start the gateway listeners");
        }
    }

    private hostDesired(): HostDesired | null {
        const c = this.config;
        if (!c) return null;
        return {
            systemDns: c.host.setSystemDns,
            systemProxy: c.host.setSystemProxy,
            killSwitch: c.host.killSwitch,
            failMode: c.host.failMode,
            dnsPort: this.server.listening ? this.dnsPort : null,
            proxyPort: this.proxy.listening ? this.proxyPort : null,
            proxyBypass: [c.dashboardHostname],
            enginePath: process.execPath,
        };
    }

    /** Bring system DNS, system proxy and the kill switch in line with the configuration. */
    async reconcileHost(): Promise<void> {
        await this.dnsReconcile;
        await this.proxyReconcile;
        const desired = this.hostDesired();
        if (!desired || this.stopping) return;
        const before = this.host.status.trial?.id ?? null;
        await this.host
            .reconcile(desired)
            .catch((err: unknown) => this.log.error({ err }, "host reconcile failed"));
        // report a new or ended trial at once, so the dashboard shows the button in time
        if ((this.host.status.trial?.id ?? null) !== before) void this.heartbeat.beat();
    }

    /** Keep the host changes on trial (from `sentinel-engine confirm` or the dashboard). */
    async confirmTrial(id: string | undefined, source: "cli" | "dashboard"): Promise<boolean> {
        const parts = await this.host.confirm(id);
        if (!parts) {
            this.log.warn(
                { id, source },
                "trial confirmation ignored: no pending trial with this id (expired?)",
            );
            return false;
        }
        this.log.info({ id, source, parts }, "host changes confirmed");
        void this.heartbeat.beat();
        return true;
    }

    /** Every second: take a confirmation request from the CLI, and undo an expired trial on time. */
    private async checkTrial(): Promise<void> {
        if (!this.trial || this.stopping) return;
        const requested = await this.trial.takeRequest();
        if (requested) await this.confirmTrial(requested === "*" ? undefined : requested, "cli");
        const pending = this.host.status.trial;
        if (pending && Date.parse(pending.deadline) <= Date.now()) await this.reconcileHost();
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
        const hs = this.host.status;
        return {
            engine_version: ENGINE_VERSION,
            applied_config_version: this.sync.appliedConfigVersion,
            applied_blocklist_versions: this.blocklists.versions(),
            uptime_seconds: Math.floor((Date.now() - this.startedAt) / 1000),
            components: {
                dns_listening: this.server.listening,
                proxy_listening: this.proxy.listening,
                system_dns_applied: hs.systemDnsApplied,
                system_proxy_applied: hs.systemProxyApplied,
                kill_switch_active: hs.killSwitchActive,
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
                    gateway_listening: this.gateway?.listening ? 1 : 0,
                    certs_cached: this.issuer?.cache.size ?? 0,
                    host_driver_windows: this.hostDriver.kind === "windows" ? 1 : 0,
                },
                { ...this.proxy.counters },
                this.gateway ? { ...this.gateway.counters } : {},
            ),
            last_errors: this.errors.list(),
            host_drift: hs.drift.slice(0, 20),
            host_trial: hs.trial
                ? { id: hs.trial.id, deadline: hs.trial.deadline, parts: hs.trial.parts }
                : null,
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
                await this.proxyReconcile;
                await this.reconcileHost();
                this.hostTimer = setInterval(
                    () => void this.reconcileHost(),
                    this.env.HOST_RECONCILE_SECONDS * 1000,
                );
                this.hostTimer.unref();
                if (this.trial) {
                    let busy = false;
                    this.trialTimer = setInterval(() => {
                        if (busy) return;
                        busy = true;
                        void this.checkTrial()
                            .catch((err: unknown) => this.log.warn({ err }, "trial check failed"))
                            .finally(() => (busy = false));
                    }, 1000);
                    this.trialTimer.unref();
                }
                this.log.info(
                    {
                        source,
                        version: this.sync.appliedConfigVersion,
                        dnsPort: this.dnsPort,
                        proxyPort: this.proxyPort,
                        gateway: this.gateway
                            ? { ...this.gateway.ports(), standard: this.gateway.standardPorts() }
                            : null,
                        hostDriver: this.hostDriver.kind,
                    },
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
        if (this.hostTimer) clearInterval(this.hostTimer);
        if (this.trialTimer) clearInterval(this.trialTimer);
        await this.sync.stop();
        await this.dnsReconcile;
        await this.proxyReconcile;
        // put the host back (fail_open) while DNS and the proxy are still answering
        const failMode = this.config?.host.failMode ?? (await this.journal.loadFailMode());
        await this.host
            .stop(failMode)
            .catch((err: unknown) => this.log.error({ err }, "host restore failed"));
        await this.gateway?.stop();
        await this.proxy.stop();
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
