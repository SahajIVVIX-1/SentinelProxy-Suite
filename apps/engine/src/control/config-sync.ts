/**
 * Keeps the engine on the API's configuration.
 *
 * - Initial pull of /engine/config and both blocklists; if the API is unreachable, start from the
 *   local cache (the last good snapshot and lists).
 * - SSE /engine/stream: `hello` (compare versions), `config_changed`, `blocklist_changed` trigger a
 *   re-fetch with If-None-Match. The stream reconnects with jittered exponential backoff.
 * - While the stream is down (or disabled), everything is polled every `pollMs` (cheap 304s).
 * - Applying is atomic: the snapshot is compiled into a new state first and swapped in only if that
 *   works; a bad snapshot leaves the previous configuration running.
 */
import type { Logger } from "../util/log.js";
import { ApiError, type ApiClient, type BlocklistTarget, type ConfigSnapshot } from "./api-client.js";
import { type BlocklistSync, TARGETS } from "./blocklist-sync.js";
import type { LocalCache } from "./local-cache.js";

export class NoConfigurationError extends Error {
    override name = "NoConfigurationError";
}

export interface ConfigSyncOptions {
    client: Pick<ApiClient, "getConfig" | "openStream">;
    blocklists: BlocklistSync;
    cache: LocalCache | null;
    log: Logger;
    /** Compile and swap in a snapshot; throw to reject it. */
    apply: (snapshot: ConfigSnapshot) => void;
    pollMs?: number;
    sse?: boolean;
    backoffMinMs?: number;
    backoffMaxMs?: number;
    /** Treat the stream as dead after this long without any bytes (the API sends keepalives every 15 s). */
    idleMs?: number;
}

type Job = "config" | BlocklistTarget;

/** Runs refresh jobs one at a time; a job requested while it runs is run once more afterwards. */
class Serial {
    private running: Promise<void> | null = null;
    private readonly wanted = new Set<Job>();

    constructor(private readonly run: (job: Job) => Promise<void>) {}

    request(jobs: Iterable<Job>): Promise<void> {
        for (const j of jobs) this.wanted.add(j);
        this.running ??= (async () => {
            try {
                while (this.wanted.size) {
                    const order: Job[] = ["config", "dns", "proxy"];
                    const next = order.find((j) => this.wanted.has(j))!;
                    this.wanted.delete(next);
                    await this.run(next);
                }
            } finally {
                this.running = null;
            }
        })();
        return this.running;
    }
}

export class ConfigSync {
    private etag: string | null = null;
    private applied = 0;
    private stopped = false;
    private streamAbort: AbortController | null = null;
    private pollTimer: NodeJS.Timeout | null = null;
    private streamLoop: Promise<void> | null = null;
    private readonly serial: Serial;
    private lastError: unknown = null;
    streamConnected = false;
    readonly stats = {
        configApplied: 0,
        configRejected: 0,
        polls: 0,
        streamConnects: 0,
        streamEvents: 0,
        errors: 0,
    };

    constructor(private readonly o: ConfigSyncOptions) {
        this.serial = new Serial((job) => this.runJob(job));
    }

    get appliedConfigVersion(): number {
        return this.applied;
    }

    get lastFailure(): unknown {
        return this.lastError;
    }

    /**
     * Get a configuration (API first, else the local cache), then start the stream and the poller.
     * Returns where the configuration came from; throws NoConfigurationError if neither works.
     */
    async start(): Promise<"api" | "cache"> {
        let source: "api" | "cache";
        try {
            await this.fetchConfig();
            for (const t of TARGETS) await this.o.blocklists.refresh(t);
            source = "api";
        } catch (err) {
            if (!(err instanceof ApiError)) throw err;
            const cached = await this.o.cache?.loadConfig();
            if (!cached)
                throw new NoConfigurationError(
                    `API unreachable and no cached configuration (${err.message})`,
                );
            this.applySnapshot(cached.snapshot, cached.etag);
            await this.o.blocklists.loadFromCache();
            this.o.log.warn(
                { err, version: cached.snapshot.version },
                "API unreachable; running from the cached configuration",
            );
            source = "cache";
        }
        this.startBackground();
        return source;
    }

    private startBackground(): void {
        this.stopped = false;
        if (this.o.sse !== false) this.streamLoop = this.runStream();
        this.pollTimer = setInterval(() => {
            if (!this.streamConnected) void this.refreshAll("poll");
        }, this.o.pollMs ?? 30_000);
        this.pollTimer.unref();
    }

    async stop(): Promise<void> {
        this.stopped = true;
        if (this.pollTimer) clearInterval(this.pollTimer);
        this.pollTimer = null;
        this.streamAbort?.abort();
        await this.streamLoop?.catch(() => {});
    }

    /** Re-fetch everything (each fetch is a cheap 304 when nothing changed). */
    refreshAll(why: string = "manual"): Promise<void> {
        if (why === "poll") this.stats.polls++;
        return this.serial.request(["config", ...TARGETS]);
    }

    /** From a heartbeat ack: fetch whatever the API says is newer than what runs here. */
    onDesired(desired: {
        config_version: number;
        blocklist_versions?: { dns?: number; proxy?: number };
    }): void {
        const jobs: Job[] = [];
        if (desired.config_version > this.applied) jobs.push("config");
        const have = this.o.blocklists.versions();
        for (const t of TARGETS) if ((desired.blocklist_versions?.[t] ?? 0) > have[t]) jobs.push(t);
        if (jobs.length) void this.serial.request(jobs);
    }

    private async runJob(job: Job): Promise<void> {
        try {
            if (job === "config") await this.fetchConfig();
            else await this.o.blocklists.refresh(job);
            this.lastError = null;
        } catch (err) {
            this.stats.errors++;
            this.lastError = err;
            this.o.log.warn({ err, job }, "configuration refresh failed");
        }
    }

    private async fetchConfig(): Promise<void> {
        const res = await this.o.client.getConfig(this.etag);
        if (res.status === 304) return;
        this.applySnapshot(res.snapshot, res.etag);
        await this.o.cache
            ?.saveConfig(res.etag, res.snapshot)
            .catch((err: unknown) => this.o.log.warn({ err }, "cannot save the configuration cache"));
    }

    private applySnapshot(snapshot: ConfigSnapshot, etag: string | null): void {
        try {
            this.o.apply(snapshot);
        } catch (err) {
            this.stats.configRejected++;
            this.o.log.error(
                { err, version: snapshot.version },
                "configuration rejected; keeping the previous one",
            );
            throw err;
        }
        this.etag = etag;
        this.applied = snapshot.version;
        this.stats.configApplied++;
        this.o.log.info({ version: snapshot.version }, "configuration applied");
    }

    // ------------------------------------------------------------------ SSE

    private async runStream(): Promise<void> {
        let failures = 0;
        while (!this.stopped) {
            this.streamAbort = new AbortController();
            try {
                const res = await this.o.client.openStream(this.streamAbort.signal);
                this.streamConnected = true;
                this.stats.streamConnects++;
                failures = 0;
                this.o.log.info("event stream connected");
                await this.readStream(res, this.streamAbort.signal);
            } catch (err) {
                if (!this.stopped) this.o.log.debug({ err }, "event stream failed");
            } finally {
                if (this.streamConnected && !this.stopped)
                    this.o.log.warn("event stream disconnected; polling until it is back");
                this.streamConnected = false;
            }
            if (this.stopped) break;
            failures++;
            const base = Math.min(
                this.o.backoffMaxMs ?? 30_000,
                (this.o.backoffMinMs ?? 1000) * 2 ** (failures - 1),
            );
            await sleep(base * (0.5 + Math.random() * 0.5), this.streamAbort.signal);
        }
    }

    private async readStream(res: Response, signal: AbortSignal): Promise<void> {
        const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader();
        const cancel = (): void => void reader.cancel().catch(() => {});
        signal.addEventListener("abort", cancel, { once: true });
        const idleMs = this.o.idleMs ?? 45_000;
        let idle = setTimeout(cancel, idleMs);
        let buffer = "";
        try {
            for (;;) {
                const { value, done } = await reader.read();
                if (done) return;
                clearTimeout(idle);
                idle = setTimeout(cancel, idleMs);
                buffer += value.replace(/\r\n?/g, "\n");
                let idx: number;
                while ((idx = buffer.indexOf("\n\n")) >= 0) {
                    const block = buffer.slice(0, idx);
                    buffer = buffer.slice(idx + 2);
                    this.onSse(parseSse(block));
                }
            }
        } finally {
            clearTimeout(idle);
            signal.removeEventListener("abort", cancel);
        }
    }

    private onSse(ev: { event: string; data: string }): void {
        this.stats.streamEvents++;
        let data: Record<string, unknown> = {};
        try {
            data = ev.data ? (JSON.parse(ev.data) as Record<string, unknown>) : {};
        } catch {
            return;
        }
        if (ev.event === "hello") {
            // events sent while we were disconnected are not replayed: re-check everything (cheap 304s)
            void this.serial.request(["config", ...TARGETS]);
        } else if (ev.event === "config_changed") {
            void this.serial.request(["config"]);
        } else if (ev.event === "blocklist_changed") {
            const t = data.applies_to;
            void this.serial.request(t === "dns" || t === "proxy" ? [t] : TARGETS);
        }
    }
}

export function parseSse(block: string): { event: string; data: string } {
    let event = "message";
    const data: string[] = [];
    for (const line of block.split("\n")) {
        if (!line || line.startsWith(":")) continue;
        const colon = line.indexOf(":");
        const field = colon < 0 ? line : line.slice(0, colon);
        const value = colon < 0 ? "" : line.slice(colon + 1).replace(/^ /, "");
        if (field === "event") event = value;
        else if (field === "data") data.push(value);
    }
    return { event, data: data.join("\n") };
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
        if (signal.aborted) return resolve();
        const t = setTimeout(resolve, ms);
        signal.addEventListener(
            "abort",
            () => {
                clearTimeout(t);
                resolve();
            },
            { once: true },
        );
    });
}
