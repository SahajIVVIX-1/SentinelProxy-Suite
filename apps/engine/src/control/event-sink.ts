/**
 * Event delivery to POST /engine/events.
 *
 * - push() is O(1) and never waits: a bounded in-memory queue; past the bound the oldest events are
 *   dropped and counted. DNS answers never wait for the API.
 * - Flushes every `flushMs`, or as soon as `batchSize` events are queued. Batches are gzip-compressed
 *   (zlib on the thread pool) and retried with exponential backoff + jitter.
 * - While the API is unreachable, batches are spooled to DATA_DIR/engine-spool/*.ndjson (capped at
 *   `spoolMaxBytes`, oldest files dropped and counted) and replayed oldest-first on recovery. Event UUIDs
 *   make retries and replays idempotent, so the API stores each event once.
 */
import { mkdir, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { gzip } from "node:zlib";
import type { Logger } from "../util/log.js";
import type { EngineEvent } from "../telemetry/events.js";
import { ApiError, type ApiClient } from "./api-client.js";

const gzipAsync = promisify(gzip);
const MAX_BATCH = 5000; // contract limit

export interface EventSinkOptions {
    client: Pick<ApiClient, "postEvents">;
    spoolDir: string;
    log: Logger;
    flushMs?: number;
    batchSize?: number;
    maxQueue?: number;
    spoolMaxBytes?: number;
    backoffMinMs?: number;
    backoffMaxMs?: number;
    now?: () => number;
}

export interface EventSinkStats {
    queued: number;
    sent: number;
    accepted: number;
    duplicate: number;
    rejected: number;
    dropped: number;
    spooled: number;
    replayed: number;
    spoolFiles: number;
    spoolBytes: number;
    failures: number;
    batches: number;
}

interface SpoolFile {
    name: string;
    bytes: number;
    count: number;
}

export class EventSink {
    private queue: EngineEvent[] = [];
    private head = 0;
    private timer: NodeJS.Timeout | null = null;
    private flushing: Promise<void> | null = null;
    private kick: NodeJS.Immediate | null = null;
    private consecutiveFailures = 0;
    private nextAttemptAt = 0;
    private spool: SpoolFile[] = [];
    private spoolSeq = 0;
    private spoolReady: Promise<void> | null = null;
    private readonly o: Required<Omit<EventSinkOptions, "client" | "log" | "spoolDir">>;
    readonly stats: EventSinkStats = {
        queued: 0,
        sent: 0,
        accepted: 0,
        duplicate: 0,
        rejected: 0,
        dropped: 0,
        spooled: 0,
        replayed: 0,
        spoolFiles: 0,
        spoolBytes: 0,
        failures: 0,
        batches: 0,
    };

    constructor(private readonly opts: EventSinkOptions) {
        this.o = {
            flushMs: opts.flushMs ?? 1000,
            batchSize: Math.min(opts.batchSize ?? 2000, MAX_BATCH),
            maxQueue: opts.maxQueue ?? 100_000,
            spoolMaxBytes: opts.spoolMaxBytes ?? 50 * 1024 * 1024,
            backoffMinMs: opts.backoffMinMs ?? 1000,
            backoffMaxMs: opts.backoffMaxMs ?? 60_000,
            now: opts.now ?? Date.now,
        };
    }

    get size(): number {
        return this.queue.length - this.head;
    }

    /** True while deliveries are failing (the API looks down). */
    get backingOff(): boolean {
        return this.consecutiveFailures > 0;
    }

    push(event: EngineEvent): void {
        if (this.size >= this.o.maxQueue) {
            this.head++; // drop the oldest
            this.stats.dropped++;
        }
        this.queue.push(event);
        if (this.head > 4096 && this.head * 2 > this.queue.length) {
            this.queue = this.queue.slice(this.head);
            this.head = 0;
        }
        this.stats.queued = this.size;
        if (this.size >= this.o.batchSize && !this.kick && this.timer) {
            this.kick = setImmediate(() => {
                this.kick = null;
                void this.flush();
            });
        }
    }

    start(): void {
        if (this.timer) return;
        this.spoolReady ??= this.loadSpool();
        this.timer = setInterval(() => void this.flush(), this.o.flushMs);
        this.timer.unref();
    }

    /** Stop the timer, try one last delivery, and spool whatever is left. */
    async stop(): Promise<void> {
        if (this.timer) clearInterval(this.timer);
        this.timer = null;
        if (this.kick) clearImmediate(this.kick);
        this.kick = null;
        await this.flushing;
        if (this.size) {
            if (!this.backingOff) await this.flush();
            while (this.size) await this.spoolBatch(this.take(MAX_BATCH));
        }
    }

    flush(): Promise<void> {
        this.flushing ??= this.doFlush().finally(() => {
            this.flushing = null;
        });
        return this.flushing;
    }

    private take(n: number): EngineEvent[] {
        const batch = this.queue.slice(this.head, this.head + n);
        this.head += batch.length;
        if (this.head >= this.queue.length) {
            this.queue = [];
            this.head = 0;
        }
        this.stats.queued = this.size;
        return batch;
    }

    private async doFlush(): Promise<void> {
        this.spoolReady ??= this.loadSpool();
        await this.spoolReady;
        if (this.o.now() < this.nextAttemptAt) {
            // API is down: move queued events to disk so memory stays small and nothing is lost on exit
            while (this.size) await this.spoolBatch(this.take(MAX_BATCH));
            return;
        }
        // replay spooled batches first (oldest first), then the live queue
        while (this.spool.length) {
            const file = this.spool[0]!;
            let events: EngineEvent[];
            try {
                const text = await readFile(path.join(this.opts.spoolDir, file.name), "utf8");
                events = text
                    .split("\n")
                    .filter(Boolean)
                    .map((l) => JSON.parse(l) as EngineEvent);
            } catch {
                events = [];
            }
            if (events.length && !(await this.send(events))) return;
            this.stats.replayed += events.length;
            await this.removeSpool(file);
        }
        while (this.size) {
            const batch = this.take(this.o.batchSize);
            if (!(await this.send(batch))) {
                await this.spoolBatch(batch);
                return;
            }
            if (this.size < this.o.batchSize) break;
        }
    }

    /** Deliver one batch. True when the API has it (or it was rejected as invalid); false to retry later. */
    private async send(batch: EngineEvent[]): Promise<boolean> {
        try {
            const body = await gzipAsync(JSON.stringify({ events: batch }));
            const result = await this.opts.client.postEvents(body);
            this.stats.batches++;
            this.stats.sent += batch.length;
            this.stats.accepted += result.accepted;
            this.stats.duplicate += result.duplicate;
            this.stats.rejected += result.rejected;
            if (result.rejected) {
                this.opts.log.warn(
                    { rejected: result.rejected, sample: result.errors?.[0] },
                    "API rejected events",
                );
            }
            this.consecutiveFailures = 0;
            this.nextAttemptAt = 0;
            return true;
        } catch (err) {
            if (err instanceof ApiError && err.status === 413 && batch.length > 1) {
                const half = Math.ceil(batch.length / 2);
                return (await this.send(batch.slice(0, half))) && (await this.send(batch.slice(half)));
            }
            if (err instanceof ApiError && !err.retryable) {
                this.stats.rejected += batch.length; // a malformed batch would fail forever: drop it
                this.opts.log.warn({ err, events: batch.length }, "event batch refused by the API; dropped");
                return true;
            }
            this.stats.failures++;
            this.consecutiveFailures++;
            const base = Math.min(
                this.o.backoffMaxMs,
                this.o.backoffMinMs * 2 ** (this.consecutiveFailures - 1),
            );
            this.nextAttemptAt = this.o.now() + base * (0.8 + Math.random() * 0.4);
            if (this.consecutiveFailures === 1 || this.consecutiveFailures % 10 === 0) {
                this.opts.log.warn(
                    { err, failures: this.consecutiveFailures },
                    "event delivery failed; spooling to disk",
                );
            }
            return false;
        }
    }

    private async loadSpool(): Promise<void> {
        await mkdir(this.opts.spoolDir, { recursive: true });
        const names = (await readdir(this.opts.spoolDir)).filter((n) => n.endsWith(".ndjson")).sort();
        this.spool = [];
        for (const name of names) {
            const bytes = (await stat(path.join(this.opts.spoolDir, name))).size;
            this.spool.push({ name, bytes, count: Number(name.split("-")[2]?.replace(".ndjson", "")) || 0 });
        }
        this.updateSpoolStats();
    }

    private async spoolBatch(batch: EngineEvent[]): Promise<void> {
        if (!batch.length) return;
        this.spoolReady ??= this.loadSpool();
        await this.spoolReady;
        const text = batch.map((e) => JSON.stringify(e)).join("\n") + "\n";
        const name = `${String(this.o.now()).padStart(14, "0")}-${String(this.spoolSeq++).padStart(6, "0")}-${batch.length}.ndjson`;
        try {
            await writeFile(path.join(this.opts.spoolDir, name), text, { mode: 0o600 });
        } catch (err) {
            this.stats.dropped += batch.length;
            this.opts.log.error({ err }, "cannot write the event spool; events dropped");
            return;
        }
        this.spool.push({ name, bytes: Buffer.byteLength(text), count: batch.length });
        this.stats.spooled += batch.length;
        while (this.spool.length > 1 && this.spoolBytes() > this.o.spoolMaxBytes) {
            const oldest = this.spool[0]!;
            this.stats.dropped += oldest.count;
            await this.removeSpool(oldest);
        }
        this.updateSpoolStats();
    }

    private async removeSpool(file: SpoolFile): Promise<void> {
        await rm(path.join(this.opts.spoolDir, file.name), { force: true });
        this.spool = this.spool.filter((f) => f !== file);
        this.updateSpoolStats();
    }

    private spoolBytes(): number {
        return this.spool.reduce((n, f) => n + f.bytes, 0);
    }

    private updateSpoolStats(): void {
        this.stats.spoolFiles = this.spool.length;
        this.stats.spoolBytes = this.spoolBytes();
    }
}
