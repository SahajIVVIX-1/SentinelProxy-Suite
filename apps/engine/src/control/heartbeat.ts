/**
 * POST /engine/heartbeat every `intervalMs` (contract §e): versions applied, uptime, component states,
 * counters and recent errors. The ack's `desired` versions trigger a re-fetch when newer.
 */
import type { Logger } from "../util/log.js";
import type { ApiClient, Heartbeat, HeartbeatAck } from "./api-client.js";

export const ENGINE_VERSION = "2.0.0-dev";

export interface HeartbeatOptions {
    client: Pick<ApiClient, "heartbeat">;
    build: () => Heartbeat;
    onAck?: (ack: HeartbeatAck) => void;
    log: Logger;
    intervalMs?: number;
}

/** Keeps the latest distinct warnings/errors for last_errors (max 20, each ≤ 500 chars). */
export class RecentErrors {
    private items: string[] = [];
    constructor(private readonly max = 20) {}

    add(message: string): void {
        const m = message.slice(0, 500);
        this.items = [m, ...this.items.filter((x) => x !== m)].slice(0, this.max);
    }

    list(): string[] {
        return [...this.items];
    }
}

/** Heartbeat counters must be numbers with keys ≤ 64 chars (max 100 keys). */
export function counterMap(...groups: Array<Record<string, number>>): Record<string, number> {
    const out: Record<string, number> = {};
    for (const g of groups) {
        for (const [k, v] of Object.entries(g)) {
            if (Object.keys(out).length >= 100) return out;
            if (Number.isFinite(v)) out[k.slice(0, 64)] = v;
        }
    }
    return out;
}

export class HeartbeatLoop {
    private timer: NodeJS.Timeout | null = null;
    private inFlight: Promise<void> | null = null;
    sent = 0;
    failures = 0;
    lastAck: HeartbeatAck | null = null;

    constructor(private readonly o: HeartbeatOptions) {}

    start(): void {
        if (this.timer) return;
        void this.beat();
        this.timer = setInterval(() => void this.beat(), this.o.intervalMs ?? 10_000);
        this.timer.unref();
    }

    async stop(): Promise<void> {
        if (this.timer) clearInterval(this.timer);
        this.timer = null;
        await this.inFlight;
    }

    beat(): Promise<void> {
        this.inFlight ??= (async () => {
            try {
                const ack = await this.o.client.heartbeat(this.o.build());
                this.sent++;
                this.lastAck = ack;
                this.o.onAck?.(ack);
            } catch (err) {
                this.failures++;
                if (this.failures === 1 || this.failures % 30 === 0)
                    this.o.log.debug({ err }, "heartbeat failed");
            } finally {
                this.inFlight = null;
            }
        })();
        return this.inFlight;
    }
}
