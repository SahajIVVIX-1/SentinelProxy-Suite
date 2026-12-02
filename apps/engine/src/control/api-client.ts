/**
 * HTTP client for the engine contract (docs/engine-contract.md): bearer token, ETag/304, per-request
 * timeouts. Types come from apps/api/openapi.json (src/control/api-schema.d.ts, `pnpm gen:api`).
 */
import type { components } from "./api-schema.js";

export type ConfigSnapshot = components["schemas"]["ConfigSnapshot"];
export type Heartbeat = components["schemas"]["Heartbeat"];
export type HeartbeatAck = components["schemas"]["HeartbeatAck"];
export type IngestResult = components["schemas"]["IngestResult"];
export type BlocklistTarget = "dns" | "proxy";

export class ApiError extends Error {
    override name = "ApiError";
    constructor(
        readonly status: number,
        readonly code: string,
        message: string,
    ) {
        super(message);
    }
    /** Worth retrying later (network trouble, overload, server errors). */
    get retryable(): boolean {
        return this.status === 0 || this.status === 408 || this.status === 429 || this.status >= 500;
    }
}

export type NotModified = { status: 304 };
export type ConfigResult = NotModified | { status: 200; etag: string | null; snapshot: ConfigSnapshot };
export type BlocklistResult =
    NotModified | { status: 200; etag: string | null; version: number; text: string };

export interface ApiClientOptions {
    baseUrl: string;
    token: string;
    timeoutMs?: number;
    fetch?: typeof fetch;
}

export class ApiClient {
    private readonly base: string;
    private readonly fetchImpl: typeof fetch;
    readonly timeoutMs: number;

    constructor(private readonly opts: ApiClientOptions) {
        this.base = opts.baseUrl.replace(/\/+$/, "");
        this.fetchImpl = opts.fetch ?? fetch;
        this.timeoutMs = opts.timeoutMs ?? 10_000;
    }

    url(path: string): string {
        return `${this.base}/api/v1${path}`;
    }

    private headers(extra: Record<string, string> = {}): Record<string, string> {
        return { authorization: `Bearer ${this.opts.token}`, "user-agent": "sentinel-engine/2", ...extra };
    }

    async request(path: string, init: RequestInit & { timeoutMs?: number } = {}): Promise<Response> {
        const timeout = AbortSignal.timeout(init.timeoutMs ?? this.timeoutMs);
        const signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
        let res: Response;
        try {
            res = await this.fetchImpl(this.url(path), {
                ...init,
                headers: this.headers((init.headers as Record<string, string> | undefined) ?? {}),
                signal,
            });
        } catch (err) {
            const reason =
                err instanceof Error
                    ? err.cause instanceof Error
                        ? err.cause.message
                        : err.message
                    : String(err);
            throw new ApiError(0, timeout.aborted ? "timeout" : "network", `${path}: ${reason}`);
        }
        if (res.status >= 400) {
            let code = `http_${res.status}`;
            let message = res.statusText;
            try {
                const body = (await res.json()) as { error?: { code?: string; message?: string } };
                code = body.error?.code ?? code;
                message = body.error?.message ?? message;
            } catch {
                /* not JSON */
            }
            throw new ApiError(res.status, code, `${path}: ${res.status} ${message}`);
        }
        return res;
    }

    async getConfig(etag?: string | null): Promise<ConfigResult> {
        const res = await this.request("/engine/config", { headers: etag ? { "if-none-match": etag } : {} });
        if (res.status === 304) return { status: 304 };
        return { status: 200, etag: res.headers.get("etag"), snapshot: (await res.json()) as ConfigSnapshot };
    }

    /** The effective list for one target; fetch decompresses Content-Encoding: gzip. */
    async getBlocklist(target: BlocklistTarget, etag?: string | null): Promise<BlocklistResult> {
        const res = await this.request(`/engine/blocklist/export?applies_to=${target}`, {
            headers: etag ? { "if-none-match": etag } : {},
            timeoutMs: Math.max(this.timeoutMs, 120_000),
        });
        if (res.status === 304) return { status: 304 };
        return {
            status: 200,
            etag: res.headers.get("etag"),
            version: Number(res.headers.get("x-blocklist-version") ?? 0),
            text: await res.text(),
        };
    }

    /** POST an already gzip-compressed {"events": [...]} body. */
    async postEvents(gzipped: Uint8Array): Promise<IngestResult> {
        const res = await this.request("/engine/events", {
            method: "POST",
            body: gzipped,
            headers: { "content-type": "application/json", "content-encoding": "gzip" },
        });
        return (await res.json()) as IngestResult;
    }

    async heartbeat(body: Heartbeat): Promise<HeartbeatAck> {
        const res = await this.request("/engine/heartbeat", {
            method: "POST",
            body: JSON.stringify(body),
            headers: { "content-type": "application/json" },
        });
        return (await res.json()) as HeartbeatAck;
    }

    /** Open the SSE stream; the caller reads res.body until it ends or `signal` aborts. */
    async openStream(signal: AbortSignal): Promise<Response> {
        // Only connecting is time-limited; the open stream lives until `signal` aborts.
        const connect = new AbortController();
        const timer = setTimeout(() => connect.abort(), this.timeoutMs);
        let res: Response;
        try {
            res = await this.fetchImpl(this.url("/engine/stream"), {
                headers: this.headers({ accept: "text/event-stream" }),
                signal: AbortSignal.any([signal, connect.signal]),
            });
        } catch (err) {
            throw new ApiError(
                0,
                "network",
                `/engine/stream: ${err instanceof Error ? err.message : String(err)}`,
            );
        } finally {
            clearTimeout(timer);
        }
        if (!res.ok || !res.body)
            throw new ApiError(res.status, `http_${res.status}`, `/engine/stream: ${res.status}`);
        return res;
    }
}
