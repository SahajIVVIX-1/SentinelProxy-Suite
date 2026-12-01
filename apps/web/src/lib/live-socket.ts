/**
 * One shared WebSocket to /api/v1/ws for the whole app.
 *
 * Protocol (see apps/api/src/sentinel_api/api/v1/ws.py):
 *   client -> {"action": "subscribe" | "unsubscribe", "channels": [...]}
 *   server -> {"type": "subscribed", "channels": [...]}
 *   server -> {"type": "batch", "events": [{channel, ts, data}], "dropped": n}   every 500 ms
 *   server -> {"type": "error", "message": "..."}
 *
 * Channels are reference-counted across listeners; the socket opens when the first listener
 * subscribes and closes when the last one leaves. Reconnects use exponential backoff with jitter
 * and re-subscribe every active channel. Close 1008 (no session / bad origin) and 4401 (session
 * revoked) stop reconnecting and report "unauthorized".
 */

export const LIVE_CHANNELS = [
    "live.dns",
    "live.proxy",
    "engine.status",
    "jobs",
    "config",
    "adaptive",
] as const;
export type LiveChannel = (typeof LIVE_CHANNELS)[number];

export interface LiveEvent<T = Record<string, unknown>> {
    channel: LiveChannel;
    ts: string;
    data: T;
}

export type ConnectionState = "idle" | "connecting" | "open" | "reconnecting" | "unauthorized";

export interface LiveListener {
    channels: readonly LiveChannel[];
    onEvents: (events: LiveEvent[], dropped: number) => void;
}

type SocketFactory = (url: string) => WebSocket;

export interface LiveSocketOptions {
    url?: string;
    createSocket?: SocketFactory;
    /** Base and cap for reconnect backoff (ms). */
    backoffBase?: number;
    backoffMax?: number;
    random?: () => number;
    setTimer?: (fn: () => void, ms: number) => unknown;
    clearTimer?: (handle: unknown) => void;
}

const UNAUTHORIZED_CODES = new Set([1008, 4401]);

export function defaultLiveUrl(location: Pick<Location, "protocol" | "host"> = window.location): string {
    const scheme = location.protocol === "https:" ? "wss:" : "ws:";
    return `${scheme}//${location.host}/api/v1/ws`;
}

export function backoffDelay(attempt: number, base: number, max: number, random: () => number): number {
    const exp = Math.min(max, base * 2 ** attempt);
    return Math.round(exp / 2 + (random() * exp) / 2); // "equal jitter"
}

export class LiveSocket {
    private socket: WebSocket | null = null;
    private listeners = new Set<LiveListener>();
    private stateListeners = new Set<(state: ConnectionState) => void>();
    private subscribed = new Set<LiveChannel>();
    private attempt = 0;
    private timer: unknown = null;
    private current: ConnectionState = "idle";
    private readonly opts: Required<Omit<LiveSocketOptions, "url">> & { url: string | null };

    constructor(options: LiveSocketOptions = {}) {
        this.opts = {
            url: options.url ?? null,
            createSocket: options.createSocket ?? ((url) => new WebSocket(url)),
            backoffBase: options.backoffBase ?? 1000,
            backoffMax: options.backoffMax ?? 30_000,
            random: options.random ?? Math.random,
            setTimer: options.setTimer ?? ((fn, ms) => setTimeout(fn, ms)),
            clearTimer: options.clearTimer ?? ((h) => clearTimeout(h as ReturnType<typeof setTimeout>)),
        };
    }

    get state(): ConnectionState {
        return this.current;
    }

    /** Channels requested by at least one listener. */
    get wantedChannels(): LiveChannel[] {
        const all = new Set<LiveChannel>();
        for (const l of this.listeners) for (const c of l.channels) all.add(c);
        return [...all].sort();
    }

    onState(fn: (state: ConnectionState) => void): () => void {
        this.stateListeners.add(fn);
        return () => this.stateListeners.delete(fn);
    }

    subscribe(listener: LiveListener): () => void {
        this.listeners.add(listener);
        if (this.current === "unauthorized") this.setState("idle"); // a fresh login may have happened
        if (!this.socket && this.timer === null) this.connect();
        else this.syncSubscriptions();
        return () => {
            this.listeners.delete(listener);
            if (this.listeners.size === 0) this.shutdown();
            else this.syncSubscriptions();
        };
    }

    /** Force a reconnect now (e.g. after login). */
    reconnect(): void {
        this.shutdown();
        if (this.listeners.size > 0) this.connect();
    }

    private setState(state: ConnectionState): void {
        if (state === this.current) return;
        this.current = state;
        for (const fn of this.stateListeners) fn(state);
    }

    private connect(): void {
        this.timer = null;
        this.setState(this.attempt === 0 ? "connecting" : "reconnecting");
        const socket = this.opts.createSocket(this.opts.url ?? defaultLiveUrl());
        this.socket = socket;
        this.subscribed.clear();
        socket.onopen = () => {
            if (this.socket !== socket) return;
            this.attempt = 0;
            this.setState("open");
            this.syncSubscriptions();
        };
        socket.onmessage = (message: MessageEvent) => {
            if (this.socket !== socket) return;
            this.handleMessage(message.data);
        };
        socket.onclose = (event: CloseEvent) => {
            if (this.socket !== socket) return;
            this.socket = null;
            this.subscribed.clear();
            if (UNAUTHORIZED_CODES.has(event.code)) {
                this.setState("unauthorized");
                return;
            }
            if (this.listeners.size === 0) {
                this.setState("idle");
                return;
            }
            const delay = backoffDelay(
                this.attempt,
                this.opts.backoffBase,
                this.opts.backoffMax,
                this.opts.random,
            );
            this.attempt += 1;
            this.setState("reconnecting");
            this.timer = this.opts.setTimer(() => this.connect(), delay);
        };
    }

    private shutdown(): void {
        if (this.timer !== null) {
            this.opts.clearTimer(this.timer);
            this.timer = null;
        }
        const socket = this.socket;
        this.socket = null;
        this.subscribed.clear();
        this.attempt = 0;
        if (socket && socket.readyState <= 1) socket.close(1000, "no listeners");
        if (this.current !== "unauthorized") this.setState("idle");
    }

    private syncSubscriptions(): void {
        const socket = this.socket;
        if (!socket || socket.readyState !== 1) return;
        const wanted = new Set(this.wantedChannels);
        const add = [...wanted].filter((c) => !this.subscribed.has(c));
        const remove = [...this.subscribed].filter((c) => !wanted.has(c));
        if (add.length) socket.send(JSON.stringify({ action: "subscribe", channels: add }));
        if (remove.length) socket.send(JSON.stringify({ action: "unsubscribe", channels: remove }));
        for (const c of add) this.subscribed.add(c);
        for (const c of remove) this.subscribed.delete(c);
    }

    private handleMessage(raw: unknown): void {
        if (typeof raw !== "string") return;
        let message: { type?: string; events?: LiveEvent[]; dropped?: number };
        try {
            message = JSON.parse(raw);
        } catch {
            return;
        }
        if (message.type !== "batch" || !Array.isArray(message.events)) return;
        const dropped = typeof message.dropped === "number" ? message.dropped : 0;
        for (const listener of this.listeners) {
            const wanted = new Set<string>(listener.channels);
            const events = message.events.filter((e) => wanted.has(e.channel));
            // The server's dropped count is per socket; attribute it to listeners that got events.
            if (events.length) listener.onEvents(events, dropped);
        }
    }
}

let shared: LiveSocket | null = null;

export function sharedLiveSocket(): LiveSocket {
    shared ??= new LiveSocket();
    return shared;
}

/** Tests only. */
export function setSharedLiveSocket(socket: LiveSocket | null): void {
    shared = socket;
}
