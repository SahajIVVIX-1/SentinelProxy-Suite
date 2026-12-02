/**
 * Upstream forwarding with priority failover.
 *
 * - One UDP socket per upstream, with a pending-query map keyed by (id, question). Every query gets a
 *   random ID that is not in flight.
 * - A reply is accepted only if it comes from the upstream's exact address and port, is a response,
 *   and its ID *and* question match a pending query (AUDIT #38). Anything else is counted and dropped.
 * - The upstream's rcode and all sections are passed through unchanged (NXDOMAIN, SERVFAIL; AUDIT #39).
 * - A truncated (TC) UDP answer is retried over TCP to the same upstream.
 * - Upstreams that keep failing are tried last for a short while (circuit breaker).
 */
import { randomInt } from "node:crypto";
import dgram from "node:dgram";
import net from "node:net";
import dnsPacket from "dns-packet";
import type { Upstream } from "../config/compiled.js";
import { decode, rcodeOf, type Packet, RECURSION_DESIRED, TRUNCATED_RESPONSE } from "./packet.js";

export interface Question {
    name: string;
    type: string;
    class?: string;
}

export interface ResolveResult {
    /** Raw upstream response (its ID is our upstream query ID; the caller rewrites it). */
    response: Buffer;
    upstream: Upstream;
    latencyMs: number;
    rcode: number;
    viaTcp: boolean;
}

export class ResolveError extends Error {
    override name = "ResolveError";
    constructor(
        message: string,
        readonly attempts: Array<{ upstream: string; error: string }>,
    ) {
        super(message);
    }
}

export interface ResolverStats {
    queries: number;
    timeouts: number;
    spoofedReplies: number;
    mismatchedReplies: number;
    tcpFallbacks: number;
    failures: number;
}

const EDNS_UDP_SIZE = 1232;
const CHECKING_DISABLED = dnsPacket.CHECKING_DISABLED;
const DNSSEC_OK = dnsPacket.DNSSEC_OK;

const qkey = (id: number, name: string, type: string, klass: string): string =>
    `${id}|${name.toLowerCase().replace(/\.$/, "")}|${type}|${klass}`;

/** "::ffff:1.2.3.4" → "1.2.3.4" so source checks compare like with like. */
const plainIp = (ip: string): string =>
    ip.startsWith("::ffff:") && net.isIPv4(ip.slice(7)) ? ip.slice(7) : ip;

interface Pending {
    resolve: (buf: Buffer) => void;
    timer: NodeJS.Timeout;
}

class UpstreamSocket {
    private readonly socket: dgram.Socket;
    private readonly pending = new Map<string, Pending>();
    private ready: Promise<void>;

    constructor(
        readonly upstream: Upstream,
        private readonly stats: ResolverStats,
    ) {
        this.socket = dgram.createSocket(net.isIPv6(upstream.address) ? "udp6" : "udp4");
        this.socket.on("message", (msg, rinfo) => this.onMessage(msg, rinfo));
        this.socket.on("error", () => {
            /* per-query timeouts report failures */
        });
        this.ready = new Promise((resolve) => this.socket.bind(0, () => resolve()));
        this.socket.unref();
    }

    private onMessage(msg: Buffer, rinfo: dgram.RemoteInfo): void {
        if (plainIp(rinfo.address) !== plainIp(this.upstream.address) || rinfo.port !== this.upstream.port) {
            this.stats.spoofedReplies++;
            return;
        }
        let packet: Packet;
        try {
            packet = decode(msg);
        } catch {
            this.stats.mismatchedReplies++;
            return;
        }
        const q = packet.questions?.[0];
        if (packet.type !== "response" || !q || packet.id === undefined) {
            this.stats.mismatchedReplies++;
            return;
        }
        const key = qkey(packet.id, q.name, q.type, q.class ?? "IN");
        const p = this.pending.get(key);
        if (!p) {
            this.stats.mismatchedReplies++;
            return;
        }
        this.pending.delete(key);
        clearTimeout(p.timer);
        p.resolve(msg);
    }

    private freeId(q: Question): number {
        for (;;) {
            const id = randomInt(0, 65536);
            if (!this.pending.has(qkey(id, q.name, q.type, q.class ?? "IN"))) return id;
        }
    }

    async query(q: Question, flags: { cd: boolean; dnssecOk: boolean }, timeoutMs: number): Promise<Buffer> {
        await this.ready;
        const id = this.freeId(q);
        const buf = encodeQuery(id, q, flags);
        const key = qkey(id, q.name, q.type, q.class ?? "IN");
        return new Promise<Buffer>((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pending.delete(key);
                reject(new Error(`timeout after ${timeoutMs} ms`));
            }, timeoutMs);
            this.pending.set(key, { resolve, timer });
            this.socket.send(buf, this.upstream.port, this.upstream.address, (err) => {
                if (err) {
                    this.pending.delete(key);
                    clearTimeout(timer);
                    reject(err);
                }
            });
        });
    }

    close(): void {
        for (const p of this.pending.values()) clearTimeout(p.timer);
        this.pending.clear();
        try {
            this.socket.close();
        } catch {
            /* already closed */
        }
    }
}

function encodeQuery(id: number, q: Question, flags: { cd: boolean; dnssecOk: boolean }): Buffer {
    return dnsPacket.encode({
        type: "query",
        id,
        flags: RECURSION_DESIRED | (flags.cd ? CHECKING_DISABLED : 0),
        questions: [{ name: q.name, type: q.type as never, class: (q.class ?? "IN") as never }],
        additionals: [
            {
                type: "OPT",
                name: ".",
                udpPayloadSize: EDNS_UDP_SIZE,
                flags: flags.dnssecOk ? DNSSEC_OK : 0,
            } as never,
        ],
    });
}

/** One query over TCP (RFC 7766 framing: 2-byte length prefix). */
export function tcpQuery(
    upstream: Upstream,
    q: Question,
    flags: { cd: boolean; dnssecOk: boolean },
    timeoutMs: number,
): Promise<Buffer> {
    const id = randomInt(0, 65536);
    const body = encodeQuery(id, q, flags);
    const framed = Buffer.concat([Buffer.from([body.length >> 8, body.length & 0xff]), body]);
    return new Promise((resolve, reject) => {
        const socket = net.connect({ host: upstream.address, port: upstream.port });
        let acc = Buffer.alloc(0);
        const done = (err: Error | null, value?: Buffer): void => {
            clearTimeout(timer);
            socket.destroy();
            if (err) reject(err);
            else resolve(value!);
        };
        const timer = setTimeout(() => done(new Error(`tcp timeout after ${timeoutMs} ms`)), timeoutMs);
        socket.on("connect", () => socket.write(framed));
        socket.on("data", (chunk: Buffer) => {
            acc = Buffer.concat([acc, chunk]);
            if (acc.length < 2) return;
            const len = acc.readUInt16BE(0);
            if (acc.length < len + 2) return;
            const msg = acc.subarray(2, 2 + len);
            try {
                const p = decode(msg);
                const rq = p.questions?.[0];
                if (
                    p.id !== id ||
                    !rq ||
                    rq.name.toLowerCase() !== q.name.toLowerCase() ||
                    rq.type !== q.type
                ) {
                    done(new Error("tcp reply does not match the query"));
                    return;
                }
            } catch {
                done(new Error("undecodable tcp reply"));
                return;
            }
            done(null, Buffer.from(msg));
        });
        socket.on("error", (err) => done(err));
        socket.on("close", () => done(new Error("tcp connection closed before a reply")));
    });
}

interface Health {
    failures: number;
    downUntil: number;
}

export interface ResolverOptions {
    timeoutMs: number;
    /** Consecutive failures before an upstream is tried last. */
    failureThreshold?: number;
    downMs?: number;
    now?: () => number;
}

export class Resolver {
    private sockets = new Map<string, UpstreamSocket>();
    private upstreams: Upstream[] = [];
    private readonly health = new Map<string, Health>();
    readonly stats: ResolverStats = {
        queries: 0,
        timeouts: 0,
        spoofedReplies: 0,
        mismatchedReplies: 0,
        tcpFallbacks: 0,
        failures: 0,
    };

    constructor(private readonly opts: ResolverOptions) {}

    get configured(): readonly Upstream[] {
        return this.upstreams;
    }

    setUpstreams(list: Upstream[]): void {
        const keep = new Set(list.map(addrKey));
        for (const [key, sock] of this.sockets) {
            if (!keep.has(key)) {
                sock.close();
                this.sockets.delete(key);
                this.health.delete(key);
            }
        }
        this.upstreams = list;
    }

    private socketFor(u: Upstream): UpstreamSocket {
        const key = addrKey(u);
        let s = this.sockets.get(key);
        if (!s) {
            s = new UpstreamSocket(u, this.stats);
            this.sockets.set(key, s);
        }
        return s;
    }

    /** Upstreams in priority order, with recently failing ones moved to the end. */
    private ordered(): Upstream[] {
        const now = (this.opts.now ?? Date.now)();
        const up: Upstream[] = [];
        const down: Upstream[] = [];
        for (const u of this.upstreams)
            ((this.health.get(addrKey(u))?.downUntil ?? 0) > now ? down : up).push(u);
        return [...up, ...down];
    }

    private record(u: Upstream, ok: boolean): void {
        const key = addrKey(u);
        const h = this.health.get(key) ?? { failures: 0, downUntil: 0 };
        if (ok) {
            h.failures = 0;
            h.downUntil = 0;
        } else if (++h.failures >= (this.opts.failureThreshold ?? 3)) {
            h.downUntil = (this.opts.now ?? Date.now)() + (this.opts.downMs ?? 30_000);
        }
        this.health.set(key, h);
    }

    async resolve(q: Question, flags: { cd?: boolean; dnssecOk?: boolean } = {}): Promise<ResolveResult> {
        this.stats.queries++;
        const f = { cd: !!flags.cd, dnssecOk: !!flags.dnssecOk };
        const attempts: Array<{ upstream: string; error: string }> = [];
        for (const upstream of this.ordered()) {
            const started = performance.now();
            try {
                let response = await this.socketFor(upstream).query(q, f, this.opts.timeoutMs);
                let viaTcp = false;
                if (response.readUInt16BE(2) & TRUNCATED_RESPONSE) {
                    this.stats.tcpFallbacks++;
                    response = await tcpQuery(upstream, q, f, this.opts.timeoutMs);
                    viaTcp = true;
                }
                this.record(upstream, true);
                return {
                    response,
                    upstream,
                    latencyMs: performance.now() - started,
                    rcode: rcodeOf(response),
                    viaTcp,
                };
            } catch (err) {
                const message = err instanceof Error ? err.message : String(err);
                if (message.startsWith("timeout")) this.stats.timeouts++;
                attempts.push({ upstream: upstream.name || upstream.address, error: message });
                this.record(upstream, false);
            }
        }
        this.stats.failures++;
        throw new ResolveError(
            this.upstreams.length ? "all upstreams failed" : "no upstream resolvers are configured",
            attempts,
        );
    }

    close(): void {
        for (const s of this.sockets.values()) s.close();
        this.sockets.clear();
    }
}

const addrKey = (u: Upstream): string => `${u.address}#${u.port}`;
