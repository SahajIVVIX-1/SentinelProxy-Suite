/**
 * Answer cache: size-capped LRU, TTL-respecting, with negative caching per RFC 2308 (NXDOMAIN and
 * NODATA are cached for min(SOA TTL, SOA MINIMUM) from the authority section). The key includes the
 * query type and class. Served answers have their TTLs reduced by the time spent in the cache.
 */
import type { Answer, Packet } from "./packet.js";
import { RCODE } from "./packet.js";

export interface CacheLimits {
    maxEntries: number;
    minTtl: number;
    maxTtl: number;
}

interface Entry {
    packet: Packet;
    storedAt: number;
    expiresAt: number;
}

type WithTtl = Answer & { ttl?: number };

export class DnsCache {
    private readonly map = new Map<string, Entry>();
    hits = 0;
    misses = 0;

    constructor(
        private limits: CacheLimits,
        private readonly now: () => number = Date.now,
    ) {}

    get size(): number {
        return this.map.size;
    }

    configure(limits: CacheLimits): void {
        this.limits = limits;
        this.evict();
    }

    static key(name: string, type: string, klass = "IN"): string {
        return `${name.toLowerCase().replace(/\.$/, "")}|${type}|${klass}`;
    }

    /** A copy of the cached response with TTLs aged, or undefined. */
    get(key: string): Packet | undefined {
        const entry = this.map.get(key);
        if (!entry) {
            this.misses++;
            return undefined;
        }
        const now = this.now();
        if (now >= entry.expiresAt) {
            this.map.delete(key);
            this.misses++;
            return undefined;
        }
        this.map.delete(key); // refresh LRU position
        this.map.set(key, entry);
        this.hits++;
        const age = Math.floor((now - entry.storedAt) / 1000);
        const aged = (list: Answer[] | undefined): Answer[] =>
            (list ?? []).map((r) => {
                const rr = r as WithTtl;
                return rr.type === "OPT" || rr.ttl === undefined
                    ? r
                    : ({ ...rr, ttl: Math.max(0, rr.ttl - age) } as Answer);
            });
        return {
            ...entry.packet,
            answers: aged(entry.packet.answers),
            authorities: aged(entry.packet.authorities),
            additionals: aged(entry.packet.additionals),
        };
    }

    /** Store a response if it is cacheable; returns the TTL used (seconds) or null. */
    set(key: string, response: Packet): number | null {
        if (this.limits.maxEntries <= 0) return null;
        const ttl = cacheTtl(response);
        if (ttl === null) return null;
        const clamped = Math.min(Math.max(ttl, this.limits.minTtl), this.limits.maxTtl);
        if (clamped <= 0) return null;
        const now = this.now();
        this.map.delete(key);
        this.map.set(key, { packet: response, storedAt: now, expiresAt: now + clamped * 1000 });
        this.evict();
        return clamped;
    }

    clear(): void {
        this.map.clear();
    }

    private evict(): void {
        while (this.map.size > Math.max(0, this.limits.maxEntries)) {
            this.map.delete(this.map.keys().next().value!);
        }
    }
}

/** Seconds a response may be cached, or null when it must not be (SERVFAIL, truncated, no SOA for negatives). */
export function cacheTtl(response: Packet): number | null {
    const rcode = (response.flags ?? 0) & 0x0f;
    if ((response.flags ?? 0) & 0x0200) return null; // TC: never cache a truncated answer
    const answers = (response.answers ?? []) as WithTtl[];
    if (rcode === RCODE.NOERROR && answers.length > 0) {
        return Math.min(...answers.map((a) => a.ttl ?? 0));
    }
    if (rcode === RCODE.NXDOMAIN || (rcode === RCODE.NOERROR && answers.length === 0)) {
        const soa = (response.authorities ?? []).find((a) => a.type === "SOA") as
            (WithTtl & { data?: { minimum?: number } }) | undefined;
        if (!soa) return null; // RFC 2308 §5: without an SOA, negative answers are not cached
        return Math.min(soa.ttl ?? 0, soa.data?.minimum ?? 0);
    }
    return null;
}
