/**
 * Blocklist matcher: an entry blocks the domain and every subdomain. Lookup walks the query's label
 * suffixes against a Set (O(labels)); the most specific entry wins.
 */
import { candidateParents, normalizeQname } from "../policy/rules.js";

export interface MatcherStats {
    entries: number;
    buildMs: number;
    /** Approximate heap growth while building (bytes; 0 if the GC ran meanwhile). */
    approxBytes: number;
}

export class DomainMatcher {
    private constructor(
        private readonly set: Set<string>,
        readonly stats: MatcherStats,
    ) {}

    static readonly empty = new DomainMatcher(new Set(), { entries: 0, buildMs: 0, approxBytes: 0 });

    get size(): number {
        return this.set.size;
    }

    /** The entry that blocks `qname` (most specific first), or null. */
    match(qname: string): string | null {
        const host = normalizeQname(qname);
        if (!host) return null;
        let i = 0;
        // label walk without allocating the full candidate list
        for (;;) {
            const candidate = host.slice(i);
            if (candidate.indexOf(".") < 0) return null; // entries have at least two labels
            if (this.set.has(candidate)) return candidate;
            const dot = host.indexOf(".", i);
            if (dot < 0) return null;
            i = dot + 1;
        }
    }

    has(domain: string): boolean {
        return this.set.has(domain);
    }

    /** Build synchronously (small lists, tests). */
    static fromDomains(domains: Iterable<string>): DomainMatcher {
        const started = performance.now();
        const before = process.memoryUsage().heapUsed;
        const set = new Set<string>();
        for (const d of domains) addLine(set, d);
        return new DomainMatcher(set, buildStats(set, started, before));
    }

    /**
     * Build from newline-separated text in chunks, yielding to the event loop between chunks so DNS
     * queries keep being answered while a large list (1M+ domains) is loaded. The old matcher stays in
     * use until the caller swaps in the result.
     */
    static async build(text: string, chunk = 50_000): Promise<DomainMatcher> {
        const started = performance.now();
        const before = process.memoryUsage().heapUsed;
        const set = new Set<string>();
        let start = 0;
        let n = 0;
        while (start < text.length) {
            let end = text.indexOf("\n", start);
            if (end < 0) end = text.length;
            addLine(set, text.slice(start, end));
            start = end + 1;
            if (++n % chunk === 0) await new Promise<void>((resolve) => setImmediate(resolve));
        }
        return new DomainMatcher(set, buildStats(set, started, before));
    }
}

function addLine(set: Set<string>, raw: string): void {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    set.add(normalizeQname(line));
}

function buildStats(set: Set<string>, started: number, before: number): MatcherStats {
    return {
        entries: set.size,
        buildMs: Math.round((performance.now() - started) * 10) / 10,
        approxBytes: Math.max(0, process.memoryUsage().heapUsed - before),
    };
}

export { candidateParents };
