/**
 * Client IP → MAC from the OS neighbour table. Runs `arp -a` (Windows/macOS) or `ip neigh` (Linux)
 * with execFile and an argument array, never a shell (AUDIT #37). Lookups are synchronous reads of a
 * cache; a miss schedules a throttled background refresh, so DNS never waits for a process (AUDIT #21).
 * MACs are advisory: spoofable and only visible on the same L2 segment (AUDIT #19).
 */
import { execFile } from "node:child_process";

export interface NeighborCommand {
    file: string;
    args: string[];
}

export function neighborCommand(platform: NodeJS.Platform = process.platform): NeighborCommand {
    return platform === "linux" ? { file: "ip", args: ["neigh", "show"] } : { file: "arp", args: ["-a"] };
}

const MAC_RE = /\b([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})\b/i;
const IPV4_RE = /\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/;

/** Lower-case colon form; null for broadcast, multicast and all-zero addresses. */
export function normalizeMac(raw: string): string | null {
    const parts = raw.toLowerCase().split(/[:-]/);
    if (parts.length !== 6 || parts.some((p) => !/^[0-9a-f]{1,2}$/.test(p))) return null;
    const mac = parts.map((p) => p.padStart(2, "0")).join(":");
    if (mac === "ff:ff:ff:ff:ff:ff" || mac === "00:00:00:00:00:00") return null;
    if (parseInt(parts[0]!, 16) & 1) return null; // multicast (01:00:5e:…, 33:33:…)
    return mac;
}

/**
 * Parse `arp -a` (Windows: "  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic"; macOS: "? (192.168.1.1) at a:b:c:d:e:f …")
 * or `ip neigh` ("192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"). Unknown lines are skipped.
 */
export function parseNeighborTable(output: string): Map<string, string> {
    const table = new Map<string, string>();
    for (const line of output.split(/\r?\n/)) {
        if (/\b(incomplete|FAILED)\b/i.test(line)) continue;
        const ip = IPV4_RE.exec(line)?.[1];
        const macRaw = MAC_RE.exec(line)?.[1];
        if (!ip || !macRaw) continue;
        const mac = normalizeMac(macRaw);
        if (mac && !table.has(ip)) table.set(ip, mac);
    }
    return table;
}

export type NeighborRunner = (cmd: NeighborCommand) => Promise<string>;

const runCommand: NeighborRunner = (cmd) =>
    new Promise((resolve, reject) => {
        execFile(
            cmd.file,
            cmd.args,
            { timeout: 5000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 },
            (err, stdout) => (err ? reject(err) : resolve(String(stdout))),
        );
    });

export interface ArpOptions {
    enabled?: boolean;
    /** How long a refreshed table is trusted. */
    ttlMs?: number;
    /** Minimum time between refreshes (a burst of unknown clients triggers one). */
    minRefreshMs?: number;
    runner?: NeighborRunner;
    now?: () => number;
    onError?: (err: unknown) => void;
}

export class ArpTable {
    private table = new Map<string, string>();
    private refreshedAt = -Infinity;
    private lastAttempt = -Infinity;
    private inFlight: Promise<void> | null = null;
    refreshes = 0;
    private readonly opts: Required<Omit<ArpOptions, "onError">> & Pick<ArpOptions, "onError">;

    constructor(options: ArpOptions = {}) {
        this.opts = {
            enabled: options.enabled ?? true,
            ttlMs: options.ttlMs ?? 5 * 60_000,
            minRefreshMs: options.minRefreshMs ?? 30_000,
            runner: options.runner ?? runCommand,
            now: options.now ?? Date.now,
            onError: options.onError,
        };
    }

    /** Cached MAC for an IPv4 client, or null. Never blocks; may schedule a refresh. */
    lookup(ip: string): string | null {
        if (!this.opts.enabled || ip.startsWith("127.") || ip.includes(":")) return null;
        const now = this.opts.now();
        const mac = this.table.get(ip) ?? null;
        const stale = now - this.refreshedAt > this.opts.ttlMs;
        if ((mac === null || stale) && now - this.lastAttempt >= this.opts.minRefreshMs) void this.refresh();
        return mac;
    }

    refresh(): Promise<void> {
        if (this.inFlight) return this.inFlight;
        this.lastAttempt = this.opts.now();
        this.inFlight = this.opts
            .runner(neighborCommand())
            .then((out) => {
                this.table = parseNeighborTable(out);
                this.refreshedAt = this.opts.now();
                this.refreshes++;
            })
            .catch((err: unknown) => this.opts.onError?.(err))
            .finally(() => {
                this.inFlight = null;
            });
        return this.inFlight;
    }
}
