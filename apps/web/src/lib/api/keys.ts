/**
 * Query key factory, one namespace per domain. Mutations invalidate by prefix, e.g.
 * `queryClient.invalidateQueries({ queryKey: keys.auth.all })`.
 */
import type { LogKind, TimeRange } from "./types";

export type LogFilterParams = Record<string, string | number | undefined>;

export const keys = {
    auth: {
        all: ["auth"] as const,
        me: () => ["auth", "me"] as const,
        sessions: () => ["auth", "sessions"] as const,
    },
    stats: {
        all: ["stats"] as const,
        overview: (range: TimeRange) => ["stats", "overview", range] as const,
        clients: (range: TimeRange) => ["stats", "clients", range] as const,
        client: (ip: string, range: TimeRange) => ["stats", "client", ip, range] as const,
    },
    logs: {
        all: ["logs"] as const,
        list: (kind: LogKind, filters: LogFilterParams) => ["logs", kind, filters] as const,
    },
    engine: {
        all: ["engine"] as const,
        status: () => ["engine", "status"] as const,
    },
    adaptive: {
        all: ["adaptive"] as const,
        pendingCount: () => ["adaptive", "pending-count"] as const,
        settings: () => ["adaptive", "settings"] as const,
        suggestions: (params: Params) => ["adaptive", "suggestions", params] as const,
    },
    policies: {
        all: ["policies"] as const,
        assignments: () => ["policies", "assignments"] as const,
        profiles: () => ["policies", "profiles"] as const,
    },
    blocklists: {
        all: ["blocklists"] as const,
        stats: () => ["blocklists", "stats"] as const,
        sources: () => ["blocklists", "sources"] as const,
        entries: (params: Params) => ["blocklists", "entries", params] as const,
        check: (domain: string) => ["blocklists", "check", domain] as const,
    },
    jobs: {
        all: ["jobs"] as const,
        list: () => ["jobs", "list"] as const,
    },
    dns: {
        all: ["dns"] as const,
        settings: () => ["dns", "settings"] as const,
        upstreams: () => ["dns", "upstreams"] as const,
    },
    safesearch: { all: ["safesearch"] as const },
    proxy: {
        all: ["proxy"] as const,
        settings: () => ["proxy", "settings"] as const,
    },
    gateway: {
        all: ["gateway"] as const,
        settings: () => ["gateway", "settings"] as const,
    },
    system: {
        all: ["system"] as const,
        settings: () => ["system", "settings"] as const,
        selfAudit: () => ["system", "self-audit"] as const,
        ca: () => ["system", "ca"] as const,
        health: () => ["system", "health"] as const,
        version: () => ["system", "config-version"] as const,
    },
    users: {
        all: ["users"] as const,
        list: () => ["users", "list"] as const,
        sessions: (id: number) => ["users", "sessions", id] as const,
    },
    audit: {
        all: ["audit"] as const,
        events: (params: Params) => ["audit", "events", params] as const,
    },
} as const;

type Params = Record<string, string | number | boolean | undefined>;

/**
 * Which cached queries a config change (audit action "config.<domain>...") can affect.
 * Used when another admin, the CLI or a job changes configuration.
 */
export function keysForConfigAction(action: string | null | undefined): readonly (readonly string[])[] {
    const domain = (action ?? "").split(".")[1] ?? "";
    switch (domain) {
        case "dns":
            return [keys.dns.all];
        case "safesearch":
            return [keys.safesearch.all];
        case "proxy":
            return [keys.proxy.all];
        case "policies":
        case "policy":
            return [keys.policies.all];
        case "blocklists":
        case "blocklist":
            return [keys.blocklists.all, keys.jobs.all];
        case "adaptive":
            return [keys.adaptive.all, keys.blocklists.all];
        case "system":
            return [keys.system.all];
        default:
            return [
                keys.dns.all,
                keys.safesearch.all,
                keys.proxy.all,
                keys.policies.all,
                keys.blocklists.all,
                keys.adaptive.all,
                keys.system.all,
            ];
    }
}

/** staleTime per kind of data (ms). Live data comes over the WebSocket; these are for REST snapshots. */
export const STALE = {
    identity: 60_000,
    stats: 15_000,
    logs: 10_000,
    engine: 10_000,
    config: 60_000,
} as const;
