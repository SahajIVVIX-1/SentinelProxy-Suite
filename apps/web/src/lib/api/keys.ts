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
    },
    policies: {
        all: ["policies"] as const,
        assignments: () => ["policies", "assignments"] as const,
    },
} as const;

/** staleTime per kind of data (ms). Live data comes over the WebSocket; these are for REST snapshots. */
export const STALE = {
    identity: 60_000,
    stats: 15_000,
    logs: 10_000,
    engine: 10_000,
    config: 60_000,
} as const;
