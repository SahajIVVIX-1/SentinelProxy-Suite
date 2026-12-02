import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { api, must } from "@/lib/api/client";
import { keys, type LogFilterParams, STALE } from "@/lib/api/keys";
import type {
    CertLog,
    ClientList,
    DnsLog,
    EngineLog,
    EngineStatus,
    LogKind,
    LogPage,
    ProxyLog,
    StatsOverview,
    TimeRange,
} from "@/lib/api/types";
import { sharedLiveSocket } from "@/lib/live-socket";
import { toApiQuery } from "@/lib/log-query";

const AUTO_REFRESH_MS = 30_000;

export function useOverview(range: TimeRange) {
    return useQuery({
        queryKey: keys.stats.overview(range),
        queryFn: async (): Promise<StatsOverview> =>
            must(await api.GET("/api/v1/stats/overview", { params: { query: { range } } })),
        staleTime: STALE.stats,
        refetchInterval: AUTO_REFRESH_MS,
        placeholderData: keepPreviousData,
    });
}

export function useClients(range: TimeRange) {
    return useQuery({
        queryKey: keys.stats.clients(range),
        queryFn: async (): Promise<ClientList> =>
            must(await api.GET("/api/v1/stats/clients", { params: { query: { range, limit: 500 } } })),
        staleTime: STALE.stats,
        refetchInterval: AUTO_REFRESH_MS,
        placeholderData: keepPreviousData,
    });
}

export function useClientStats(ip: string, range: TimeRange) {
    return useQuery({
        queryKey: keys.stats.client(ip, range),
        queryFn: async (): Promise<StatsOverview> =>
            must(
                await api.GET("/api/v1/stats/clients/{client_ip}", {
                    params: { path: { client_ip: ip }, query: { range } },
                }),
            ),
        staleTime: STALE.stats,
        refetchInterval: AUTO_REFRESH_MS,
        placeholderData: keepPreviousData,
    });
}

export function useAssignments() {
    return useQuery({
        queryKey: keys.policies.assignments(),
        queryFn: async () => must(await api.GET("/api/v1/policies/assignments")),
        staleTime: STALE.config,
    });
}

export function usePendingSuggestions() {
    return useQuery({
        queryKey: keys.adaptive.pendingCount(),
        queryFn: async () =>
            must(
                await api.GET("/api/v1/adaptive/suggestions", {
                    params: { query: { status: "pending", limit: 1 } },
                }),
            ).total,
        staleTime: STALE.stats,
        refetchInterval: AUTO_REFRESH_MS,
    });
}

/** Engine status from REST, kept fresh by the `engine.status` WebSocket channel. */
export function useEngineStatus() {
    const queryClient = useQueryClient();
    useEffect(
        () =>
            sharedLiveSocket().subscribe({
                channels: ["engine.status"],
                onEvents: (events) => {
                    if (events.length) void queryClient.invalidateQueries({ queryKey: keys.engine.status() });
                },
            }),
        [queryClient],
    );
    return useQuery({
        queryKey: keys.engine.status(),
        queryFn: async (): Promise<EngineStatus> => must(await api.GET("/api/v1/engine/status")),
        staleTime: STALE.engine,
        // Heartbeats stop silently when the engine dies; re-check so "online" ages out.
        refetchInterval: 15_000,
    });
}

/** "Keep these changes": the engine keeps the host changes of this trial (next heartbeat ack). */
export function useHostTrialConfirm() {
    const queryClient = useQueryClient();
    return useMutation({
        mutationFn: async (id: string) =>
            must(await api.POST("/api/v1/engine/host-trial/confirm", { body: { id } })),
        onSuccess: (status) => queryClient.setQueryData(keys.engine.status(), status),
    });
}

type LogItem = { dns: DnsLog; proxy: ProxyLog; certs: CertLog; engine: EngineLog };

export function useLogs<K extends LogKind>(kind: K, filters: LogFilterParams) {
    return useQuery({
        queryKey: keys.logs.list(kind, filters),
        queryFn: async ({ signal }): Promise<LogPage<LogItem[K]>> => {
            const query = toApiQuery(filters);
            const path = `/api/v1/logs/${kind}` as "/api/v1/logs/dns";
            return must(await api.GET(path, { params: { query }, signal })) as unknown as LogPage<LogItem[K]>;
        },
        staleTime: STALE.logs,
        placeholderData: keepPreviousData,
    });
}
