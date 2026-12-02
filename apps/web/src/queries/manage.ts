/**
 * Data hooks for the management pages (Step 5b). Every mutation invalidates the queries it affects;
 * changes made elsewhere arrive through the `config` WebSocket channel (see useConfigEvents).
 * Mutations pass `silent()` so pages can show errors inline / on fields instead of a generic toast.
 */
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, must, silent } from "@/lib/api/client";
import { keys, STALE } from "@/lib/api/keys";
import type { components } from "@/lib/api/schema";

type S = components["schemas"];
export type Source = S["SourceOut"];
export type Entry = S["EntryOut"];
export type Job = S["JobOut"];
export type AppliesTo = S["AppliesTo"];
export type AdaptiveSettings = S["AdaptiveSettings"];
export type Profile = S["ProfileOut"];
export type ProfileInput = S["ProfileCreate"];
export type AssignmentInput = S["AssignmentCreate"];
export type DnsSettings = S["DnsSettings"];
export type Upstream = S["UpstreamOut"];
export type UpstreamInput = S["UpstreamCreate"];
export type Rewrite = S["RewriteOut"];
export type ProxySettings = S["ProxySettings"];
export type SystemSettings = S["SystemSettingsOut"];
export type GatewaySettings = S["GatewaySettingsOut"];
export type AdminUser = S["UserAdminOut"];
export type AuditEvent = S["AuditEventOut"];
export type MacEntry = S["MacEntryOut"];
export type AuditCheck = S["AuditCheck"];
export type CaInfo = S["CaCertificateInfo"];
export type BlocklistCheck = S["BlocklistCheck"];
export type EvaluateResult = S["EvaluateResult"];
export type UpstreamTestResult = S["UpstreamTestResult"];

const config = { staleTime: STALE.config } as const;

// ------------------------------------------------------------------ blocklists + jobs

export function useBlocklistStats() {
    return useQuery({
        queryKey: keys.blocklists.stats(),
        queryFn: async () => must(await api.GET("/api/v1/blocklists/stats")),
        ...config,
    });
}

export function useSources() {
    return useQuery({
        queryKey: keys.blocklists.sources(),
        queryFn: async () => must(await api.GET("/api/v1/blocklists/sources")),
        ...config,
    });
}

export interface EntryQuery {
    q?: string;
    applies_to?: AppliesTo;
    source_id?: number;
    custom?: boolean;
    limit: number;
    offset: number;
}

export function useEntries(params: EntryQuery) {
    return useQuery({
        queryKey: keys.blocklists.entries({ ...params }),
        queryFn: async ({ signal }) =>
            must(await api.GET("/api/v1/blocklists/entries", { params: { query: params }, signal })),
        placeholderData: keepPreviousData,
        staleTime: 10_000,
    });
}

export function useCheckDomain(domain: string) {
    return useQuery({
        queryKey: keys.blocklists.check(domain),
        queryFn: async () =>
            must(
                await api.GET("/api/v1/blocklists/check", {
                    params: { query: { domain } },
                    headers: silent(),
                }),
            ),
        enabled: domain.length > 0,
        staleTime: 5_000,
        retry: false,
    });
}

export function useJobs() {
    return useQuery({
        queryKey: keys.jobs.list(),
        queryFn: async () => must(await api.GET("/api/v1/jobs", { params: { query: { limit: 20 } } })),
        staleTime: 5_000,
        // Progress is only in the REST view: poll every second while a job runs (events cover start/end).
        refetchInterval: (query) =>
            query.state.data?.items.some((j) => j.status === "queued" || j.status === "running")
                ? 1000
                : false,
    });
}

function useInvalidate() {
    const queryClient = useQueryClient();
    return (...prefixes: readonly (readonly unknown[])[]) =>
        Promise.all(prefixes.map((queryKey) => queryClient.invalidateQueries({ queryKey })));
}

export function useSourceMutations() {
    const invalidate = useInvalidate();
    const done = () => invalidate(keys.blocklists.all, keys.jobs.all);
    return {
        create: useMutation({
            mutationFn: async (body: S["SourceCreate"]) =>
                must(await api.POST("/api/v1/blocklists/sources", { body, headers: silent() })),
            onSuccess: done,
        }),
        update: useMutation({
            mutationFn: async ({ id, body }: { id: number; body: S["SourceUpdate"] }) =>
                must(
                    await api.PATCH("/api/v1/blocklists/sources/{source_id}", {
                        params: { path: { source_id: id } },
                        body,
                        headers: silent(),
                    }),
                ),
            onSuccess: done,
        }),
        remove: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.DELETE("/api/v1/blocklists/sources/{source_id}", {
                        params: { path: { source_id: id } },
                    }),
                ),
            onSuccess: done,
        }),
        sync: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.POST("/api/v1/blocklists/sources/{source_id}/sync", {
                        params: { path: { source_id: id } },
                    }),
                ),
            onSuccess: () => invalidate(keys.jobs.all),
        }),
        importFile: useMutation({
            mutationFn: async ({ id, file }: { id: number; file: File }) => {
                const form = new FormData();
                form.append("file", file);
                return must(
                    await api.POST("/api/v1/blocklists/sources/{source_id}/import", {
                        params: { path: { source_id: id } },
                        body: form as never,
                        bodySerializer: (b) => b as unknown as FormData,
                    }),
                );
            },
            onSuccess: () => invalidate(keys.jobs.all),
        }),
    };
}

export function useEntryMutations() {
    const invalidate = useInvalidate();
    const done = () => invalidate(keys.blocklists.all);
    return {
        add: useMutation({
            mutationFn: async (body: S["EntriesAdd"]) =>
                must(await api.POST("/api/v1/blocklists/entries", { body, headers: silent() })),
            onSuccess: done,
        }),
        remove: useMutation({
            mutationFn: async (body: S["EntriesRemove"]) =>
                must(await api.POST("/api/v1/blocklists/entries/remove", { body, headers: silent() })),
            onSuccess: done,
        }),
    };
}

// ------------------------------------------------------------------ adaptive

export function useAdaptiveSettings() {
    return useQuery({
        queryKey: keys.adaptive.settings(),
        queryFn: async () => must(await api.GET("/api/v1/adaptive/settings")),
        ...config,
    });
}

export function useSuggestions(params: {
    status?: "pending" | "accepted" | "dismissed";
    limit: number;
    offset: number;
}) {
    return useQuery({
        queryKey: keys.adaptive.suggestions({ ...params }),
        queryFn: async () =>
            must(await api.GET("/api/v1/adaptive/suggestions", { params: { query: params } })),
        placeholderData: keepPreviousData,
        staleTime: 10_000,
    });
}

export function useAdaptiveMutations() {
    const invalidate = useInvalidate();
    return {
        settings: useMutation({
            mutationFn: async (body: S["AdaptiveSettingsPatch"]) =>
                must(await api.PATCH("/api/v1/adaptive/settings", { body, headers: silent() })),
            onSuccess: () => invalidate(keys.adaptive.all),
        }),
        accept: useMutation({
            mutationFn: async ({ id, applies_to }: { id: number; applies_to: AppliesTo }) =>
                must(
                    await api.POST("/api/v1/adaptive/suggestions/{suggestion_id}/accept", {
                        params: { path: { suggestion_id: id } },
                        body: { applies_to },
                        headers: silent(),
                    }),
                ),
            onSuccess: () => invalidate(keys.adaptive.all, keys.blocklists.all),
        }),
        dismiss: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.POST("/api/v1/adaptive/suggestions/{suggestion_id}/dismiss", {
                        params: { path: { suggestion_id: id } },
                        headers: silent(),
                    }),
                ),
            onSuccess: () => invalidate(keys.adaptive.all),
        }),
        evaluate: useMutation({
            mutationFn: async (domain: string) =>
                must(await api.POST("/api/v1/adaptive/evaluate", { body: { domain }, headers: silent() })),
        }),
    };
}

// ------------------------------------------------------------------ policies

export function useProfiles() {
    return useQuery({
        queryKey: keys.policies.profiles(),
        queryFn: async () => must(await api.GET("/api/v1/policies/profiles")),
        ...config,
    });
}

export function usePolicyMutations() {
    const invalidate = useInvalidate();
    const done = () => invalidate(keys.policies.all, keys.stats.all);
    return {
        createProfile: useMutation({
            mutationFn: async (body: ProfileInput) =>
                must(await api.POST("/api/v1/policies/profiles", { body, headers: silent() })),
            onSuccess: done,
        }),
        updateProfile: useMutation({
            mutationFn: async ({ id, body }: { id: number; body: S["ProfileUpdate"] }) =>
                must(
                    await api.PATCH("/api/v1/policies/profiles/{profile_id}", {
                        params: { path: { profile_id: id } },
                        body,
                        headers: silent(),
                    }),
                ),
            onSuccess: done,
        }),
        deleteProfile: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.DELETE("/api/v1/policies/profiles/{profile_id}", {
                        params: { path: { profile_id: id } },
                    }),
                ),
            onSuccess: done,
        }),
        createAssignment: useMutation({
            mutationFn: async (body: AssignmentInput) =>
                must(await api.POST("/api/v1/policies/assignments", { body, headers: silent() })),
            onSuccess: done,
        }),
        updateAssignment: useMutation({
            mutationFn: async ({ id, body }: { id: number; body: S["AssignmentUpdate"] }) =>
                must(
                    await api.PATCH("/api/v1/policies/assignments/{assignment_id}", {
                        params: { path: { assignment_id: id } },
                        body,
                        headers: silent(),
                    }),
                ),
            onSuccess: done,
        }),
        deleteAssignment: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.DELETE("/api/v1/policies/assignments/{assignment_id}", {
                        params: { path: { assignment_id: id } },
                    }),
                ),
            onSuccess: done,
        }),
    };
}

// ------------------------------------------------------------------ DNS, SafeSearch, proxy

export function useDnsSettings() {
    return useQuery({
        queryKey: keys.dns.settings(),
        queryFn: async () => must(await api.GET("/api/v1/dns/settings")),
        ...config,
    });
}

export function useUpstreams() {
    return useQuery({
        queryKey: keys.dns.upstreams(),
        queryFn: async () => must(await api.GET("/api/v1/dns/upstreams")),
        ...config,
    });
}

export function useSafeSearch() {
    return useQuery({
        queryKey: keys.safesearch.all,
        queryFn: async () => must(await api.GET("/api/v1/safesearch")),
        ...config,
    });
}

export function useProxySettings() {
    return useQuery({
        queryKey: keys.proxy.settings(),
        queryFn: async () => must(await api.GET("/api/v1/proxy/settings")),
        ...config,
    });
}

export function useNetworkMutations() {
    const invalidate = useInvalidate();
    return {
        dnsSettings: useMutation({
            mutationFn: async (body: S["DnsSettingsPatch"]) =>
                must(await api.PATCH("/api/v1/dns/settings", { body, headers: silent() })),
            onSuccess: () => invalidate(keys.dns.all),
        }),
        createUpstream: useMutation({
            mutationFn: async (body: UpstreamInput) =>
                must(await api.POST("/api/v1/dns/upstreams", { body, headers: silent() })),
            onSuccess: () => invalidate(keys.dns.all),
        }),
        updateUpstream: useMutation({
            mutationFn: async ({ id, body }: { id: number; body: S["UpstreamUpdate"] }) =>
                must(
                    await api.PATCH("/api/v1/dns/upstreams/{upstream_id}", {
                        params: { path: { upstream_id: id } },
                        body,
                        headers: silent(),
                    }),
                ),
            onSuccess: () => invalidate(keys.dns.all),
        }),
        deleteUpstream: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.DELETE("/api/v1/dns/upstreams/{upstream_id}", {
                        params: { path: { upstream_id: id } },
                    }),
                ),
            onSuccess: () => invalidate(keys.dns.all),
        }),
        reorderUpstreams: useMutation({
            mutationFn: async (ids: number[]) =>
                must(await api.POST("/api/v1/dns/upstreams/reorder", { body: { ids }, headers: silent() })),
            onSuccess: () => invalidate(keys.dns.all),
        }),
        testUpstream: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.POST("/api/v1/dns/upstreams/{upstream_id}/test", {
                        params: { path: { upstream_id: id } },
                        headers: silent(),
                    }),
                ),
        }),
        safeSearch: useMutation({
            mutationFn: async (enabled: boolean) =>
                must(await api.PATCH("/api/v1/safesearch", { body: { enabled }, headers: silent() })),
            onSuccess: () => invalidate(keys.safesearch.all),
        }),
        createRewrite: useMutation({
            mutationFn: async (body: S["RewriteCreate"]) =>
                must(await api.POST("/api/v1/safesearch/rewrites", { body, headers: silent() })),
            onSuccess: () => invalidate(keys.safesearch.all),
        }),
        updateRewrite: useMutation({
            mutationFn: async ({ id, body }: { id: number; body: S["RewriteUpdate"] }) =>
                must(
                    await api.PATCH("/api/v1/safesearch/rewrites/{rewrite_id}", {
                        params: { path: { rewrite_id: id } },
                        body,
                        headers: silent(),
                    }),
                ),
            onSuccess: () => invalidate(keys.safesearch.all),
        }),
        deleteRewrite: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.DELETE("/api/v1/safesearch/rewrites/{rewrite_id}", {
                        params: { path: { rewrite_id: id } },
                    }),
                ),
            onSuccess: () => invalidate(keys.safesearch.all),
        }),
        proxySettings: useMutation({
            mutationFn: async (body: S["ProxySettingsPatch"]) =>
                must(await api.PATCH("/api/v1/proxy/settings", { body, headers: silent() })),
            onSuccess: () => invalidate(keys.proxy.all),
        }),
    };
}

// ------------------------------------------------------------------ system

export function useSystemSettings() {
    return useQuery({
        queryKey: keys.system.settings(),
        queryFn: async () => must(await api.GET("/api/v1/system/settings")),
        ...config,
    });
}

export function useGatewaySettings() {
    return useQuery({
        queryKey: keys.gateway.settings(),
        queryFn: async () => must(await api.GET("/api/v1/gateway/settings")),
        ...config,
    });
}

export function useSelfAudit(enabled = true) {
    return useQuery({
        queryKey: keys.system.selfAudit(),
        queryFn: async () => must(await api.GET("/api/v1/system/self-audit")),
        enabled,
        staleTime: 30_000,
    });
}

export function useCaCertificate() {
    return useQuery({
        queryKey: keys.system.ca(),
        // The route also serves PEM/DER downloads, so its generated JSON type is loose: cast to the model.
        queryFn: async () =>
            must(await api.GET("/api/v1/system/ca-certificate", { headers: silent() })) as unknown as CaInfo,
        staleTime: 5 * 60_000,
        retry: false,
    });
}

export function useAbout() {
    return useQuery({
        queryKey: keys.system.health(),
        queryFn: async () => must(await api.GET("/api/v1/system/about")),
        staleTime: 60_000,
    });
}

export function useConfigVersion() {
    return useQuery({
        queryKey: keys.system.version(),
        queryFn: async () => must(await api.GET("/api/v1/config/version")),
        staleTime: 5_000,
    });
}

export function useSystemMutations() {
    const invalidate = useInvalidate();
    return {
        settings: useMutation({
            mutationFn: async (body: S["SystemSettingsPatch"]) =>
                must(await api.PATCH("/api/v1/system/settings", { body, headers: silent() })),
            // the dashboard URL (gateway) is derived from the hostname
            onSuccess: () => invalidate(keys.system.all, keys.engine.all, keys.gateway.all),
        }),
        gateway: useMutation({
            mutationFn: async (body: S["GatewaySettingsPatch"]) =>
                must(await api.PATCH("/api/v1/gateway/settings", { body, headers: silent() })),
            onSuccess: () => invalidate(keys.gateway.all, keys.engine.all),
        }),
    };
}

// ------------------------------------------------------------------ users + audit

export function useUsers(enabled = true) {
    return useQuery({
        queryKey: keys.users.list(),
        queryFn: async () => must(await api.GET("/api/v1/users", { params: { query: { limit: 500 } } })),
        enabled,
        staleTime: 15_000,
    });
}

export function useUserSessions(id: number | null) {
    return useQuery({
        queryKey: keys.users.sessions(id ?? 0),
        queryFn: async () =>
            must(
                await api.GET("/api/v1/users/{user_id}/sessions", {
                    params: { path: { user_id: id ?? 0 }, query: { limit: 100 } },
                }),
            ),
        enabled: id !== null,
        staleTime: 5_000,
    });
}

export function useUserMutations() {
    const invalidate = useInvalidate();
    const done = () => invalidate(keys.users.all, keys.auth.all);
    return {
        create: useMutation({
            mutationFn: async (body: S["UserCreate"]) =>
                must(await api.POST("/api/v1/users", { body, headers: silent() })),
            onSuccess: done,
        }),
        update: useMutation({
            mutationFn: async ({ id, body }: { id: number; body: S["UserUpdate"] }) =>
                must(
                    await api.PATCH("/api/v1/users/{user_id}", {
                        params: { path: { user_id: id } },
                        body,
                        headers: silent(),
                    }),
                ),
            onSuccess: done,
        }),
        resetPassword: useMutation({
            mutationFn: async ({ id, password }: { id: number; password: string }) =>
                must(
                    await api.POST("/api/v1/users/{user_id}/reset-password", {
                        params: { path: { user_id: id } },
                        body: { new_password: password },
                        headers: silent(),
                    }),
                ),
            onSuccess: done,
        }),
        remove: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.DELETE("/api/v1/users/{user_id}", {
                        params: { path: { user_id: id } },
                        headers: silent(),
                    }),
                ),
            onSuccess: done,
        }),
        revokeAll: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.DELETE("/api/v1/users/{user_id}/sessions", {
                        params: { path: { user_id: id } },
                    }),
                ),
            onSuccess: done,
        }),
        revokeOne: useMutation({
            mutationFn: async (sessionId: string) =>
                must(
                    await api.DELETE("/api/v1/auth/sessions/{session_id}", {
                        params: { path: { session_id: sessionId } },
                    }),
                ),
            onSuccess: done,
        }),
    };
}

export interface AuditQuery {
    actor?: string;
    action?: string;
    target?: string;
    result?: "success" | "failure" | "denied";
    from?: string;
    to?: string;
    limit: number;
    offset: number;
}

export function useAuditEvents(params: AuditQuery) {
    return useQuery({
        queryKey: keys.audit.events({ ...params }),
        queryFn: async ({ signal }) =>
            must(await api.GET("/api/v1/audit/events", { params: { query: params }, signal })),
        placeholderData: keepPreviousData,
        staleTime: 10_000,
    });
}

// ------------------------------------------------------------------ MAC allowlist (login device binding)

export function useMacAllowlist(enabled = true) {
    return useQuery({
        queryKey: [...keys.users.all, "mac-allowlist"],
        queryFn: async () =>
            must(await api.GET("/api/v1/mac-allowlist", { params: { query: { limit: 500 } } })),
        enabled,
        staleTime: 15_000,
    });
}

export function useMacMutations() {
    const invalidate = useInvalidate();
    return {
        add: useMutation({
            mutationFn: async (body: S["MacEntryCreate"]) =>
                must(await api.POST("/api/v1/mac-allowlist", { body, headers: silent() })),
            onSuccess: () => invalidate(keys.users.all),
        }),
        remove: useMutation({
            mutationFn: async (id: number) =>
                must(
                    await api.DELETE("/api/v1/mac-allowlist/{entry_id}", {
                        params: { path: { entry_id: id } },
                    }),
                ),
            onSuccess: () => invalidate(keys.users.all),
        }),
    };
}
