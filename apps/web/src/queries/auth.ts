import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, CSRF_COOKIE, must, readCookie, silent } from "@/lib/api/client";
import { ApiError } from "@/lib/api/errors";
import { keys, STALE } from "@/lib/api/keys";
import type { Me } from "@/lib/api/types";
import { sharedLiveSocket } from "@/lib/live-socket";

export function hasSessionHint(): boolean {
    return readCookie(CSRF_COOKIE) !== null;
}

export function useMe() {
    return useQuery({
        queryKey: keys.auth.me(),
        queryFn: async (): Promise<Me> => {
            // No sp_csrf cookie means no session (login sets both, logout clears both): answer
            // locally instead of asking the API, so anonymous page loads log no 401s.
            if (!hasSessionHint()) throw new ApiError(401, "unauthenticated", "Not signed in");
            return must(await api.GET("/api/v1/auth/me"));
        },
        staleTime: STALE.identity,
        retry: false,
    });
}

export function useIsAdmin(): boolean {
    return useMe().data?.user.role === "admin";
}

export function useLogin() {
    const queryClient = useQueryClient();
    return useMutation({
        mutationFn: async (body: { username: string; password: string }) =>
            must(await api.POST("/api/v1/auth/login", { body, headers: silent() })),
        onSuccess: (data) => {
            queryClient.clear();
            queryClient.setQueryData(keys.auth.me(), { user: data.user, session: data.session });
            sharedLiveSocket().reconnect();
        },
    });
}

export function useLogout() {
    const queryClient = useQueryClient();
    return useMutation({
        mutationFn: async () => {
            await api.POST("/api/v1/auth/logout", { headers: silent() }).catch(() => undefined);
        },
        onSettled: () => {
            sharedLiveSocket().reconnect();
            queryClient.clear();
        },
    });
}

export function useSessions() {
    return useQuery({
        queryKey: keys.auth.sessions(),
        queryFn: async () =>
            must(await api.GET("/api/v1/auth/sessions", { params: { query: { limit: 100 } } })),
        staleTime: STALE.identity,
    });
}

export function useRevokeSession() {
    const queryClient = useQueryClient();
    return useMutation({
        mutationFn: async (sessionId: string) =>
            must(
                await api.DELETE("/api/v1/auth/sessions/{session_id}", {
                    params: { path: { session_id: sessionId } },
                }),
            ),
        onSuccess: () => queryClient.invalidateQueries({ queryKey: keys.auth.sessions() }),
    });
}

export function useChangePassword() {
    const queryClient = useQueryClient();
    return useMutation({
        mutationFn: async (body: { current_password: string; new_password: string }) =>
            must(await api.POST("/api/v1/auth/change-password", { body, headers: silent() })),
        onSuccess: () => queryClient.invalidateQueries({ queryKey: keys.auth.all }),
    });
}
