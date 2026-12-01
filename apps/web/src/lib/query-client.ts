import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "./api/errors";

/** Retry only transient failures (network, 5xx), never 4xx: those will not fix themselves. */
export function shouldRetry(failureCount: number, error: unknown): boolean {
    if (error instanceof ApiError && error.isClientError) return false;
    return failureCount < 2;
}

export function createQueryClient(): QueryClient {
    return new QueryClient({
        defaultOptions: {
            queries: {
                retry: shouldRetry,
                staleTime: 15_000,
                refetchOnWindowFocus: true,
            },
            mutations: { retry: false },
        },
    });
}
