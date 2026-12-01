/**
 * Typed API client (openapi-fetch over types generated from apps/api/openapi.json).
 *
 * - Same-origin, cookies always sent (`credentials: "include"`).
 * - Unsafe methods carry `X-CSRF-Token` from the `sp_csrf` cookie (double-submit, bound to the session).
 * - Non-2xx responses throw a typed ApiError (network failures throw NetworkError).
 * - 401 (except on the login call itself) clears cached data and sends the user to /login?next=...
 * - Other errors are reported once through `onError` (toasts) unless the call opts out with `silent()`.
 */
import createClient, { type Middleware } from "openapi-fetch";
import { ApiError, NetworkError, toApiError } from "./errors";
import type { paths } from "./schema";

export const CSRF_COOKIE = "sp_csrf";
export const CSRF_HEADER = "X-CSRF-Token";
const SILENT_HEADER = "X-Sentinel-Silent";
const UNSAFE = new Set(["POST", "PUT", "PATCH", "DELETE"]);
/** Calls whose 401 is an answer, not an expired session. */
const NO_REDIRECT_ON_401 = ["/api/v1/auth/login", "/api/v1/auth/change-password"];

export interface ApiHandlers {
    onUnauthorized: () => void;
    onError: (error: ApiError) => void;
}

const handlers: ApiHandlers = { onUnauthorized: () => {}, onError: () => {} };

export function configureApi(next: Partial<ApiHandlers>): void {
    Object.assign(handlers, next);
}

export function readCookie(name: string, source: string = document.cookie): string | null {
    for (const part of source.split(";")) {
        const [rawKey, ...rest] = part.trim().split("=");
        if (rawKey === name) return decodeURIComponent(rest.join("="));
    }
    return null;
}

/** Header bag that suppresses the global error toast for one call (the caller shows the error). */
export function silent(): Record<string, string> {
    return { [SILENT_HEADER]: "1" };
}

export const apiMiddleware: Middleware = {
    onRequest({ request }) {
        if (UNSAFE.has(request.method.toUpperCase())) {
            const token = readCookie(CSRF_COOKIE);
            if (token) request.headers.set(CSRF_HEADER, token);
        }
        return request;
    },
    async onResponse({ request, response }) {
        if (response.ok) return response;
        const quiet = request.headers.get(SILENT_HEADER) === "1";
        const error = await toApiError(response);
        const path = new URL(request.url, "http://local").pathname;
        if (response.status === 401 && !NO_REDIRECT_ON_401.includes(path)) {
            handlers.onUnauthorized();
        } else if (!quiet) {
            handlers.onError(error);
        }
        throw error;
    },
    onError({ error }) {
        if (error instanceof ApiError) throw error;
        throw new NetworkError(error);
    },
};

/** fetch that strips our internal header before it goes on the wire. */
export const apiFetch: typeof fetch = (input, init) => {
    const request = input instanceof Request ? input : new Request(input, init);
    if (request.headers.has(SILENT_HEADER)) {
        const headers = new Headers(request.headers);
        headers.delete(SILENT_HEADER);
        return fetch(new Request(request, { headers }));
    }
    return fetch(request);
};

// Same-origin: in the browser this is the page origin (Vite proxies /api in dev; FastAPI serves both in prod).
const baseUrl = typeof window === "undefined" ? "" : window.location.origin;
export const api = createClient<paths>({ baseUrl, credentials: "include", fetch: apiFetch });
api.use(apiMiddleware);

/** openapi-fetch returns {data, error}; with our middleware errors throw, so data is present. */
export function must<T>(result: { data?: T; error?: unknown; response: Response }): T {
    if (result.data === undefined) {
        if (result.response.status === 204) return undefined as T;
        throw new ApiError(result.response.status, "empty_response", "The API returned no data.");
    }
    return result.data;
}
