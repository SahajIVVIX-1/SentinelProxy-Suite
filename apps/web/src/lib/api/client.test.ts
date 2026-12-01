import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { server } from "@/test/server";
import { api, apiFetch, configureApi, CSRF_HEADER, must, readCookie, silent } from "./client";
import { ApiError, NetworkError } from "./errors";

const onUnauthorized = vi.fn();
const onError = vi.fn();

beforeEach(() => {
    onUnauthorized.mockReset();
    onError.mockReset();
    configureApi({ onUnauthorized, onError });
});
afterEach(() => configureApi({ onUnauthorized: () => {}, onError: () => {} }));

function envelope(status: number, code: string, message: string, headers?: Record<string, string>) {
    return HttpResponse.json({ error: { code, message, details: null } }, { status, headers });
}

describe("readCookie", () => {
    it("finds a cookie among others and decodes it", () => {
        expect(readCookie("sp_csrf", "a=1; sp_csrf=abc%3D%3D; b=2")).toBe("abc==");
        expect(readCookie("missing", "a=1")).toBeNull();
        expect(readCookie("x", "x=a=b")).toBe("a=b");
    });
});

describe("CSRF", () => {
    it("sends X-CSRF-Token from the sp_csrf cookie on unsafe methods only", async () => {
        document.cookie = "sp_csrf=token-123; path=/";
        const seen: Record<string, string | null> = {};
        server.use(
            http.post("*/api/v1/auth/logout", ({ request }) => {
                seen.post = request.headers.get(CSRF_HEADER);
                return new HttpResponse(null, { status: 204 });
            }),
            http.get("*/api/v1/auth/me", ({ request }) => {
                seen.get = request.headers.get(CSRF_HEADER);
                return HttpResponse.json({ user: {}, session: {} });
            }),
            http.delete("*/api/v1/auth/sessions/:id", ({ request }) => {
                seen.delete = request.headers.get(CSRF_HEADER);
                return new HttpResponse(null, { status: 204 });
            }),
        );
        await api.POST("/api/v1/auth/logout");
        await api.GET("/api/v1/auth/me");
        await api.DELETE("/api/v1/auth/sessions/{session_id}", { params: { path: { session_id: "s1" } } });
        expect(seen).toEqual({ post: "token-123", get: null, delete: "token-123" });
    });

    it("omits the header when there is no cookie", async () => {
        let header: string | null = "unset";
        server.use(
            http.post("*/api/v1/auth/logout", ({ request }) => {
                header = request.headers.get(CSRF_HEADER);
                return new HttpResponse(null, { status: 204 });
            }),
        );
        await api.POST("/api/v1/auth/logout");
        expect(header).toBeNull();
    });
});

describe("errors", () => {
    it("maps the error envelope to a typed ApiError and reports it once", async () => {
        server.use(http.get("*/api/v1/auth/me", () => envelope(403, "forbidden", "Admin role required")));
        const error = await api.GET("/api/v1/auth/me").catch((e: unknown) => e);
        expect(error).toBeInstanceOf(ApiError);
        expect(error).toMatchObject({
            status: 403,
            code: "forbidden",
            message: "Admin role required",
            isClientError: true,
        });
        expect(onError).toHaveBeenCalledTimes(1);
        expect(onUnauthorized).not.toHaveBeenCalled();
    });

    it("on 401 clears the session via onUnauthorized instead of toasting", async () => {
        server.use(
            http.get("*/api/v1/stats/overview", () =>
                envelope(401, "unauthenticated", "Authentication required"),
            ),
        );
        await expect(
            api.GET("/api/v1/stats/overview", { params: { query: { range: "1h" } } }),
        ).rejects.toMatchObject({
            status: 401,
        });
        expect(onUnauthorized).toHaveBeenCalledTimes(1);
        expect(onError).not.toHaveBeenCalled();
    });

    it("does not redirect on a failed login (401 is the answer there)", async () => {
        server.use(
            http.post("*/api/v1/auth/login", () =>
                envelope(401, "invalid_credentials", "Invalid username or password"),
            ),
        );
        const error = await api
            .POST("/api/v1/auth/login", { body: { username: "a", password: "b" }, headers: silent() })
            .catch((e: unknown) => e);
        expect(error).toMatchObject({ code: "invalid_credentials" });
        expect(onUnauthorized).not.toHaveBeenCalled();
        expect(onError).not.toHaveBeenCalled(); // silent()
    });

    it("carries Retry-After on 429", async () => {
        server.use(
            http.post("*/api/v1/auth/login", () =>
                envelope(429, "rate_limited", "Too many attempts", { "Retry-After": "42" }),
            ),
        );
        const error = (await api
            .POST("/api/v1/auth/login", { body: { username: "a", password: "b" }, headers: silent() })
            .catch((e: unknown) => e)) as ApiError;
        expect(error.retryAfter).toBe(42);
    });

    it("handles non-JSON 5xx bodies", async () => {
        server.use(http.get("*/api/v1/auth/me", () => new HttpResponse("boom", { status: 502 })));
        const error = (await api.GET("/api/v1/auth/me").catch((e: unknown) => e)) as ApiError;
        expect(error).toMatchObject({ status: 502, code: "server_error", isClientError: false });
    });

    it("wraps network failures in NetworkError", async () => {
        server.use(http.get("*/api/v1/auth/me", () => HttpResponse.error()));
        await expect(api.GET("/api/v1/auth/me")).rejects.toBeInstanceOf(NetworkError);
    });

    it("never sends the internal silent header over the wire", async () => {
        let leaked: string | null = "unset";
        server.use(
            http.get("*/api/v1/health", ({ request }) => {
                leaked = request.headers.get("X-Sentinel-Silent");
                return HttpResponse.json({ status: "ok" });
            }),
        );
        await apiFetch(new Request(`${location.origin}/api/v1/health`, { headers: silent() }));
        expect(leaked).toBeNull();
    });
});

describe("must", () => {
    it("returns data, tolerates 204 and rejects empty bodies", () => {
        expect(must({ data: 1, response: new Response(null, { status: 200 }) })).toBe(1);
        expect(must({ response: new Response(null, { status: 204 }) })).toBeUndefined();
        expect(() => must({ response: new Response(null, { status: 200 }) })).toThrow(ApiError);
    });
});
