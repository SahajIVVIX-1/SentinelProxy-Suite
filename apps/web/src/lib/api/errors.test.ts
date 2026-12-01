import { describe, expect, it } from "vitest";
import { ApiError, errorMessage, formatWait, NetworkError, parseRetryAfter, toApiError } from "./errors";

describe("parseRetryAfter", () => {
    it("parses seconds and HTTP dates", () => {
        expect(parseRetryAfter(null)).toBeNull();
        expect(parseRetryAfter("30")).toBe(30);
        expect(parseRetryAfter("1.2")).toBe(2);
        expect(parseRetryAfter("nonsense")).toBeNull();
        const inFuture = new Date(Date.now() + 10_000).toUTCString();
        expect(parseRetryAfter(inFuture)).toBeGreaterThanOrEqual(8);
    });
});

describe("toApiError", () => {
    it("uses fallback codes for bodies without an envelope", async () => {
        expect(await toApiError(new Response("x", { status: 404 }))).toMatchObject({ code: "not_found" });
        expect(await toApiError(new Response("{}", { status: 418 }))).toMatchObject({ code: "http_error" });
        const env = await toApiError(
            Response.json({ error: { code: "c", message: "m", details: [1] } }, { status: 409 }),
        );
        expect(env).toMatchObject({ code: "c", message: "m", details: [1] });
    });
});

describe("errorMessage", () => {
    it("describes every kind of error", () => {
        expect(errorMessage(new ApiError(429, "rate_limited", "x", null, 75))).toBe(
            "Too many attempts. Try again in 2 minutes.",
        );
        expect(
            errorMessage(
                new ApiError(422, "validation_error", "Invalid", [
                    { loc: ["query", "range"], msg: "bad value" },
                ]),
            ),
        ).toBe("range: bad value");
        expect(errorMessage(new ApiError(422, "validation_error", "Invalid", []))).toBe("Invalid");
        expect(errorMessage(new ApiError(422, "validation_error", "Invalid", [{ msg: "m" }]))).toBe("m");
        expect(errorMessage(new NetworkError())).toMatch(/Cannot reach/);
        expect(errorMessage(new Error("plain"))).toBe("plain");
        expect(errorMessage("weird")).toBe("Something went wrong.");
    });

    it("formats waits", () => {
        expect(formatWait(1)).toBe("1 second");
        expect(formatWait(59)).toBe("59 seconds");
        expect(formatWait(60)).toBe("1 minute");
    });
});
