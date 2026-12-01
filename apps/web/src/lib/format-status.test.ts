import { describe, expect, it } from "vitest";
import { ApiError } from "./api/errors";
import { keys } from "./api/keys";
import {
    formatBucket,
    formatBytes,
    formatDateTime,
    formatDuration,
    formatMs,
    formatNumber,
    formatPercent,
    formatRelative,
    formatTime,
    toDate,
} from "./format";
import { shouldRetry } from "./query-client";
import { actionTone, engineHealth, httpStatusTone, levelTone } from "./status";
import { cn } from "./utils";

describe("format", () => {
    it("numbers, percents, ms, bytes", () => {
        expect(formatNumber(null)).toBe("—");
        expect(formatNumber(1234)).toBe("1,234");
        expect(formatNumber(25_000)).toBe("25K");
        expect(formatPercent(12.345)).toBe("12.3%");
        expect(formatPercent(undefined)).toBe("—");
        expect(formatMs(null)).toBe("—");
        expect(formatMs(4.25)).toBe("4.3 ms");
        expect(formatMs(42.6)).toBe("43 ms");
        expect(formatMs(1500)).toBe("1.50 s");
        expect(formatBytes(512)).toBe("512 B");
        expect(formatBytes(2048)).toBe("2.0 KB");
        expect(formatBytes(undefined)).toBe("—");
    });

    it("dates treat naive API timestamps as UTC", () => {
        expect(toDate("2026-12-01T10:00:00")?.toISOString()).toBe("2026-12-01T10:00:00.000Z");
        expect(toDate("2026-12-01T10:00:00+02:00")?.toISOString()).toBe("2026-12-01T08:00:00.000Z");
        expect(toDate("garbage")).toBeNull();
        expect(toDate(null)).toBeNull();
        expect(formatTime(null)).toBe("—");
        expect(formatTime(new Date(2026, 11, 1, 14, 3, 27))).toBe("14:03:27");
        expect(formatDateTime(new Date(2026, 11, 1, 14, 3, 27))).toBe("2026-12-01 14:03:27");
    });

    it("relative times and durations", () => {
        expect(formatRelative(null)).toBe("never");
        expect(formatRelative(new Date())).toBe("just now");
        expect(formatRelative(new Date(Date.now() - 5 * 60_000))).toBe("5 minutes ago");
        expect(formatDuration(null)).toBe("—");
        expect(formatDuration(42)).toBe("42s");
        expect(formatDuration(125)).toBe("2m");
        expect(formatDuration(3 * 3600 + 120)).toBe("3h 2m");
        expect(formatDuration(2 * 86400 + 3600)).toBe("2d 1h");
    });

    it("bucket labels depend on bucket size", () => {
        const iso = new Date(2026, 11, 1, 9, 5).toISOString();
        expect(formatBucket(iso, 300)).toBe("09:05");
        expect(formatBucket(iso, 6 * 3600)).toBe("Dec 1 09:05");
        expect(formatBucket(iso, 86400)).toBe("Dec 1");
        expect(formatBucket("bad", 300)).toBe("");
    });
});

describe("status", () => {
    it("maps actions, levels and HTTP status to tones", () => {
        expect(actionTone("BLOCKED")).toBe("blocked");
        expect(actionTone("allowed")).toBe("allowed");
        expect(actionTone("rewritten")).toBe("rewritten");
        expect(actionTone("error")).toBe("error");
        expect(actionTone(null)).toBe("neutral");
        expect(levelTone("error")).toBe("error");
        expect(levelTone("warn")).toBe("warn");
        expect(levelTone("info")).toBe("info");
        expect(httpStatusTone(503)).toBe("error");
        expect(httpStatusTone(404)).toBe("warn");
        expect(httpStatusTone(200)).toBe("allowed");
        expect(httpStatusTone(null)).toBe("neutral");
    });

    it("derives engine health", () => {
        expect(engineHealth(undefined)).toBe("unknown");
        expect(engineHealth({ online: false, drift: [] })).toBe("offline");
        expect(engineHealth({ online: true, drift: [{}] })).toBe("drift");
        expect(engineHealth({ online: true, drift: [] })).toBe("online");
    });
});

describe("query client + keys + cn", () => {
    it("never retries 4xx, retries transient failures twice", () => {
        expect(shouldRetry(0, new ApiError(404, "not_found", "x"))).toBe(false);
        expect(shouldRetry(0, new ApiError(503, "server_error", "x"))).toBe(true);
        expect(shouldRetry(2, new Error("network"))).toBe(false);
    });

    it("builds hierarchical keys", () => {
        expect(keys.stats.overview("24h")).toEqual(["stats", "overview", "24h"]);
        expect(keys.logs.list("dns", { domain: "a" }).slice(0, 2)).toEqual([...keys.logs.all, "dns"]);
        expect(keys.stats.client("1.2.3.4", "1h")[0]).toBe(keys.stats.all[0]);
        expect(keys.auth.me()).toEqual(["auth", "me"]);
        expect(keys.engine.status()).toEqual(["engine", "status"]);
        expect(keys.adaptive.pendingCount()[0]).toBe("adaptive");
        expect(keys.policies.assignments()[0]).toBe("policies");
        expect(keys.auth.sessions()[1]).toBe("sessions");
        expect(keys.stats.clients("7d")).toEqual(["stats", "clients", "7d"]);
    });

    it("merges tailwind classes", () => {
        const hidden = Math.random() > 2;
        expect(cn("px-2", hidden && "hidden", "px-4")).toBe("px-4");
    });
});
