import { describe, expect, it, vi } from "vitest";
import { ApiError } from "./api/errors";
import { keys, keysForConfigAction } from "./api/keys";
import { normalizeDomain, parseBulkDomains } from "./domain-parse";
import { applyApiErrors } from "./form-errors";
import {
    DAYS,
    describeSchedule,
    emptyGrid,
    fromMinutes,
    gridToSchedule,
    normalizeSchedule,
    paintRect,
    scheduleToGrid,
    slotLabel,
    toMinutes,
    validateSchedule,
} from "./schedule";

describe("parseBulkDomains", () => {
    it("accepts domains, hosts lines, adblock rules and URLs; ignores comments", () => {
        const text = [
            "# a comment",
            "! adblock header",
            "[Adblock Plus 2.0]",
            "ads.example.com",
            "*.tracker.example",
            "0.0.0.0 pixel.example other.example",
            "127.0.0.1 localhost",
            "||doubleclick.example^$third-party",
            "@@||allowed.example^",
            "https://Shop.Example.com/path?q=1",
            "bücher.example",
            "ADS.example.com.",
            "",
        ].join("\n");
        const r = parseBulkDomains(text);
        expect(r.domains).toEqual([
            "ads.example.com",
            "tracker.example",
            "pixel.example",
            "other.example",
            "doubleclick.example",
            "shop.example.com",
            "xn--bcher-kva.example",
        ]);
        expect(r.duplicates).toBe(1);
        expect(r.invalid).toEqual([]);
        expect(r.ignored).toBeGreaterThanOrEqual(4);
    });

    it("reports invalid lines with line numbers and reasons", () => {
        const r = parseBulkDomains(
            "good.example\nnot a domain at all!\n192.168.1.1\nsingle\n-bad-.example\n1.2.3.example.123",
        );
        expect(r.domains).toEqual(["good.example"]);
        expect(r.invalid.map((i) => i.line)).toEqual([2, 3, 4, 5, 6]);
        expect(r.invalid[0]?.reason).toMatch(/spaces/);
        expect(r.invalid.find((i) => i.line === 3)?.reason).toMatch(/IP addresses/);
        expect(r.invalid.find((i) => i.line === 4)?.reason).toMatch(/two labels/);
        expect(r.invalid.find((i) => i.line === 6)?.reason).toMatch(/numeric/);
    });

    it("caps the number of domains", () => {
        const r = parseBulkDomains("a.example\nb.example\nc.example", 2);
        expect(r.domains).toHaveLength(2);
        expect(r.invalid[0]?.reason).toMatch(/more than 2/);
    });

    it("normalizeDomain edge cases", () => {
        expect(normalizeDomain("")).toEqual({ error: "empty" });
        expect(normalizeDomain("a".repeat(250) + ".com")).toMatchObject({
            error: expect.stringMatching(/253/),
        });
        expect(normalizeDomain("::1")).toMatchObject({ error: expect.stringMatching(/IP/) });
        expect(normalizeDomain("localhost.localdomain")).toEqual({ error: "local name" });
        expect(normalizeDomain("a b.example")).toMatchObject({ error: expect.stringMatching(/spaces/) });
    });
});

describe("schedule", () => {
    it("converts between times, slots and minutes", () => {
        expect(toMinutes("08:30")).toBe(510);
        expect(fromMinutes(1440)).toBe("24:00");
        expect(slotLabel(17)).toBe("08:30");
    });

    it("round-trips schedules through the grid", () => {
        const schedule = {
            mon: [
                { start: "08:00", end: "12:00" },
                { start: "13:00", end: "24:00" },
            ],
            sat: [{ start: "00:00", end: "00:30" }],
        };
        expect(gridToSchedule(scheduleToGrid(schedule))).toEqual(schedule);
        expect(gridToSchedule(emptyGrid())).toEqual({});
    });

    it("paints rectangles in either drag direction", () => {
        const painted = paintRect(emptyGrid(), [2, 20], [0, 16], true); // Wed 10:00 → Mon 08:00
        expect(gridToSchedule(painted)).toEqual({
            mon: [{ start: "08:00", end: "10:30" }],
            tue: [{ start: "08:00", end: "10:30" }],
            wed: [{ start: "08:00", end: "10:30" }],
        });
        expect(gridToSchedule(paintRect(painted, [1, 0], [1, 47], false))).not.toHaveProperty("tue");
    });

    it("validates format, order and overlaps like the API", () => {
        expect(
            validateSchedule({
                mon: [
                    { start: "08:00", end: "09:00" },
                    { start: "09:00", end: "10:00" },
                ],
            }),
        ).toEqual([]);
        const problems = validateSchedule({
            mon: [
                { start: "08:00", end: "12:00" },
                { start: "11:00", end: "13:00" },
            ],
            tue: [{ start: "22:00", end: "02:00" }],
            wed: [
                { start: "24:00", end: "24:00" },
                { start: "8am", end: "09:00" },
                { start: "08:00", end: "25:00" },
            ],
        });
        expect(problems.map((p) => [p.day, p.index])).toEqual([
            ["mon", 1],
            ["tue", 0],
            ["wed", 0],
            ["wed", 1],
            ["wed", 2],
        ]);
        expect(problems[0]?.message).toMatch(/overlaps 08:00–12:00/);
        expect(problems[1]?.message).toMatch(/midnight/);
    });

    it("normalizes and describes", () => {
        const s = normalizeSchedule({
            fri: [
                { start: "18:00", end: "20:00" },
                { start: "08:00", end: "10:00" },
            ],
            sun: [],
        });
        expect(s).toEqual({
            fri: [
                { start: "08:00", end: "10:00" },
                { start: "18:00", end: "20:00" },
            ],
        });
        expect(describeSchedule({})).toBe("Always allowed");
        expect(describeSchedule(s)).toBe("1 day, 4 h/week allowed");
        expect(DAYS).toHaveLength(7);
    });
});

describe("applyApiErrors", () => {
    const validation = (details: unknown[]) =>
        new ApiError(422, "validation_error", "Request validation failed", details);

    it("maps 422 details onto fields (with renames and nested paths)", () => {
        const setError = vi.fn();
        applyApiErrors(
            validation([
                { loc: ["body", "listen_port"], msg: "Input should be less than or equal to 65535" },
                { loc: ["body", "schedule", "mon", 0], msg: "Value error, windows overlap" },
                { loc: ["body", "refresh_interval_hours"], msg: "too big" },
                { loc: ["body", "mystery"], msg: "nope" },
            ]),
            setError,
            ["listen_port", "schedule", "refresh"],
            { refresh_interval_hours: "refresh" },
        );
        expect(setError.mock.calls).toEqual([
            ["listen_port", { type: "server", message: "Input should be less than or equal to 65535" }],
            ["schedule", { type: "server", message: "windows overlap" }],
            ["refresh", { type: "server", message: "too big" }],
            ["root", { type: "server", message: "mystery: nope" }],
        ]);
    });

    it("puts non-422 errors on root and ignores non-API errors", () => {
        const setError = vi.fn();
        expect(applyApiErrors(new ApiError(409, "conflict", "Name taken"), setError, ["name"])).toBe(true);
        expect(setError).toHaveBeenCalledWith("root", { type: "server", message: "Name taken" });
        expect(applyApiErrors(new Error("x"), vi.fn(), [])).toBe(false);
        const plain = vi.fn();
        applyApiErrors(validation([{ msg: "whole body wrong" }]), plain, ["a"]);
        expect(plain).toHaveBeenCalledWith("root", { type: "server", message: "whole body wrong" });
    });
});

describe("keysForConfigAction", () => {
    it("maps audit actions to the queries they affect", () => {
        expect(keysForConfigAction("config.dns.upstream.reorder")).toEqual([keys.dns.all]);
        expect(keysForConfigAction("config.blocklist.entries.add")).toEqual([
            keys.blocklists.all,
            keys.jobs.all,
        ]);
        expect(keysForConfigAction("config.policy.profile.update")).toEqual([keys.policies.all]);
        expect(keysForConfigAction("config.proxy.update")).toEqual([keys.proxy.all]);
        expect(keysForConfigAction("config.system.update")).toEqual([keys.system.all]);
        expect(keysForConfigAction("config.safesearch.rewrite.create")).toEqual([keys.safesearch.all]);
        expect(keysForConfigAction("config.adaptive.accept")).toEqual([
            keys.adaptive.all,
            keys.blocklists.all,
        ]);
        expect(keysForConfigAction(null).length).toBeGreaterThan(5);
    });
});

describe("client access CIDRs", () => {
    it("accepts IPv4/IPv6 prefixes and explains bad input", async () => {
        const { cidrProblem } = await import("@/components/app/client-access");
        expect(cidrProblem("192.168.1.0/24")).toBeNull();
        expect(cidrProblem("fc00::/7")).toBeNull();
        expect(cidrProblem("10.0.0.0/33")).toMatch(/0–32/);
        expect(cidrProblem("fd00::/129")).toMatch(/0–128/);
        expect(cidrProblem("10.0.0.0")).toMatch(/address\/prefix/);
        expect(cidrProblem("example.com/8")).toMatch(/Not an IP/);
    });
});
