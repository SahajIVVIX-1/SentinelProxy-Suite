/** Shared rule vectors: the API's pytest suite checks the same file; both must agree on every vector. */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DomainMatcher } from "../src/blocklist/matcher.js";
import {
    matchSuspiciousTld,
    matchTrackerKeyword,
    normalizeQname,
    NxBurstWindow,
    tryNormalize,
} from "../src/policy/rules.js";
import { isAllowed, type WeeklySchedule } from "../src/policy/schedule.js";

interface Vectors {
    normalize: Array<{ input: string; expected: string | null }>;
    tracker: Array<{ domain: string; keywords: string[]; expected: string | null }>;
    tld: Array<{ domain: string; tlds: string[]; expected: string | null }>;
    blocklist: Array<{ entries: string[]; cases: Array<{ domain: string; expected: string | null }> }>;
    schedule: Array<{
        name: string;
        schedule: WeeklySchedule;
        timezone: string;
        at: string;
        expected: boolean;
    }>;
    nx_burst: Array<{
        name: string;
        window_minutes: number;
        threshold: number;
        max_names: number;
        hits: Array<{ name: string; ts: string }>;
        expected: Array<number | null>;
    }>;
}

const V = JSON.parse(
    readFileSync(new URL("../../../shared/test-vectors/rules.json", import.meta.url), "utf8"),
) as Vectors;

describe("shared rule vectors", () => {
    it("has at least 150 vectors", () => {
        const total =
            V.normalize.length +
            V.tracker.length +
            V.tld.length +
            V.blocklist.reduce((n, g) => n + g.cases.length, 0) +
            V.schedule.length +
            V.nx_burst.reduce((n, b) => n + b.hits.length, 0);
        expect(total).toBeGreaterThanOrEqual(150);
    });

    it.each(V.normalize.map((v) => [JSON.stringify(v.input).slice(0, 40), v] as const))(
        "normalize %s",
        (_n, v) => {
            expect(tryNormalize(v.input)).toBe(v.expected);
        },
    );

    it.each(V.tracker.map((v) => [v.domain, v] as const))("tracker %s", (_n, v) => {
        expect(matchTrackerKeyword(v.domain, v.keywords)).toBe(v.expected);
    });

    it.each(V.tld.map((v) => [v.domain, v] as const))("tld %s", (_n, v) => {
        expect(matchSuspiciousTld(v.domain, v.tlds)).toBe(v.expected);
    });

    const blockCases = V.blocklist.flatMap((g) => {
        const m = DomainMatcher.fromDomains(g.entries);
        return g.cases.map((c) => [c.domain, m, c] as const);
    });
    it.each(blockCases)("blocklist %s", (_n, matcher, c) => {
        expect(matcher.match(normalizeQname(c.domain))).toBe(c.expected);
    });

    it.each(V.schedule.map((v) => [v.name, v] as const))("schedule %s", (_n, v) => {
        expect(isAllowed(v.schedule, v.timezone, Date.parse(v.at))).toBe(v.expected);
    });

    it.each(V.nx_burst.map((v) => [v.name, v] as const))("nx burst: %s", (_n, v) => {
        const w = new NxBurstWindow(v.max_names);
        const got = v.hits.map((h) =>
            w.hit(h.name, Date.parse(h.ts), v.window_minutes * 60_000, v.threshold),
        );
        expect(got).toEqual(v.expected);
    });
});
