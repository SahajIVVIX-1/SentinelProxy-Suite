/** Log filters in the URL use a relative time window (`since`); the API wants an absolute `from`. */

export const PAGE_SIZE = 50;

const SINCE_MS: Record<string, number> = {
    "15m": 15 * 60_000,
    "1h": 3_600_000,
    "24h": 86_400_000,
    "7d": 7 * 86_400_000,
    "30d": 30 * 86_400_000,
};

export const SINCE_OPTIONS: { value: string; label: string }[] = [
    { value: "15m", label: "Last 15 minutes" },
    { value: "1h", label: "Last hour" },
    { value: "24h", label: "Last 24 hours" },
    { value: "7d", label: "Last 7 days" },
    { value: "30d", label: "Last 30 days" },
];

export function sinceToFrom(since: string | undefined, now: number = Date.now()): string | undefined {
    const ms = since ? SINCE_MS[since] : undefined;
    return ms ? new Date(now - ms).toISOString() : undefined;
}

/**
 * API query for /logs/*: drops empty values and resolves `since` at fetch time, so the query key
 * stays stable (it holds `since`, not a timestamp) while each fetch uses a fresh window.
 */
export function toApiQuery(
    values: Record<string, string | number | undefined>,
    now: number = Date.now(),
): Record<string, string | number> {
    const { since, ...rest } = values;
    const out: Record<string, string | number> = {};
    for (const [key, value] of Object.entries(rest)) {
        if (value !== undefined && value !== "") out[key] = value;
    }
    const from = sinceToFrom(typeof since === "string" ? since : undefined, now);
    if (from) out.from = from;
    if (out.limit === undefined) out.limit = PAGE_SIZE;
    return out;
}
