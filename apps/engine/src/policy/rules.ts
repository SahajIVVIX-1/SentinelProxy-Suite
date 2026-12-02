/**
 * Pure rules shared with the API (apps/api/src/sentinel_api/core/domains.py, heuristics.py). Both are
 * checked against shared/test-vectors/rules.json and must agree on every vector.
 */
import { isIP } from "node:net";
import { domainToASCII, domainToUnicode } from "node:url";

export const MAX_DOMAIN_LENGTH = 253;
const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
// IDNA2008 allows letters, marks and digits (plus hyphen); symbols such as emoji are disallowed.
const IDN_LABEL_RE = /^[\p{L}\p{M}\p{N}-]+$/u;
const isAscii = (value: string): boolean => [...value].every((ch) => ch.charCodeAt(0) < 0x80);

export class InvalidDomainError extends Error {
    override name = "InvalidDomainError";
}

/**
 * Canonical ASCII (punycode) lower-case form of a domain, or throw InvalidDomainError.
 * Accepts a leading "*." or "." and a trailing root dot; rejects IPs, single labels and bad labels.
 */
export function normalizeDomain(raw: string): string {
    let value = raw.trim().toLowerCase();
    if (value.startsWith("*.")) value = value.slice(2);
    else if (value.startsWith(".")) value = value.slice(1);
    if (value.endsWith(".")) value = value.slice(0, -1);
    if (!value) throw new InvalidDomainError("empty domain");
    if (/\s/u.test(value) || /[/:@]/.test(value)) {
        throw new InvalidDomainError("domain must be a bare host name (no scheme, path, port or spaces)");
    }
    if (isIP(value) !== 0) throw new InvalidDomainError("IP addresses are not domains");

    if (!isAscii(value)) {
        const ascii = domainToASCII(value);
        if (!ascii) throw new InvalidDomainError("invalid internationalized domain");
        for (const label of domainToUnicode(ascii).split(".")) {
            if (label && !isAscii(label) && !IDN_LABEL_RE.test(label)) {
                throw new InvalidDomainError("invalid internationalized domain");
            }
        }
        value = ascii;
    }

    if (value.length > MAX_DOMAIN_LENGTH)
        throw new InvalidDomainError(`domain longer than ${MAX_DOMAIN_LENGTH}`);
    const labels = value.split(".");
    if (labels.length < 2) throw new InvalidDomainError("domain needs at least two labels");
    for (const label of labels) {
        if (!LABEL_RE.test(label)) throw new InvalidDomainError(`invalid label ${JSON.stringify(label)}`);
    }
    if (/^\d+$/.test(labels.at(-1)!)) throw new InvalidDomainError("top-level domain cannot be numeric");
    return value;
}

export function tryNormalize(raw: string): string | null {
    try {
        return normalizeDomain(raw);
    } catch {
        return null;
    }
}

/** How a DNS query name is prepared for matching: lower-case, one trailing dot removed. Never throws. */
export function normalizeQname(raw: string): string {
    const value = raw.toLowerCase();
    return value.endsWith(".") ? value.slice(0, -1) : value;
}

/** host and its parents down to two labels: a.b.example.com → [a.b.example.com, b.example.com, example.com]. */
export function candidateParents(host: string): string[] {
    const labels = host.split(".");
    const out: string[] = [];
    for (let i = 0; i < labels.length - 1; i++) out.push(labels.slice(i).join("."));
    return out;
}

/** True if blocklist entry `entry` covers `host` (the same domain or a subdomain of it). */
export function covers(entry: string, host: string): boolean {
    return host === entry || host.endsWith(`.${entry}`);
}

/** Domain tokens: labels, further split on '-' (empty parts dropped). */
export function domainTokens(domain: string): Set<string> {
    const tokens = new Set<string>();
    for (const label of stripDots(domain.toLowerCase()).split(".")) {
        for (const part of label.split("-")) if (part) tokens.add(part);
    }
    return tokens;
}

/** The first keyword equal to a whole token of the domain (never a substring: AUDIT #42). */
export function matchTrackerKeyword(domain: string, keywords: Iterable<string>): string | null {
    const tokens = domainTokens(domain);
    for (const keyword of keywords) {
        const k = keyword.trim().toLowerCase();
        if (k && tokens.has(k)) return k;
    }
    return null;
}

export function normalizeTld(tld: string): string {
    return tld.trim().toLowerCase().replace(/^\.+/, "");
}

/** The matching TLD (without dot) if the domain's last label is in `tlds`. */
export function matchSuspiciousTld(domain: string, tlds: Iterable<string>): string | null {
    const last = stripDots(domain.toLowerCase()).split(".").at(-1) ?? "";
    for (const tld of tlds) {
        const t = normalizeTld(tld);
        if (t === last) return t;
    }
    return null;
}

function stripDots(value: string): string {
    return value.replace(/^\.+|\.+$/g, "");
}

/**
 * NXDOMAIN burst detection (same rule as the API's NxBurstWindow): a sliding window of answer times per
 * name; at most `maxNames` names, least recently seen forgotten first.
 */
export class NxBurstWindow {
    private readonly times = new Map<string, number[]>();

    constructor(private readonly maxNames = 50_000) {}

    get size(): number {
        return this.times.size;
    }

    /** Record one NXDOMAIN; return the count inside [ts - window, ts] when it reaches threshold, else null. */
    hit(name: string, tsMs: number, windowMs: number, threshold: number): number | null {
        let times = this.times.get(name);
        if (times === undefined) {
            times = [];
            this.times.set(name, times);
            if (this.times.size > this.maxNames) this.times.delete(this.times.keys().next().value!);
        } else {
            this.times.delete(name);
            this.times.set(name, times);
        }
        times.push(tsMs);
        const cutoff = tsMs - windowMs;
        while (times.length && times[0]! < cutoff) times.shift();
        return times.length >= threshold ? times.length : null;
    }
}
