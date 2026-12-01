/**
 * Parse pasted blocklist text into domains, client-side, so the user sees a preview before submitting.
 * Accepts (one per line):
 *   example.com · *.example.com · 0.0.0.0 example.com · 127.0.0.1 a.com b.com (hosts) ·
 *   ||example.com^ (adblock) · https://example.com/path (URLs)
 * Ignores blank lines and comments (#, !, //, [Adblock ...]). The API re-validates everything.
 */

export interface InvalidLine {
    line: number;
    text: string;
    reason: string;
}

export interface ParsedDomains {
    domains: string[];
    invalid: InvalidLine[];
    duplicates: number;
    ignored: number;
}

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const HOSTS_IP = /^(0\.0\.0\.0|127\.0\.0\.1|::1?|::|255\.255\.255\.255)$/;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const LOCAL_NAMES = new Set([
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
]);

/** Normalise one candidate to an ASCII (punycode) lower-case domain, or explain why not. */
export function normalizeDomain(raw: string): { domain: string } | { error: string } {
    let value = raw.trim().toLowerCase();
    if (!value) return { error: "empty" };
    if (value.startsWith("*.")) value = value.slice(2);
    value = value.replace(/\.$/, "");
    if (value.length > 253) return { error: "longer than 253 characters" };
    if (IPV4.test(value) || value.includes(":")) return { error: "IP addresses cannot be blocklisted" };
    if (/[\s/@?#]/.test(value)) return { error: "contains spaces or URL characters" };
    let ascii = value;
    if ([...value].some((ch) => ch.charCodeAt(0) > 127)) {
        try {
            ascii = new URL(`http://${value}`).hostname;
        } catch {
            return { error: "not a valid internationalised name" };
        }
    }
    const labels = ascii.split(".");
    if (labels.length < 2) return { error: "needs at least two labels (example.com)" };
    if (!labels.every((l) => LABEL.test(l))) return { error: "invalid characters or empty label" };
    if (/^\d+$/.test(labels.at(-1) ?? "")) return { error: "top-level domain cannot be numeric" };
    if (LOCAL_NAMES.has(ascii)) return { error: "local name" };
    return { domain: ascii };
}

function candidatesFromLine(line: string): string[] | null {
    const trimmed = line.trim();
    if (!trimmed || /^(#|!|\/\/|\[)/.test(trimmed)) return null;
    const noComment = trimmed.replace(/\s+#.*$/, "").trim();
    // Adblock network rule: ||example.com^ (options after ^ / $ are ignored)
    const adblock = /^\|\|([^$^/|]+)[$^/|]?/.exec(noComment);
    if (adblock) return [adblock[1] ?? ""];
    if (noComment.startsWith("@@")) return null; // allow rules are not blocklist entries
    // URL
    if (/^https?:\/\//i.test(noComment)) {
        try {
            return [new URL(noComment).hostname];
        } catch {
            return [noComment];
        }
    }
    const parts = noComment.split(/\s+/);
    // hosts file: "<ip> name [name...]"
    if (parts.length > 1 && (HOSTS_IP.test(parts[0] ?? "") || IPV4.test(parts[0] ?? "")))
        return parts.slice(1);
    if (parts.length === 1 && HOSTS_IP.test(parts[0] ?? "")) return null;
    // Anything else with spaces is one (invalid) entry, reported once for the whole line.
    return parts.length > 1 ? [noComment] : parts;
}

export function parseBulkDomains(text: string, maxDomains = 10_000): ParsedDomains {
    const seen = new Set<string>();
    const domains: string[] = [];
    const invalid: InvalidLine[] = [];
    let duplicates = 0;
    let ignored = 0;
    text.split(/\r?\n/).forEach((line, index) => {
        const candidates = candidatesFromLine(line);
        if (candidates === null) {
            if (line.trim()) ignored += 1;
            return;
        }
        for (const candidate of candidates) {
            const result = normalizeDomain(candidate);
            if ("error" in result) {
                if (LOCAL_NAMES.has(candidate.toLowerCase())) {
                    ignored += 1;
                    continue;
                }
                invalid.push({ line: index + 1, text: candidate || line.trim(), reason: result.error });
            } else if (seen.has(result.domain)) {
                duplicates += 1;
            } else if (domains.length >= maxDomains) {
                invalid.push({
                    line: index + 1,
                    text: candidate,
                    reason: `more than ${maxDomains} domains in one paste`,
                });
            } else {
                seen.add(result.domain);
                domains.push(result.domain);
            }
        }
    });
    return { domains, invalid, duplicates, ignored };
}
