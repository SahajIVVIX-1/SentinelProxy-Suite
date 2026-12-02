/**
 * What a proxy_request event may contain (AUDIT #26).
 *  - log_mode host_only (default): no path at all.
 *  - log_mode full_url: the path and query, with the values of sensitive parameters replaced by
 *    REDACTED and the fragment dropped. The API applies the same redaction again on ingest.
 */
export const SENSITIVE_PARAMS: ReadonlySet<string> = new Set([
    "token",
    "access_token",
    "key",
    "apikey",
    "password",
    "pass",
    "code",
    "session",
    "sid",
    "auth",
]);
export const REDACTED = "REDACTED";

export function redactPath(path: string): string {
    const noFragment = path.split("#", 1)[0]!;
    const q = noFragment.indexOf("?");
    if (q < 0) return noFragment;
    const query = noFragment
        .slice(q + 1)
        .split(/([&;])/)
        .map((part) => {
            const eq = part.indexOf("=");
            if (eq < 0) return part;
            const name = part.slice(0, eq);
            return SENSITIVE_PARAMS.has(name.trim().toLowerCase()) ? `${name}=${REDACTED}` : part;
        })
        .join("");
    return `${noFragment.slice(0, q)}?${query}`;
}

/** The `path` field for an event: null in host_only mode, redacted and at most 2048 chars otherwise. */
export function eventPath(path: string | null | undefined, mode: "host_only" | "full_url"): string | null {
    if (mode !== "full_url" || !path) return null;
    return redactPath(path).slice(0, 2048);
}
