/**
 * SafeSearch at the proxy, wherever the request is visible: plain HTTP, and HTTPS when it is
 * intercepted (AUDIT #27). DNS rewrites (CNAME to the safe endpoints) still apply as well.
 *  - Google:     safe=active on /search, /images, /webhp
 *  - Bing:       adlt=strict on /search, /images/search, /videos/search
 *  - DuckDuckGo: kp=1 on searches (a q= parameter)
 *  - YouTube:    the YouTube-Restrict: Strict request header
 * A GET is redirected to the safe URL (the browser shows it); other methods are rewritten in place.
 */
export interface SafeSearchAction {
    /** Absolute URL to redirect to (GET/HEAD). */
    redirect?: string;
    /** Rewritten path+query to send upstream instead (other methods). */
    path?: string;
    /** Extra request headers to send upstream. */
    headers?: Record<string, string>;
    engine: "google" | "bing" | "duckduckgo" | "youtube";
}

const GOOGLE = /^(www\.)?google\.(com|[a-z]{2,3}|co\.[a-z]{2}|com\.[a-z]{2})$/;
const BING = /^(www\.)?bing\.com$/;
const DDG = /^(www\.|html\.|lite\.)?duckduckgo\.com$/;
const YOUTUBE = new Set([
    "youtube.com",
    "www.youtube.com",
    "m.youtube.com",
    "music.youtube.com",
    "youtubei.googleapis.com",
    "youtube.googleapis.com",
    "www.youtube-nocookie.com",
]);

function withParam(pathAndQuery: string, name: string, value: string): string | null {
    const url = new URL(pathAndQuery, "http://x");
    if (url.searchParams.get(name) === value) return null; // already safe
    url.searchParams.set(name, value);
    return url.pathname + url.search;
}

/** What to do for this request, or null when nothing applies. */
export function safeSearchFor(
    host: string,
    pathAndQuery: string,
    method: string,
    origin: string,
): SafeSearchAction | null {
    const h = host.toLowerCase();
    if (YOUTUBE.has(h)) return { engine: "youtube", headers: { "YouTube-Restrict": "Strict" } };

    let engine: SafeSearchAction["engine"] | null = null;
    let fixed: string | null = null;
    const path = pathAndQuery.split("?", 1)[0]!;
    if (GOOGLE.test(h) && /^\/(search|images|webhp)\b/.test(path)) {
        engine = "google";
        fixed = withParam(pathAndQuery, "safe", "active");
    } else if (BING.test(h) && /^\/(search|images\/search|videos\/search)\b/.test(path)) {
        engine = "bing";
        fixed = withParam(pathAndQuery, "adlt", "strict");
    } else if (DDG.test(h) && new URL(pathAndQuery, "http://x").searchParams.has("q")) {
        engine = "duckduckgo";
        fixed = withParam(pathAndQuery, "kp", "1");
    }
    if (!engine || !fixed) return null;
    const m = method.toUpperCase();
    return m === "GET" || m === "HEAD" ? { engine, redirect: origin + fixed } : { engine, path: fixed };
}
