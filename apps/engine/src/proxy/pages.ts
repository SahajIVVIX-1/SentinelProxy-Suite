/**
 * Block and error pages served by the proxy and the gateway. Self-contained: inline CSS, no scripts,
 * fonts or images, so nothing is loaded from anywhere. Every value is HTML-escaped.
 */
import type { ServerResponse } from "node:http";

export type PageKind = "blocked" | "refused" | "error";

export interface PageInfo {
    kind: PageKind;
    title: string;
    /** One sentence for the person in front of the browser. */
    message: string;
    host?: string | null;
    reason?: string | null;
    rule?: string | null;
    profile?: string | null;
    client?: string | null;
    detail?: string | null;
    /** https://<dashboard hostname>/ */
    dashboardUrl?: string | null;
}

const ESCAPES: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
};

export function escapeHtml(value: unknown): string {
    return String(value ?? "").replace(/[&<>"']/g, (c) => ESCAPES[c]!);
}

const REASON_TEXT: Record<string, string> = {
    blocklist: "The site is on a blocklist",
    schedule: "Outside the allowed hours for this device",
    profile_domain: "Blocked by this device's profile",
    tracker: "Looks like a tracker",
    suspicious_tld: "Suspicious domain ending",
    access: "This device is not allowed to use SentinelProxy",
    safesearch: "SafeSearch",
};

export const reasonText = (reason: string | null | undefined): string | null =>
    reason ? (REASON_TEXT[reason] ?? reason) : null;

const ACCENT: Record<PageKind, string> = { blocked: "#b42318", refused: "#b54708", error: "#475467" };

export function renderPage(info: PageInfo): string {
    const rows: Array<[string, string | null | undefined]> = [
        ["Site", info.host],
        ["Reason", reasonText(info.reason)],
        ["Rule", info.rule],
        ["Profile", info.profile],
        ["This device", info.client],
        ["Details", info.detail],
    ];
    const table = rows
        .filter(([, v]) => v)
        .map(([k, v]) => `<tr><th scope="row">${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`)
        .join("");
    const link =
        info.dashboardUrl && /^https?:\/\//i.test(info.dashboardUrl)
            ? `<p><a href="${escapeHtml(info.dashboardUrl)}">Open the SentinelProxy console</a></p>`
            : "";
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${escapeHtml(info.title)} · SentinelProxy</title>
<style>
:root{color-scheme:light dark;--fg:#101828;--muted:#475467;--bg:#f9fafb;--card:#fff;--line:#eaecf0;--accent:${ACCENT[info.kind]}}
@media (prefers-color-scheme:dark){:root{--fg:#f2f4f7;--muted:#98a2b3;--bg:#0c111d;--card:#161b26;--line:#1f242f}}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:560px;margin:10vh auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--line);border-top:4px solid var(--accent);border-radius:12px;padding:24px}
h1{font-size:1.35rem;margin:0 0 8px}p{margin:0 0 16px;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:.9rem}th,td{text-align:left;padding:6px 0;border-top:1px solid var(--line);vertical-align:top}
th{width:32%;color:var(--muted);font-weight:500}td{word-break:break-word}a{color:var(--accent)}
footer{margin-top:16px;font-size:.8rem;color:var(--muted)}
</style>
</head>
<body>
<main>
<div class="card">
<h1>${escapeHtml(info.title)}</h1>
<p>${escapeHtml(info.message)}</p>
${table ? `<table>${table}</table>` : ""}
</div>
${link}
<footer>SentinelProxy</footer>
</main>
</body>
</html>`;
}

/** Content-Security-Policy for these pages: nothing may load, inline styles only. */
export const PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

export function sendPage(res: ServerResponse, status: number, info: PageInfo): void {
    if (res.headersSent) {
        res.destroy();
        return;
    }
    const body = renderPage(info);
    res.writeHead(status, {
        "content-type": "text/html; charset=utf-8",
        "content-length": Buffer.byteLength(body),
        "cache-control": "no-store",
        "content-security-policy": PAGE_CSP,
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "x-frame-options": "DENY",
    });
    res.end(body);
}

export function blockedPage(o: {
    host: string;
    reason: string | null;
    rule: string | null;
    profile: string | null;
    client: string;
    dashboardUrl: string | null;
}): PageInfo {
    return {
        kind: "blocked",
        title: "This site is blocked",
        message: "SentinelProxy blocked this site on this network.",
        ...o,
    };
}

export function refusedPage(o: { host: string; client: string; dashboardUrl: string | null }): PageInfo {
    return {
        kind: "refused",
        title: "This device can't use SentinelProxy",
        message: "Ask the administrator to allow this device on the SentinelProxy console.",
        reason: "access",
        ...o,
    };
}
