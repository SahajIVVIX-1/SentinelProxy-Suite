/** Small HTTP helpers shared by the proxy and the gateway. */
import type { IncomingHttpHeaders, OutgoingHttpHeaders } from "node:http";
import type { Duplex } from "node:stream";

/** RFC 9110 §7.6.1 hop-by-hop headers, plus the proxy-specific ones. */
const HOP_BY_HOP = new Set([
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
]);

/** Copy headers without hop-by-hop ones and without anything named in Connection. */
export function stripHopByHop(
    headers: IncomingHttpHeaders,
    { keepUpgrade = false }: { keepUpgrade?: boolean } = {},
): OutgoingHttpHeaders {
    const listed = new Set(
        String(headers.connection ?? "")
            .split(",")
            .map((t) => t.trim().toLowerCase())
            .filter(Boolean),
    );
    const out: OutgoingHttpHeaders = {};
    for (const [name, value] of Object.entries(headers)) {
        if (value === undefined) continue;
        const lower = name.toLowerCase();
        if (keepUpgrade && (lower === "upgrade" || lower === "connection")) {
            out[lower] = Array.isArray(value) ? value.join(", ") : value;
            continue;
        }
        if (HOP_BY_HOP.has(lower) || listed.has(lower)) continue;
        out[lower] = value;
    }
    return out;
}

/** Raw HTTP/1.1 request head for upgrade (WebSocket) forwarding. */
export function rawRequestHead(method: string, path: string, headers: OutgoingHttpHeaders): string {
    const lines = [`${method} ${path} HTTP/1.1`];
    for (const [name, value] of Object.entries(headers)) {
        if (value === undefined) continue;
        for (const v of Array.isArray(value) ? value : [value]) {
            const text = String(v);
            if (/[\r\n]/.test(text) || /[\r\n:]/.test(name)) continue; // never forward header injection
            lines.push(`${name}: ${text}`);
        }
    }
    return `${lines.join("\r\n")}\r\n\r\n`;
}

/** The peer address without the IPv4-mapped prefix. */
export function clientAddress(socket: { remoteAddress?: string | undefined }): string {
    const ip = socket.remoteAddress ?? "0.0.0.0";
    return ip.startsWith("::ffff:") && ip.includes(".") ? ip.slice(7) : ip;
}

/** Host header / authority → lower-case host without port or brackets. */
export function hostOnly(value: string | undefined): string {
    let host = String(value ?? "")
        .trim()
        .toLowerCase();
    if (host.startsWith("[")) {
        const end = host.indexOf("]");
        host = end > 0 ? host.slice(1, end) : host;
    } else if (host.split(":").length === 2) host = host.split(":")[0]!;
    return host.endsWith(".") ? host.slice(0, -1) : host;
}

/** "host:port" (or "[v6]:port") → parts; null when malformed. */
export function parseAuthority(value: string | undefined): { host: string; port: number } | null {
    const m = /^(\[[0-9a-f:.]+\]|[^:[\]\s/]+):(\d{1,5})$/i.exec(String(value ?? ""));
    if (!m) return null;
    const port = Number(m[2]);
    if (port < 1 || port > 65535) return null;
    return { host: hostOnly(m[1]), port };
}

/** Pipe two sockets both ways and destroy both when either side ends or fails. */
export function splice(a: Duplex, b: Duplex, onClose?: () => void): void {
    let closed = false;
    const close = () => {
        if (closed) return;
        closed = true;
        a.destroy();
        b.destroy();
        onClose?.();
    };
    a.on("error", close).on("close", close);
    b.on("error", close).on("close", close);
    a.pipe(b);
    b.pipe(a);
}
