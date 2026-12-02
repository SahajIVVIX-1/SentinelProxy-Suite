/**
 * The dashboard gateway.
 *  - HTTPS (gateway.https_port, 5955 by default): requests for the dashboard hostname (or the LAN IP)
 *    are reverse-proxied to the API, WebSocket upgrades included, with X-Forwarded-For/-Proto/-Host.
 *    The certificate is a leaf from the local root CA for the dashboard hostname plus the LAN IP.
 *  - Any other host arriving here was sent by the DNS block_page mode: it gets the block page.
 *  - HTTP (gateway.http_port, 5956): the dashboard hostname is redirected (301) to HTTPS; other hosts get
 *    the block page.
 *  - With gateway.use_standard_ports the same servers also accept connections on 443/80: the DNS
 *    block_page answer sends browsers there, and the dashboard URL needs no port.
 * The API trusts X-Forwarded-* from loopback (TRUSTED_PROXIES), so it sees the real client address and
 * marks cookies Secure. Client-supplied X-Forwarded-* headers are replaced, never passed on.
 */
import http from "node:http";
import https from "node:https";
import net from "node:net";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import type { DomainMatcher } from "../blocklist/matcher.js";
import type { LeafCert, LeafIssuer } from "../certs/leaf.js";
import type { CompiledConfig } from "../config/compiled.js";
import { decide } from "../policy/decide.js";
import { clientAddress, hostOnly, rawRequestHead, splice, stripHopByHop } from "../proxy/http-util.js";
import { blockedPage, type PageInfo, sendPage } from "../proxy/pages.js";
import type { Logger } from "../util/log.js";

export interface GatewayState {
    config: CompiledConfig;
    dnsBlocklist: DomainMatcher;
}

export interface GatewayDeps {
    issuer: LeafIssuer;
    /** The API base URL, e.g. http://127.0.0.1:5953 (shared/ports.json `api`). */
    apiUrl: string;
    state: () => GatewayState | null;
    lanIp: () => string | null;
    log: Logger;
    arp?: { lookup(ip: string): string | null } | null;
    now?: () => number;
    onIssued?: (host: string, cert: LeafCert) => void;
}

const FORWARDED = ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "forwarded"];

export class Gateway {
    readonly httpsServer: https.Server;
    readonly httpServer: http.Server;
    readonly counters = {
        gateway_dashboard: 0,
        gateway_block_pages: 0,
        gateway_redirects: 0,
        gateway_errors: 0,
    };
    private readonly api: URL;
    private readonly sockets = new Set<Duplex>();
    private readonly contexts = new Map<string, tls.SecureContext>();
    private dashboardKey = "";
    /** The HTTPS port in dashboard URLs and redirects (443 when the standard ports are on). */
    private httpsPort = 443;
    /** Extra listeners (443/80) that hand their connections to the main servers. */
    private readonly extra: net.Server[] = [];
    private extraPorts: { https: number | null; http: number | null } = { https: null, http: null };

    constructor(private readonly d: GatewayDeps) {
        this.api = new URL(d.apiUrl);
        this.httpsServer = https.createServer({
            SNICallback: (servername, cb) => {
                this.contextFor(servername).then(
                    (ctx) => cb(null, ctx),
                    (err: unknown) => cb(err instanceof Error ? err : new Error(String(err))),
                );
            },
            minVersion: "TLSv1.2",
            ALPNProtocols: ["http/1.1"],
            maxHeaderSize: 16 * 1024,
            requestTimeout: 60_000,
            headersTimeout: 20_000,
        });
        this.httpsServer.on("request", (req, res) => this.onHttpsRequest(req, res));
        this.httpsServer.on("upgrade", (req, socket, head) => this.onUpgrade(req, socket, head));
        this.httpsServer.on("tlsClientError", () => this.counters.gateway_errors++);
        this.httpServer = http.createServer({ maxHeaderSize: 16 * 1024, requestTimeout: 30_000 });
        this.httpServer.on("request", (req, res) => this.onHttpRequest(req, res));
        for (const s of [this.httpsServer, this.httpServer]) {
            s.on("connection", (sock: net.Socket) => {
                this.sockets.add(sock);
                sock.on("close", () => this.sockets.delete(sock));
                sock.on("error", () => sock.destroy());
            });
            s.on("clientError", (_e, sock) => sock.destroy());
        }
    }

    // ------------------------------------------------------------------ certificates

    private dashboardNames(): { host: string; alt: string[] } {
        const host = this.d.state()?.config.dashboardHostname ?? "sentinel.local";
        const lan = this.d.lanIp();
        return { host, alt: lan ? [lan] : [] };
    }

    private async issue(host: string, alt: string[]): Promise<tls.SecureContext> {
        const key = [host, ...alt].join(",");
        const cached = this.contexts.get(key);
        if (cached) return cached;
        const { cert, issued } = await this.d.issuer.getOrIssue(host, { altNames: alt });
        if (issued) this.d.onIssued?.(host, cert);
        const ctx = tls.createSecureContext({ key: cert.key, cert: cert.cert, minVersion: "TLSv1.2" });
        this.contexts.set(key, ctx);
        if (this.contexts.size > 500) this.contexts.delete(this.contexts.keys().next().value!);
        return ctx;
    }

    /** The dashboard certificate for its hostname/IP (and clients without SNI); a leaf for other hosts. */
    private contextFor(servername: string | undefined): Promise<tls.SecureContext> {
        const { host, alt } = this.dashboardNames();
        const name = hostOnly(servername ?? "");
        if (!name || name === host || alt.includes(name)) return this.issue(host, alt);
        return this.issue(name, []);
    }

    /** Make sure the default (no-SNI) certificate matches the current hostname/LAN IP. */
    async refreshDefaultCert(): Promise<void> {
        const { host, alt } = this.dashboardNames();
        const key = [host, ...alt].join(",");
        if (key === this.dashboardKey) return;
        const { cert, issued } = await this.d.issuer.getOrIssue(host, { altNames: alt });
        if (issued) this.d.onIssued?.(host, cert);
        this.httpsServer.setSecureContext({ key: cert.key, cert: cert.cert, minVersion: "TLSv1.2" });
        this.dashboardKey = key;
    }

    // ------------------------------------------------------------------ lifecycle

    get listening(): boolean {
        return this.httpsServer.listening;
    }

    ports(): { https: number | null; http: number | null } {
        const port = (s: net.Server) => {
            const a = s.address();
            return a && typeof a === "object" ? a.port : null;
        };
        return { https: port(this.httpsServer), http: port(this.httpServer) };
    }

    /** The standard-port listeners actually bound (null = off or failed). */
    standardPorts(): { https: number | null; http: number | null } {
        return { ...this.extraPorts };
    }

    /** The HTTPS port browsers use for the dashboard. */
    get publicHttpsPort(): number {
        return this.httpsPort;
    }

    /**
     * Listen on httpsPort/httpPort; with `also` (the standard ports 443/80 in production) the same
     * servers also take connections there. Failing to bind `also` is logged, not fatal.
     */
    async start(
        host: string,
        httpsPort: number,
        httpPort: number | null,
        also: { https: number; http: number } | null = null,
    ): Promise<void> {
        await this.refreshDefaultCert();
        const listen = (s: net.Server, port: number) =>
            new Promise<void>((resolve, reject) => {
                s.once("error", reject);
                s.listen(port, host, () => {
                    s.off("error", reject);
                    resolve();
                });
            });
        await listen(this.httpsServer, httpsPort);
        this.httpsPort = this.ports().https ?? httpsPort;
        if (httpPort !== null) await listen(this.httpServer, httpPort);
        if (also) {
            const forward = (target: net.Server) =>
                net.createServer((sock) => target.emit("connection", sock));
            const pairs: Array<["https" | "http", net.Server, number]> = [
                ["https", this.httpsServer, also.https],
                ["http", this.httpServer, also.http],
            ];
            for (const [kind, target, port] of pairs) {
                const srv = forward(target);
                try {
                    await listen(srv, port);
                    this.extra.push(srv);
                    const a = srv.address();
                    this.extraPorts[kind] = a && typeof a === "object" ? a.port : port;
                } catch (err) {
                    this.d.log.error(
                        { err, host, port },
                        "cannot listen on the standard port: the block page and the port-less dashboard URL will not work",
                    );
                }
            }
            if (this.extraPorts.https !== null) this.httpsPort = this.extraPorts.https;
        }
        this.d.log.info({ host, ...this.ports(), standard: this.standardPorts() }, "gateway listening");
    }

    async stop(): Promise<void> {
        const close = (s: net.Server) =>
            s.listening ? new Promise<void>((r) => s.close(() => r())) : Promise.resolve();
        const done = Promise.all([
            close(this.httpsServer),
            close(this.httpServer),
            ...this.extra.splice(0).map(close),
        ]);
        this.extraPorts = { https: null, http: null };
        this.httpsServer.closeAllConnections();
        this.httpServer.closeAllConnections();
        for (const s of this.sockets) s.destroy();
        await done;
    }

    // ------------------------------------------------------------------ routing

    private isDashboard(hostHeader: string | undefined): boolean {
        const host = hostOnly(hostHeader);
        const { host: dash, alt } = this.dashboardNames();
        return (
            host === dash ||
            alt.includes(host) ||
            host === "localhost" ||
            host === "127.0.0.1" ||
            host === "::1"
        );
    }

    private blockPage(req: http.IncomingMessage): { status: number; info: PageInfo } {
        const host = hostOnly(req.headers.host) || "unknown";
        const clientIp = clientAddress(req.socket);
        const st = this.d.state();
        const port = this.httpsPort === 443 ? "" : `:${this.httpsPort}`;
        const dashboardUrl = st ? `https://${st.config.dashboardHostname}${port}/` : null;
        if (st) {
            const d = decide(st.config, st.dnsBlocklist, {
                clientIp,
                clientMac: this.d.arp?.lookup(clientIp) ?? null,
                qname: host,
                qtype: "HTTP",
                now: (this.d.now ?? Date.now)(),
            });
            if (d.action === "block") {
                return {
                    status: 403,
                    info: blockedPage({
                        host,
                        reason: d.reason,
                        rule: d.rule,
                        profile: d.profile,
                        client: clientIp,
                        dashboardUrl,
                    }),
                };
            }
        }
        // the DNS answer that sent the browser here may be cached from before a change
        return {
            status: 403,
            info: blockedPage({
                host,
                reason: null,
                rule: null,
                profile: null,
                client: clientIp,
                dashboardUrl,
            }),
        };
    }

    private onHttpRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
        if (this.isDashboard(req.headers.host)) {
            this.counters.gateway_redirects++;
            const host = hostOnly(req.headers.host);
            const authority =
                (host.includes(":") ? `[${host}]` : host) +
                (this.httpsPort === 443 ? "" : `:${this.httpsPort}`);
            const path = (req.url ?? "/").startsWith("/") ? (req.url ?? "/") : "/";
            res.writeHead(301, { location: `https://${authority}${path}`, "content-length": 0 }).end();
            return;
        }
        this.counters.gateway_block_pages++;
        const page = this.blockPage(req);
        sendPage(res, page.status, page.info);
    }

    private forwardHeaders(req: http.IncomingMessage, upgrade: boolean): http.OutgoingHttpHeaders {
        const headers = stripHopByHop(req.headers, { keepUpgrade: upgrade });
        for (const h of FORWARDED) delete headers[h];
        headers["x-forwarded-for"] = clientAddress(req.socket);
        headers["x-forwarded-proto"] = "https";
        headers["x-forwarded-host"] = req.headers.host ?? "";
        return headers;
    }

    private onHttpsRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
        if (!this.isDashboard(req.headers.host)) {
            this.counters.gateway_block_pages++;
            const page = this.blockPage(req);
            sendPage(res, page.status, page.info);
            return;
        }
        this.counters.gateway_dashboard++;
        const up = http.request({
            host: this.api.hostname,
            port: Number(this.api.port || 80),
            method: req.method,
            path: req.url ?? "/",
            headers: this.forwardHeaders(req, false),
            timeout: 60_000,
        });
        up.on("response", (ur) => {
            res.writeHead(ur.statusCode ?? 502, ur.statusMessage, stripHopByHop(ur.headers));
            ur.pipe(res);
            ur.on("error", () => res.destroy());
        });
        up.on("timeout", () => up.destroy(new Error("API timed out")));
        up.on("error", (err) => {
            this.counters.gateway_errors++;
            sendPage(res, 502, {
                kind: "error",
                title: "The SentinelProxy console is not reachable",
                message: "The engine is running, but the API behind the console did not answer.",
                detail: (err as { code?: string }).code ?? err.message,
            });
        });
        req.pipe(up);
    }

    private onUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): void {
        if (!this.isDashboard(req.headers.host)) {
            socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        const up = net.connect({ host: this.api.hostname, port: Number(this.api.port || 80) });
        up.once("connect", () => {
            up.write(rawRequestHead(req.method ?? "GET", req.url ?? "/", this.forwardHeaders(req, true)));
            if (head.length) up.write(head);
            splice(socket, up);
        });
        up.once("error", () => {
            this.counters.gateway_errors++;
            socket.end("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        });
    }
}
