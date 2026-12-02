/**
 * The HTTP/HTTPS forward proxy.
 *  - Absolute-form HTTP requests are forwarded; CONNECT is tunnelled, or intercepted (mitm.ts) when
 *    proxy.tls_interception is on and the host is not on no_intercept_hosts.
 *  - Access control and policy use the same decide() pipeline as DNS, applied to the request host, so
 *    the proxy enforces policies even for clients that use another resolver or DoH (AUDIT #41).
 *  - Destinations: allowed ports only, resolved once, private ranges refused (guards.ts, AUDIT #25).
 *  - SafeSearch wherever the request is visible (safesearch.ts, AUDIT #27).
 *  - proxy_request events honour log_mode and redact secrets (redact.ts, AUDIT #26), and are not
 *    produced at all for devices with the privacy shield.
 *  - Hop-by-hop headers are stripped, header size and time are limited, and bad input never throws.
 */
import http from "node:http";
import https from "node:https";
import net, { isIP } from "node:net";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import type { DomainMatcher } from "../blocklist/matcher.js";
import type { LeafIssuer } from "../certs/leaf.js";
import { type CompiledConfig, suffixIn } from "../config/compiled.js";
import { type Decision, decide, findDevice } from "../policy/decide.js";
import { certIssuedEvent, type EngineEvent, proxyRequestEvent } from "../telemetry/events.js";
import type { Logger } from "../util/log.js";
import { DestinationError, resolveDestination, type Resolve, type ResolvedAddress } from "./guards.js";
import {
    clientAddress,
    hostOnly,
    parseAuthority,
    rawRequestHead,
    splice,
    stripHopByHop,
} from "./http-util.js";
import { Interceptor, isCertificateError } from "./mitm.js";
import { blockedPage, type PageInfo, refusedPage, sendPage } from "./pages.js";
import { eventPath } from "./redact.js";
import { safeSearchFor } from "./safesearch.js";

export interface ProxyState {
    config: CompiledConfig;
    /** Entries whose applies_to is proxy or both. */
    blocklist: DomainMatcher;
}

export interface ProxyDeps {
    state: () => ProxyState | null;
    emit: (event: EngineEvent) => void;
    log: Logger;
    arp?: { lookup(ip: string): string | null } | null;
    resolve?: Resolve;
    /** The leaf issuer (root CA loaded), or null: then CONNECT is always tunnelled. */
    issuer?: () => LeafIssuer | null;
    /** CA certificates trusted for upstream TLS; default: the OS store. */
    trustStore?: () => readonly string[];
    dashboardUrl?: () => string | null;
    /**
     * The dashboard gateway's local ports. Requests for the dashboard hostname go straight to it on
     * 127.0.0.1 (never intercepted, never refused as a private destination).
     */
    dashboard?: () => { httpsPort: number | null; httpPort: number | null } | null;
    now?: () => number;
    upstreamTimeoutMs?: number;
}

interface Target {
    scheme: "http" | "https";
    host: string;
    port: number;
    clientIp: string;
    mac: string | null;
    decision: Decision;
    safeSearch: boolean;
    intercepted: boolean;
    address: ResolvedAddress | null;
    /** The port actually connected to (differs from `port` only for the dashboard gateway). */
    connectPort: number;
    /** Set when an intercepted tunnel exists only to show a block/refusal page. */
    page: { status: number; info: PageInfo } | null;
}

const CRLF = "\r\n";
const plainResponse = (status: string, text: string) =>
    `HTTP/1.1 ${status}${CRLF}Content-Type: text/plain; charset=utf-8${CRLF}Connection: close${CRLF}` +
    `Content-Length: ${Buffer.byteLength(text)}${CRLF}${CRLF}${text}`;

export class ProxyServer {
    readonly server: http.Server;
    readonly counters = {
        proxy_requests: 0,
        proxy_connects: 0,
        proxy_blocked: 0,
        proxy_refused: 0,
        proxy_errors: 0,
        proxy_intercepted: 0,
        proxy_tunnels: 0,
        proxy_safesearch: 0,
        proxy_upstream_cert_errors: 0,
    };
    private readonly agent = new http.Agent({ keepAlive: true, maxSockets: 256, maxFreeSockets: 32 });
    private readonly tlsAgent = new https.Agent({ keepAlive: true, maxSockets: 256, maxFreeSockets: 32 });
    private readonly interceptor: Interceptor<Target>;
    private readonly sockets = new Set<Duplex>();
    private readonly now: () => number;
    private readonly timeoutMs: number;

    constructor(private readonly d: ProxyDeps) {
        this.now = d.now ?? Date.now;
        this.timeoutMs = d.upstreamTimeoutMs ?? 30_000;
        this.server = http.createServer({
            maxHeaderSize: 16 * 1024,
            requestTimeout: 60_000,
            headersTimeout: 20_000,
            keepAliveTimeout: 5_000,
        });
        this.server.on("request", (req, res) => this.guard(() => this.onRequest(req, res), res));
        this.server.on("connect", (req, socket, head) =>
            this.guard(() => this.onConnect(req, socket, head), socket),
        );
        this.server.on("upgrade", (req, socket, head) =>
            this.guard(() => this.onPlainUpgrade(req, socket, head), socket),
        );
        this.server.on("clientError", (_err, socket) => {
            if (socket.writable) socket.end(plainResponse("400 Bad Request", "Bad request\n"));
            else socket.destroy();
        });
        this.server.on("connection", (s: net.Socket) => this.track(s));
        this.interceptor = new Interceptor<Target>({
            issuer: () => d.issuer?.() ?? null,
            ...(d.trustStore ? { trustStore: d.trustStore } : {}),
            onRequest: (req, res, target) =>
                this.guard(() => this.onInterceptedRequest(req, res, target), res),
            onUpgrade: (req, socket, head, target) =>
                this.guard(() => this.onInterceptedUpgrade(req, socket, head, target), socket),
            onIssued: (host, cert) =>
                d.emit(certIssuedEvent(host, cert.serialNumber, cert.validityEnd, this.now())),
            log: d.log,
        });
    }

    // ------------------------------------------------------------------ lifecycle

    get listening(): boolean {
        return this.server.listening;
    }

    address(): net.AddressInfo | null {
        const a = this.server.address();
        return a && typeof a === "object" ? a : null;
    }

    start(host: string, port: number): Promise<void> {
        return new Promise((resolve, reject) => {
            const onError = (err: Error) => reject(err);
            this.server.once("error", onError);
            this.server.listen(port, host, () => {
                this.server.off("error", onError);
                this.d.log.info({ host, port: this.address()?.port }, "proxy listening");
                resolve();
            });
        });
    }

    async stop(): Promise<void> {
        if (!this.server.listening) return;
        const closed = new Promise<void>((r) => this.server.close(() => r()));
        this.server.closeAllConnections();
        for (const s of this.sockets) s.destroy();
        this.interceptor.close();
        this.agent.destroy();
        this.tlsAgent.destroy();
        await closed;
        this.d.log.info("proxy stopped");
    }

    private track(s: Duplex): void {
        this.sockets.add(s);
        s.on("close", () => this.sockets.delete(s));
        s.on("error", () => s.destroy());
    }

    /** Run a handler; anything thrown or rejected becomes a 500 page or a closed socket. */
    private guard(fn: () => Promise<void> | void, out: http.ServerResponse | Duplex): void {
        const fail = (err: unknown) => {
            this.counters.proxy_errors++;
            this.d.log.warn({ err }, "proxy handler failed");
            if (out instanceof http.ServerResponse) {
                sendPage(out, 500, {
                    kind: "error",
                    title: "Something went wrong",
                    message: "SentinelProxy could not handle this request.",
                });
            } else out.destroy();
        };
        try {
            const r = fn();
            if (r) r.catch(fail);
        } catch (err) {
            fail(err);
        }
    }

    // ------------------------------------------------------------------ policy

    private evaluate(
        clientIp: string,
        host: string,
        method: string,
    ): { decision: Decision; mac: string | null; safeSearch: boolean; config: CompiledConfig } | null {
        const st = this.d.state();
        if (!st) return null;
        const mac = this.d.arp?.lookup(clientIp) ?? null;
        const decision = decide(st.config, st.blocklist, {
            clientIp,
            clientMac: mac,
            qname: host,
            qtype: method,
            now: this.now(),
        });
        const profile = findDevice(st.config, clientIp, mac)?.profile ?? null;
        const safeSearch =
            st.config.proxy.safeSearch && (st.config.safeSearch.enabled || (profile?.safeSearch ?? false));
        return { decision, mac, safeSearch, config: st.config };
    }

    private denial(t: Target): { status: number; info: PageInfo } | null {
        const dashboardUrl = this.d.dashboardUrl?.() ?? null;
        const { decision } = t;
        if (decision.action === "refuse") {
            return { status: 403, info: refusedPage({ host: t.host, client: t.clientIp, dashboardUrl }) };
        }
        if (decision.action === "block") {
            return {
                status: 403,
                info: blockedPage({
                    host: t.host,
                    reason: decision.reason,
                    rule: decision.rule,
                    profile: decision.profile,
                    client: t.clientIp,
                    dashboardUrl,
                }),
            };
        }
        return null;
    }

    private report(
        t: Target,
        f: {
            method: string;
            action: "allowed" | "blocked" | "error";
            path?: string | null;
            status?: number | null;
            reason?: string | null;
            bytesIn?: number;
            bytesOut?: number;
            started?: number;
        },
    ): void {
        if (f.action === "blocked") this.counters.proxy_blocked++;
        if (f.action === "error") this.counters.proxy_errors++;
        if (t.decision.privacyShield) return; // v1 privacy shield: no traffic record for this device
        const config = this.d.state()?.config;
        this.d.emit(
            proxyRequestEvent(
                {
                    clientIp: t.clientIp,
                    clientMac: t.mac,
                    method: f.method,
                    host: t.host,
                    port: t.port,
                    path: eventPath(f.path, config?.proxy.logMode ?? "host_only"),
                    status: f.status ?? null,
                    bytesIn: f.bytesIn ?? 0,
                    bytesOut: f.bytesOut ?? 0,
                    intercepted: t.intercepted,
                    action: f.action,
                    reason: f.reason ?? null,
                    latencyMs: f.started === undefined ? null : this.now() - f.started,
                },
                this.now(),
            ),
        );
    }

    private isDashboard(host: string, config: CompiledConfig): boolean {
        return host === config.dashboardHostname && !!this.d.dashboard?.();
    }

    /** Resolve once and check (guards.ts); the dashboard hostname goes to the local gateway instead. */
    private async destination(
        host: string,
        port: number,
        config: CompiledConfig,
    ): Promise<{ address: ResolvedAddress; port: number }> {
        const dash = this.d.dashboard?.();
        if (dash && host === config.dashboardHostname) {
            // plain HTTP on 80 or the gateway's own HTTP port; anything else (443, its HTTPS port) is TLS
            const local = port === 80 || port === dash.httpPort ? dash.httpPort : dash.httpsPort;
            if (local) return { address: { address: "127.0.0.1", family: 4 }, port: local };
        }
        return {
            address: await resolveDestination(host, port, this.destinationPolicy(config), this.d.resolve),
            port,
        };
    }

    private destinationPolicy(config: CompiledConfig) {
        return {
            allowedPorts: config.proxy.allowedPorts,
            blockPrivateDestinations: config.proxy.blockPrivateDestinations,
        };
    }

    // ------------------------------------------------------------------ plain HTTP (absolute-form)

    private async onRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
        this.counters.proxy_requests++;
        const raw = req.url ?? "";
        const clientIp = clientAddress(req.socket);
        if (!/^http:\/\//i.test(raw)) {
            sendPage(res, 400, {
                kind: "error",
                title: "This is a proxy",
                message:
                    "This address is the SentinelProxy proxy. Set it as the HTTP/HTTPS proxy instead of opening it in the browser.",
            });
            return;
        }
        let url: URL;
        try {
            url = new URL(raw);
        } catch {
            sendPage(res, 400, { kind: "error", title: "Bad request", message: "The URL is not valid." });
            return;
        }
        const host = hostOnly(url.hostname);
        const port = url.port ? Number(url.port) : 80;
        const ev = this.evaluate(clientIp, host, req.method ?? "GET");
        if (!ev) {
            sendPage(res, 503, {
                kind: "error",
                title: "SentinelProxy is starting",
                message: "Try again in a moment.",
            });
            return;
        }
        const target: Target = {
            scheme: "http",
            host,
            port,
            clientIp,
            mac: ev.mac,
            decision: ev.decision,
            safeSearch: ev.safeSearch,
            intercepted: false,
            address: null,
            connectPort: 0,
            page: null,
        };
        const denied = this.denial(target);
        if (denied) {
            if (ev.decision.action === "refuse") this.counters.proxy_refused++;
            sendPage(res, denied.status, denied.info);
            this.report(target, {
                method: req.method ?? "GET",
                action: "blocked",
                status: denied.status,
                reason: ev.decision.action === "allow" ? null : ev.decision.reason,
                path: url.pathname + url.search,
            });
            return;
        }
        await this.forward(req, res, target, url.pathname + url.search, `http://${url.host}`, url.host);
    }

    // ------------------------------------------------------------------ forwarding (HTTP and intercepted HTTPS)

    private async forward(
        req: http.IncomingMessage,
        res: http.ServerResponse,
        t: Target,
        pathIn: string,
        origin: string,
        hostHeader: string,
    ): Promise<void> {
        const method = req.method ?? "GET";
        const started = this.now();
        const config = this.d.state()?.config;
        let path = pathIn;
        const headers = stripHopByHop(req.headers);
        headers.host = hostHeader;

        if (t.safeSearch) {
            const ss = safeSearchFor(t.host, path, method, origin);
            if (ss) this.counters.proxy_safesearch++;
            if (ss?.redirect) {
                res.writeHead(302, {
                    location: ss.redirect,
                    "cache-control": "no-store",
                    "content-length": 0,
                });
                res.end();
                this.report(t, {
                    method,
                    action: "allowed",
                    status: 302,
                    reason: "safesearch",
                    path,
                    started,
                });
                return;
            }
            if (ss?.path) path = ss.path;
            if (ss?.headers) for (const [k, v] of Object.entries(ss.headers)) headers[k.toLowerCase()] = v;
        }

        let address = t.address;
        if (!address) {
            try {
                if (!config) throw new DestinationError("resolve_failed", "no configuration");
                const dest = await this.destination(t.host, t.port, config);
                address = dest.address;
                t.connectPort = dest.port;
            } catch (err) {
                this.destinationFailed(res, t, method, path, err);
                return;
            }
        }

        let bytesOut = 0;
        let bytesIn = 0;
        let reported = false;
        const done = (action: "allowed" | "error", status: number | null, reason: string | null = null) => {
            if (reported) return;
            reported = true;
            this.report(t, { method, action, status, reason, path, bytesIn, bytesOut, started });
        };
        const base = {
            host: address.address,
            family: address.family,
            port: t.connectPort || t.port,
            method,
            path,
            headers,
            setHost: false,
            timeout: this.timeoutMs,
        };
        const up =
            t.scheme === "https"
                ? https.request({
                      ...base,
                      agent: this.tlsAgent,
                      ...(isIP(t.host) ? {} : { servername: t.host }),
                      // passed through to tls.connect by the agent (not in the https typings)
                      ...({ secureContext: this.interceptor.upstreamContext() } as object),
                      rejectUnauthorized: true,
                      checkServerIdentity: (_h: string, cert: tls.PeerCertificate) =>
                          tls.checkServerIdentity(t.host, cert),
                  })
                : http.request({ ...base, agent: this.agent });

        req.on("data", (c: Buffer) => (bytesOut += c.length));
        up.on("response", (ur) => {
            res.writeHead(ur.statusCode ?? 502, ur.statusMessage, stripHopByHop(ur.headers));
            ur.on("data", (c: Buffer) => (bytesIn += c.length));
            ur.on("error", () => res.destroy());
            ur.pipe(res);
        });
        up.on("timeout", () =>
            up.destroy(Object.assign(new Error("upstream timed out"), { code: "ETIMEDOUT" })),
        );
        up.on("error", (err: Error & { code?: string }) => {
            if (isCertificateError(err)) {
                this.counters.proxy_upstream_cert_errors++;
                sendPage(res, 502, {
                    kind: "error",
                    title: "The site's certificate could not be verified",
                    message:
                        "SentinelProxy checked this site's certificate and it is not trusted, so the connection was stopped.",
                    host: t.host,
                    detail: `${err.code}: ${err.message}`,
                });
                done("error", 502, `upstream_cert:${err.code}`);
                return;
            }
            const timeout = err.code === "ETIMEDOUT";
            sendPage(res, timeout ? 504 : 502, {
                kind: "error",
                title: timeout ? "The site took too long to answer" : "The site could not be reached",
                message: "SentinelProxy could not get an answer from this site.",
                host: t.host,
                detail: err.code ?? err.message,
            });
            done("error", timeout ? 504 : 502, timeout ? "upstream_timeout" : "upstream_error");
        });
        res.on("close", () => done("allowed", res.statusCode));
        req.pipe(up);
    }

    private destinationFailed(
        res: http.ServerResponse,
        t: Target,
        method: string,
        path: string,
        err: unknown,
    ): void {
        const code = err instanceof DestinationError ? err.code : "resolve_failed";
        const message = err instanceof Error ? err.message : String(err);
        const notFound = code === "resolve_failed";
        sendPage(res, notFound ? 502 : 403, {
            kind: notFound ? "error" : "blocked",
            title: notFound ? "Site not found" : "This destination is not allowed",
            message: notFound
                ? "SentinelProxy could not find the address of this site."
                : "SentinelProxy does not connect to this kind of destination.",
            host: t.host,
            detail: message,
        });
        this.report(t, {
            method,
            action: notFound ? "error" : "blocked",
            status: notFound ? 502 : 403,
            reason: code,
            path,
        });
    }

    // ------------------------------------------------------------------ CONNECT

    private async onConnect(req: http.IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
        this.counters.proxy_connects++;
        this.track(socket);
        const auth = parseAuthority(req.url);
        if (!auth) {
            socket.end(plainResponse("400 Bad Request", "CONNECT needs host:port\n"));
            return;
        }
        const clientIp = clientAddress(req.socket);
        const ev = this.evaluate(clientIp, auth.host, "CONNECT");
        if (!ev) {
            socket.end(plainResponse("503 Service Unavailable", "SentinelProxy is starting\n"));
            return;
        }
        const { config } = ev;
        const issuer = this.d.issuer?.() ?? null;
        const canIntercept =
            config.proxy.tlsInterception &&
            issuer !== null &&
            !suffixIn(config.proxy.noIntercept, auth.host) &&
            !this.isDashboard(auth.host, config);
        const target: Target = {
            scheme: "https",
            host: auth.host,
            port: auth.port,
            clientIp,
            mac: ev.mac,
            decision: ev.decision,
            safeSearch: ev.safeSearch,
            intercepted: canIntercept,
            address: null,
            connectPort: 0,
            page: null,
        };

        const denied = this.denial(target);
        if (denied) {
            if (ev.decision.action === "refuse") this.counters.proxy_refused++;
            this.report(target, {
                method: "CONNECT",
                action: "blocked",
                status: 403,
                reason: ev.decision.action === "allow" ? null : ev.decision.reason,
            });
            if (canIntercept && config.proxy.allowedPorts.has(auth.port)) {
                // show the block page in the browser instead of a bare connection error
                target.page = denied;
                socket.write(`HTTP/1.1 200 Connection Established${CRLF}${CRLF}`);
                await this.interceptor.intercept(socket, head, target);
            } else {
                socket.end(
                    plainResponse("403 Forbidden", `Blocked by SentinelProxy (${denied.info.title})\n`),
                );
            }
            return;
        }

        let address: ResolvedAddress;
        try {
            const dest = await this.destination(auth.host, auth.port, config);
            address = dest.address;
            target.connectPort = dest.port;
        } catch (err) {
            const code = err instanceof DestinationError ? err.code : "resolve_failed";
            const notFound = code === "resolve_failed";
            socket.end(
                plainResponse(
                    notFound ? "502 Bad Gateway" : "403 Forbidden",
                    `${err instanceof Error ? err.message : String(err)}\n`,
                ),
            );
            this.report(target, {
                method: "CONNECT",
                action: notFound ? "error" : "blocked",
                status: notFound ? 502 : 403,
                reason: code,
            });
            return;
        }
        target.address = address;

        if (canIntercept) {
            this.counters.proxy_intercepted++;
            socket.write(`HTTP/1.1 200 Connection Established${CRLF}${CRLF}`);
            await this.interceptor.intercept(socket, head, target);
            return;
        }
        this.tunnel(socket, head, target);
    }

    private tunnel(socket: Duplex, head: Buffer, t: Target): void {
        this.counters.proxy_tunnels++;
        const started = this.now();
        const up = net.connect({
            host: t.address!.address,
            port: t.connectPort || t.port,
            family: t.address!.family,
        });
        this.track(up);
        let bytesIn = 0;
        let bytesOut = 0;
        up.setTimeout(this.timeoutMs, () => {
            if (up.connecting)
                up.destroy(Object.assign(new Error("connect timed out"), { code: "ETIMEDOUT" }));
        });
        up.once("connect", () => {
            up.setTimeout(0);
            socket.write(`HTTP/1.1 200 Connection Established${CRLF}${CRLF}`);
            if (head.length) up.write(head);
            up.on("data", (c: Buffer) => (bytesIn += c.length));
            socket.on("data", (c: Buffer) => (bytesOut += c.length));
            splice(socket, up, () =>
                this.report(t, {
                    method: "CONNECT",
                    action: "allowed",
                    status: 200,
                    bytesIn,
                    bytesOut,
                    started,
                }),
            );
        });
        up.once("error", (err: Error & { code?: string }) => {
            if (!up.connecting && socket.destroyed) return;
            socket.end(
                plainResponse(
                    "502 Bad Gateway",
                    `Cannot reach ${t.host}:${t.port} (${err.code ?? err.message})\n`,
                ),
            );
            this.report(t, {
                method: "CONNECT",
                action: "error",
                status: 502,
                reason: "upstream_error",
                started,
            });
        });
    }

    // ------------------------------------------------------------------ intercepted HTTPS

    private async onInterceptedRequest(
        req: http.IncomingMessage,
        res: http.ServerResponse,
        t: Target,
    ): Promise<void> {
        this.counters.proxy_requests++;
        if (t.page) {
            sendPage(res, t.page.status, t.page.info);
            return;
        }
        const path = req.url && req.url.startsWith("/") ? req.url : "/";
        const authority = t.port === 443 ? t.host : `${t.host}:${t.port}`;
        await this.forward(req, res, t, path, `https://${authority}`, authority);
    }

    private onInterceptedUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer, t: Target): void {
        if (t.page || !t.address) {
            socket.end(plainResponse("403 Forbidden", "Blocked by SentinelProxy\n"));
            return;
        }
        const headers = stripHopByHop(req.headers, { keepUpgrade: true });
        headers.host = t.port === 443 ? t.host : `${t.host}:${t.port}`;
        const up = tls.connect({
            host: t.address.address,
            port: t.connectPort || t.port,
            ...(isIP(t.host) ? {} : { servername: t.host }),
            secureContext: this.interceptor.upstreamContext(),
            rejectUnauthorized: true,
            checkServerIdentity: (_h, cert) => tls.checkServerIdentity(t.host, cert),
            ALPNProtocols: ["http/1.1"],
        });
        this.upgradeThrough(up, "secureConnect", req, socket, head, headers, t);
    }

    // ------------------------------------------------------------------ WebSocket over plain HTTP

    private async onPlainUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
        this.track(socket);
        let url: URL;
        try {
            url = new URL(req.url ?? "");
            if (url.protocol !== "http:") throw new Error("not absolute");
        } catch {
            socket.end(plainResponse("400 Bad Request", "Upgrade requests need an absolute http:// URL\n"));
            return;
        }
        const clientIp = clientAddress(req.socket);
        const host = hostOnly(url.hostname);
        const port = url.port ? Number(url.port) : 80;
        const ev = this.evaluate(clientIp, host, req.method ?? "GET");
        if (!ev) {
            socket.end(plainResponse("503 Service Unavailable", "SentinelProxy is starting\n"));
            return;
        }
        const t: Target = {
            scheme: "http",
            host,
            port,
            clientIp,
            mac: ev.mac,
            decision: ev.decision,
            safeSearch: false,
            intercepted: false,
            address: null,
            connectPort: 0,
            page: null,
        };
        if (this.denial(t)) {
            socket.end(plainResponse("403 Forbidden", "Blocked by SentinelProxy\n"));
            this.report(t, {
                method: req.method ?? "GET",
                action: "blocked",
                status: 403,
                reason: ev.decision.action === "allow" ? null : ev.decision.reason,
            });
            return;
        }
        try {
            const dest = await this.destination(host, port, ev.config);
            t.address = dest.address;
            t.connectPort = dest.port;
        } catch (err) {
            socket.end(
                plainResponse("403 Forbidden", `${err instanceof Error ? err.message : String(err)}\n`),
            );
            return;
        }
        const headers = stripHopByHop(req.headers, { keepUpgrade: true });
        headers.host = url.host;
        const up = net.connect({ host: t.address.address, port: t.connectPort, family: t.address.family });
        this.upgradeThrough(up, "connect", req, socket, head, headers, t, url.pathname + url.search);
    }

    private upgradeThrough(
        up: net.Socket,
        readyEvent: "connect" | "secureConnect",
        req: http.IncomingMessage,
        socket: Duplex,
        head: Buffer,
        headers: http.OutgoingHttpHeaders,
        t: Target,
        path = req.url ?? "/",
    ): void {
        this.track(up);
        const started = this.now();
        up.once(readyEvent, () => {
            up.write(rawRequestHead(req.method ?? "GET", path, headers));
            if (head.length) up.write(head);
            splice(socket, up, () =>
                this.report(t, {
                    method: req.method ?? "GET",
                    action: "allowed",
                    status: 101,
                    path,
                    started,
                }),
            );
        });
        up.once("error", (err: Error & { code?: string }) => {
            if (socket.destroyed) return;
            const cert = isCertificateError(err);
            socket.end(
                plainResponse(
                    "502 Bad Gateway",
                    cert ? `Certificate not trusted: ${err.code}\n` : "Upstream error\n",
                ),
            );
            this.report(t, {
                method: req.method ?? "GET",
                action: "error",
                status: 502,
                reason: cert ? `upstream_cert:${err.code}` : "upstream_error",
                started,
            });
        });
    }
}
