/**
 * TLS interception for CONNECT tunnels (only with proxy.tls_interception = true and a host that is not
 * on no_intercept_hosts).
 *  - The client side gets a leaf certificate for the CONNECT host, issued asynchronously by the root CA
 *    and cached (src/certs/leaf.ts). ALPN offers http/1.1 only.
 *  - The decrypted connection is fed to an internal HTTP server; its requests go back to the proxy,
 *    which forwards them upstream over TLS with FULL verification against the OS trust store
 *    (AUDIT #22). A verification failure produces an error page with the reason, never a silent bypass.
 *  - A cert_issued event is produced only when a certificate is really issued (AUDIT #43).
 */
import http from "node:http";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import type { LeafCert, LeafIssuer } from "../certs/leaf.js";
import type { Logger } from "../util/log.js";

/** CA certificates (PEM) the proxy trusts for upstream servers: the OS store, else Node's bundle. */
export function defaultTrustStore(): string[] {
    try {
        const system = tls.getCACertificates("system");
        if (system.length) return [...system];
    } catch {
        // older runtimes: fall through to the bundled Mozilla store
    }
    return [...tls.rootCertificates];
}

const CERT_ERROR = /CERT|SELF_SIGNED|ALTNAME|VERIFY|UNABLE_TO_GET_ISSUER|HOSTNAME/;

/** True for TLS errors caused by the upstream certificate (as opposed to network errors). */
export function isCertificateError(err: unknown): boolean {
    const code = (err as { code?: unknown } | null)?.code;
    return typeof code === "string" && CERT_ERROR.test(code);
}

export interface InterceptorOptions<T> {
    issuer: () => LeafIssuer | null;
    trustStore?: () => readonly string[];
    onRequest: (req: http.IncomingMessage, res: http.ServerResponse, target: T) => void;
    onUpgrade: (req: http.IncomingMessage, socket: Duplex, head: Buffer, target: T) => void;
    onIssued: (host: string, cert: LeafCert) => void;
    log: Logger;
}

export class Interceptor<T extends { host: string }> {
    private readonly server: http.Server;
    private readonly targets = new WeakMap<object, T>();
    private readonly contexts = new WeakMap<LeafCert, tls.SecureContext>();
    private upstream: { source: readonly string[]; context: tls.SecureContext } | null = null;
    private readonly trustStore: () => readonly string[];

    constructor(private readonly o: InterceptorOptions<T>) {
        const cached = defaultTrustStoreOnce();
        this.trustStore = o.trustStore ?? cached;
        this.server = http.createServer({ maxHeaderSize: 16 * 1024, requestTimeout: 60_000 });
        this.server.on("request", (req, res) => {
            const target = this.targets.get(req.socket);
            if (!target) {
                res.writeHead(500).end();
                return;
            }
            o.onRequest(req, res, target);
        });
        this.server.on("upgrade", (req, socket, head) => {
            const target = this.targets.get(req.socket);
            if (!target) {
                socket.destroy();
                return;
            }
            o.onUpgrade(req, socket, head, target);
        });
        this.server.on("clientError", (_err, socket) => socket.destroy());
    }

    /** Secure context for upstream connections, rebuilt only when the trust store changes. */
    upstreamContext(): tls.SecureContext {
        const source = this.trustStore();
        if (!this.upstream || this.upstream.source !== source) {
            this.upstream = { source, context: tls.createSecureContext({ ca: [...source] }) };
        }
        return this.upstream.context;
    }

    private contextFor(cert: LeafCert): tls.SecureContext {
        let ctx = this.contexts.get(cert);
        if (!ctx) {
            ctx = tls.createSecureContext({ key: cert.key, cert: cert.cert, minVersion: "TLSv1.2" });
            this.contexts.set(cert, ctx);
        }
        return ctx;
    }

    /** Terminate TLS on an established CONNECT socket and serve its requests through the proxy. */
    async intercept(socket: Duplex, head: Buffer, target: T): Promise<void> {
        const issuer = this.o.issuer();
        if (!issuer) {
            socket.destroy();
            return;
        }
        const { cert, issued } = await issuer.getOrIssue(target.host);
        if (issued) this.o.onIssued(target.host, cert);
        if (socket.destroyed) return;
        if (head.length) socket.unshift(head);
        const tlsSocket = new tls.TLSSocket(socket, {
            isServer: true,
            secureContext: this.contextFor(cert),
            ALPNProtocols: ["http/1.1"],
        });
        tlsSocket.on("error", (err) => {
            this.o.log.debug({ err, host: target.host }, "client TLS error (is the root CA installed?)");
            tlsSocket.destroy();
        });
        this.targets.set(tlsSocket, target);
        this.server.emit("connection", tlsSocket);
    }

    close(): void {
        this.server.close();
        this.server.closeAllConnections();
    }
}

let trustCache: readonly string[] | null = null;
function defaultTrustStoreOnce(): () => readonly string[] {
    return () => (trustCache ??= defaultTrustStore());
}
