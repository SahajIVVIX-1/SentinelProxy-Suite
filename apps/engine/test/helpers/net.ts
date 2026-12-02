/** Test helpers: temporary CAs, self-signed certificates, local HTTP(S)/WebSocket servers, proxy clients. */
import { createHash, generateKeyPairSync } from "node:crypto";
import http from "node:http";
import net from "node:net";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import forge from "node-forge";
import { caFilePaths, generateRootCa, loadRootCa } from "../../src/certs/ca.js";
import { LeafIssuer } from "../../src/certs/leaf.js";

export const TEST_PASSPHRASE = "test-ca-passphrase-0123456789";

/** A temporary root CA (never the real one in data/certs) and an issuer for it. */
export async function makeCa(dir: string): Promise<{ certPem: string; issuer: LeafIssuer }> {
    await generateRootCa({ dir, passphrase: TEST_PASSPHRASE });
    const ca = await loadRootCa({ ...caFilePaths(dir), passphrase: TEST_PASSPHRASE });
    return { certPem: ca.certPem, issuer: new LeafIssuer({ caCert: ca.cert, caKey: ca.key }) };
}

/** A self-signed server certificate (no CA). */
export function selfSigned(host: string): { key: string; cert: string } {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", {
        modulusLength: 2048,
        publicKeyEncoding: { type: "spki", format: "pem" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const cert = forge.pki.createCertificate();
    cert.publicKey = forge.pki.publicKeyFromPem(publicKey);
    cert.serialNumber = "01";
    cert.validity.notBefore = new Date(Date.now() - 3600_000);
    cert.validity.notAfter = new Date(Date.now() + 86400_000);
    const attrs = [{ name: "commonName", value: host }];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.setExtensions([{ name: "subjectAltName", altNames: [{ type: 2, value: host }] }]);
    cert.sign(forge.pki.privateKeyFromPem(privateKey), forge.md.sha256.create());
    return { key: privateKey, cert: forge.pki.certificateToPem(cert) };
}

export interface Seen {
    method: string;
    url: string;
    headers: http.IncomingHttpHeaders;
    body: string;
}

/** Answers every request with JSON describing it; echoes raw bytes after a WebSocket-style 101. */
export function echoHandler(seen: Seen[]) {
    return (req: http.IncomingMessage, res: http.ServerResponse) => {
        let body = "";
        req.on("data", (c: Buffer) => (body += c.toString()));
        req.on("end", () => {
            seen.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body });
            const out = JSON.stringify({
                ok: true,
                method: req.method,
                url: req.url,
                host: req.headers.host,
            });
            res.writeHead(200, {
                "content-type": "application/json",
                connection: "keep-alive, x-upstream-private",
                "x-upstream-private": "1",
                "x-hop": "1",
            });
            res.end(out);
        });
    };
}

export function upgradeEcho(req: http.IncomingMessage, socket: Duplex, head: Buffer): void {
    const key = String(req.headers["sec-websocket-key"] ?? "");
    const accept = createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
    socket.write(
        `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    if (head.length) socket.write(head);
    socket.pipe(socket); // echo
}

export async function listen<T extends net.Server>(server: T, host = "127.0.0.1"): Promise<number> {
    await new Promise<void>((r) => server.listen(0, host, r));
    return (server.address() as net.AddressInfo).port;
}

export async function closeServer(server: net.Server): Promise<void> {
    if (!server.listening) return;
    const done = new Promise<void>((r) => server.close(() => r()));
    (server as http.Server).closeAllConnections?.();
    await done;
}

export interface Reply {
    status: number;
    headers: http.IncomingHttpHeaders;
    body: string;
}

/** An absolute-form request through the proxy. */
export function viaProxy(
    proxyPort: number,
    url: string,
    opts: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<Reply> {
    return new Promise((resolve, reject) => {
        const req = http.request(
            {
                host: "127.0.0.1",
                port: proxyPort,
                method: opts.method ?? "GET",
                path: url,
                headers: opts.headers,
                agent: false,
            },
            (res) => {
                let body = "";
                res.on("data", (c: Buffer) => (body += c.toString()));
                res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
            },
        );
        req.on("error", reject);
        req.end(opts.body);
    });
}

/** CONNECT through the proxy; resolves with the status line and the raw socket. */
export function connectVia(
    proxyPort: number,
    authority: string,
): Promise<{ status: number; socket: net.Socket; text: string }> {
    return new Promise((resolve, reject) => {
        const socket = net.connect(proxyPort, "127.0.0.1", () => {
            socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
        });
        let buf = "";
        const onData = (c: Buffer) => {
            buf += c.toString("latin1");
            const end = buf.indexOf("\r\n\r\n");
            if (end < 0) return;
            socket.off("data", onData);
            const status = Number(buf.slice(9, 12));
            const rest = Buffer.from(buf.slice(end + 4), "latin1");
            if (rest.length) socket.unshift(rest);
            resolve({ status, socket, text: buf });
        };
        socket.on("data", onData);
        socket.on("error", reject);
        socket.on("end", () => resolve({ status: Number(buf.slice(9, 12)) || 0, socket, text: buf }));
    });
}

/** HTTPS request over an established (CONNECT) socket. */
export function httpsOver(
    socket: net.Socket,
    host: string,
    ca: string[],
    path = "/",
    opts: { method?: string; headers?: Record<string, string> } = {},
): Promise<Reply & { peerIssuer: string; peerCert: tls.PeerCertificate }> {
    return new Promise((resolve, reject) => {
        const tlsSocket = tls.connect({ socket, servername: host, ca, ALPNProtocols: ["http/1.1"] });
        tlsSocket.on("error", reject);
        tlsSocket.on("secureConnect", () => {
            const peerCert = tlsSocket.getPeerCertificate();
            // plain http.request over the already-encrypted socket: no agent, no DNS, no new connection
            const req = http.request(
                {
                    path,
                    method: opts.method ?? "GET",
                    headers: { host, ...opts.headers },
                    createConnection: () => tlsSocket,
                },
                (res) => {
                    let body = "";
                    res.on("data", (c: Buffer) => (body += c.toString()));
                    res.on("end", () =>
                        resolve({
                            status: res.statusCode ?? 0,
                            headers: res.headers,
                            body,
                            peerIssuer: String(peerCert.issuer?.CN ?? peerCert.issuer?.O ?? ""),
                            peerCert,
                        }),
                    );
                },
            );
            req.on("error", reject);
            req.end();
        });
    });
}

/** Send an upgrade request on a socket; resolve with the response head and a function to echo-test. */
export function upgradeOn(
    socket: Duplex,
    path: string,
    host: string,
): Promise<{ status: number; echo: (s: string) => Promise<string> }> {
    return new Promise((resolve, reject) => {
        socket.write(
            `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
                `Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`,
        );
        let buf = "";
        const onData = (c: Buffer) => {
            buf += c.toString("latin1");
            const end = buf.indexOf("\r\n\r\n");
            if (end < 0) return;
            socket.off("data", onData);
            const status = Number(buf.slice(9, 12));
            resolve({
                status,
                echo: (s) =>
                    new Promise((r) => {
                        socket.once("data", (d: Buffer) => r(d.toString()));
                        socket.write(s);
                    }),
            });
        };
        socket.on("data", onData);
        socket.on("error", reject);
    });
}
