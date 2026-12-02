/**
 * DNS listeners: UDP and TCP (RFC 7766, AUDIT #39) on one address and port. Each message goes to a
 * handler; undecodable messages get FORMERR and never crash the server. UDP answers larger than the
 * client's limit are replaced by a truncated (TC) answer so the client retries over TCP.
 */
import dgram from "node:dgram";
import net from "node:net";
import type { Logger } from "../util/log.js";
import { clientUdpLimit, decode, encode, formerr, type Packet, truncated } from "./packet.js";

export interface ClientInfo {
    ip: string;
    port: number;
    transport: "udp" | "tcp";
}

/** Return the response bytes (already carrying the query's ID), or null to stay silent. */
export type DnsHandler = (query: Packet, raw: Buffer, client: ClientInfo) => Promise<Buffer | null>;

export interface DnsServerStats {
    udpQueries: number;
    tcpQueries: number;
    formerr: number;
    truncated: number;
    handlerErrors: number;
}

const TCP_IDLE_MS = 10_000;
const MAX_TCP_CONNECTIONS = 256;

export class DnsServer {
    private udp: dgram.Socket | null = null;
    private tcp: net.Server | null = null;
    private readonly connections = new Set<net.Socket>();
    readonly stats: DnsServerStats = {
        udpQueries: 0,
        tcpQueries: 0,
        formerr: 0,
        truncated: 0,
        handlerErrors: 0,
    };

    constructor(
        private readonly handler: DnsHandler,
        private readonly log: Logger,
    ) {}

    get listening(): boolean {
        return this.udp !== null && this.tcp !== null;
    }

    address(): { host: string; port: number } | null {
        const a = this.udp?.address();
        return a ? { host: a.address, port: a.port } : null;
    }

    async start(host: string, port: number): Promise<void> {
        const type = net.isIPv6(host) ? "udp6" : "udp4";
        const udp = dgram.createSocket({ type, reuseAddr: false });
        udp.on("message", (msg, rinfo) => void this.onUdp(udp, msg, rinfo));
        udp.on("error", (err) => this.log.error({ err }, "udp listener error"));
        await new Promise<void>((resolve, reject) => {
            udp.once("error", reject);
            udp.bind(port, host, () => {
                udp.off("error", reject);
                resolve();
            });
        });
        const boundPort = udp.address().port; // port 0 → the same random port for TCP
        const tcp = net.createServer((socket) => this.onTcp(socket));
        tcp.maxConnections = MAX_TCP_CONNECTIONS;
        try {
            await new Promise<void>((resolve, reject) => {
                tcp.once("error", reject);
                tcp.listen(boundPort, host, () => {
                    tcp.off("error", reject);
                    resolve();
                });
            });
        } catch (err) {
            udp.close();
            throw err;
        }
        tcp.on("error", (err) => this.log.error({ err }, "tcp listener error"));
        this.udp = udp;
        this.tcp = tcp;
        this.log.info({ host, port: boundPort }, "dns listening (udp+tcp)");
    }

    async stop(): Promise<void> {
        const udp = this.udp;
        const tcp = this.tcp;
        this.udp = null;
        this.tcp = null;
        for (const s of this.connections) s.destroy();
        this.connections.clear();
        await Promise.all([
            udp ? new Promise<void>((r) => udp.close(() => r())) : Promise.resolve(),
            tcp ? new Promise<void>((r) => tcp.close(() => r())) : Promise.resolve(),
        ]);
    }

    private async answer(
        raw: Buffer,
        client: ClientInfo,
    ): Promise<{ response: Buffer | null; query: Packet | null }> {
        let query: Packet;
        try {
            query = decode(raw);
            if (query.type !== "query") throw new Error("not a query");
        } catch {
            this.stats.formerr++;
            return { response: formerr(raw), query: null };
        }
        try {
            return { response: await this.handler(query, raw, client), query };
        } catch (err) {
            this.stats.handlerErrors++;
            this.log.error({ err }, "dns handler failed");
            return { response: null, query };
        }
    }

    private async onUdp(sock: dgram.Socket, msg: Buffer, rinfo: dgram.RemoteInfo): Promise<void> {
        this.stats.udpQueries++;
        const { response, query } = await this.answer(msg, {
            ip: rinfo.address,
            port: rinfo.port,
            transport: "udp",
        });
        if (!response) return;
        let out = response;
        if (query && out.length > clientUdpLimit(query)) {
            this.stats.truncated++;
            out = truncated(query);
        }
        sock.send(out, rinfo.port, rinfo.address, () => {
            /* best effort */
        });
    }

    private onTcp(socket: net.Socket): void {
        this.connections.add(socket);
        socket.setTimeout(TCP_IDLE_MS, () => socket.destroy());
        socket.on("close", () => this.connections.delete(socket));
        socket.on("error", () => socket.destroy());
        let acc = Buffer.alloc(0);
        let chain = Promise.resolve();
        socket.on("data", (chunk: Buffer) => {
            acc = Buffer.concat([acc, chunk]);
            while (acc.length >= 2) {
                const len = acc.readUInt16BE(0);
                if (acc.length < len + 2) break;
                const msg = Buffer.from(acc.subarray(2, len + 2));
                acc = acc.subarray(len + 2);
                this.stats.tcpQueries++;
                // answer in order on this connection
                chain = chain.then(async () => {
                    const { response } = await this.answer(msg, {
                        ip: socket.remoteAddress ?? "0.0.0.0",
                        port: socket.remotePort ?? 0,
                        transport: "tcp",
                    });
                    if (response && !socket.destroyed) {
                        socket.write(
                            Buffer.concat([
                                Buffer.from([response.length >> 8, response.length & 0xff]),
                                response,
                            ]),
                        );
                    }
                });
            }
        });
    }
}

export { encode };
