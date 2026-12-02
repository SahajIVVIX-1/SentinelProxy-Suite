/** A programmable upstream DNS server (UDP + TCP on the same random port) for tests and benchmarks. */
import dgram from "node:dgram";
import net from "node:net";
import dnsPacket, { type Packet } from "dns-packet";

export type UpstreamBehaviour = (query: Packet, transport: "udp" | "tcp") => Packet | null | "drop";

export interface FakeUpstream {
    port: number;
    address: string;
    queries: Array<{ name: string; type: string; transport: "udp" | "tcp" }>;
    udp: dgram.Socket;
    setBehaviour(b: UpstreamBehaviour): void;
    close(): Promise<void>;
}

/** Default: A → 192.0.2.<n>, AAAA → 2001:db8::1, "nx.*" → NXDOMAIN with SOA, "fail.*" → SERVFAIL. */
export const defaultBehaviour: UpstreamBehaviour = (q) => {
    const question = q.questions![0]!;
    const base = {
        type: "response" as const,
        id: q.id,
        questions: q.questions,
        authorities: [],
        additionals: [],
    };
    if (question.name.startsWith("nx.")) {
        return {
            ...base,
            flags: dnsPacket.RECURSION_AVAILABLE | 3,
            answers: [],
            authorities: [
                {
                    name: "example",
                    type: "SOA",
                    ttl: 900,
                    class: "IN",
                    data: {
                        mname: "ns.example",
                        rname: "host.example",
                        serial: 1,
                        refresh: 3600,
                        retry: 600,
                        expire: 86400,
                        minimum: 300,
                    },
                } as never,
            ],
        };
    }
    if (question.name.startsWith("fail."))
        return { ...base, flags: dnsPacket.RECURSION_AVAILABLE | 2, answers: [] };
    const answers =
        question.type === "A"
            ? [{ name: question.name, type: "A", ttl: 120, class: "IN", data: "192.0.2.10" }]
            : question.type === "AAAA"
              ? [{ name: question.name, type: "AAAA", ttl: 120, class: "IN", data: "2001:db8::1" }]
              : [];
    return { ...base, flags: dnsPacket.RECURSION_AVAILABLE, answers: answers as never };
};

export async function startFakeUpstream(
    behaviour: UpstreamBehaviour = defaultBehaviour,
): Promise<FakeUpstream> {
    let current = behaviour;
    const queries: FakeUpstream["queries"] = [];
    const udp = dgram.createSocket("udp4");
    udp.on("message", (msg, rinfo) => {
        let q: Packet;
        try {
            q = dnsPacket.decode(msg);
        } catch {
            return;
        }
        const question = q.questions?.[0];
        if (question) queries.push({ name: question.name, type: question.type, transport: "udp" });
        const r = current(q, "udp");
        if (r && r !== "drop") udp.send(dnsPacket.encode(r), rinfo.port, rinfo.address);
    });
    await new Promise<void>((resolve) => udp.bind(0, "127.0.0.1", () => resolve()));
    const port = udp.address().port;
    const tcp = net.createServer((socket) => {
        let acc = Buffer.alloc(0);
        socket.on("data", (chunk: Buffer) => {
            acc = Buffer.concat([acc, chunk]);
            while (acc.length >= 2) {
                const len = acc.readUInt16BE(0);
                if (acc.length < len + 2) break;
                const q = dnsPacket.decode(acc.subarray(2, len + 2));
                acc = acc.subarray(len + 2);
                const question = q.questions?.[0];
                if (question) queries.push({ name: question.name, type: question.type, transport: "tcp" });
                const r = current(q, "tcp");
                if (r && r !== "drop") socket.write(dnsPacket.streamEncode(r));
            }
        });
        socket.on("error", () => {});
    });
    await new Promise<void>((resolve) => tcp.listen(port, "127.0.0.1", () => resolve()));
    return {
        port,
        address: "127.0.0.1",
        queries,
        udp,
        setBehaviour: (b) => {
            current = b;
        },
        close: async () => {
            await new Promise<void>((r) => udp.close(() => r()));
            await new Promise<void>((r) => tcp.close(() => r()));
        },
    };
}

/** Send one query over UDP and wait for the answer. */
export function udpAsk(
    port: number,
    packet: Packet | Buffer,
    host = "127.0.0.1",
    timeoutMs = 3000,
): Promise<Buffer> {
    const sock = dgram.createSocket("udp4");
    const buf = Buffer.isBuffer(packet) ? packet : dnsPacket.encode(packet);
    return new Promise((resolve, reject) => {
        const t = setTimeout(() => {
            sock.close();
            reject(new Error("udp timeout"));
        }, timeoutMs);
        sock.on("message", (msg) => {
            clearTimeout(t);
            sock.close();
            resolve(msg);
        });
        sock.send(buf, port, host);
    });
}

export function tcpAsk(
    port: number,
    packet: Packet | Buffer,
    host = "127.0.0.1",
    timeoutMs = 3000,
): Promise<Buffer> {
    const body = Buffer.isBuffer(packet) ? packet : dnsPacket.encode(packet);
    return new Promise((resolve, reject) => {
        const s = net.connect({ host, port });
        let acc = Buffer.alloc(0);
        const t = setTimeout(() => {
            s.destroy();
            reject(new Error("tcp timeout"));
        }, timeoutMs);
        s.on("connect", () =>
            s.write(Buffer.concat([Buffer.from([body.length >> 8, body.length & 0xff]), body])),
        );
        s.on("data", (c: Buffer) => {
            acc = Buffer.concat([acc, c]);
            if (acc.length >= 2 && acc.length >= acc.readUInt16BE(0) + 2) {
                clearTimeout(t);
                s.destroy();
                resolve(acc.subarray(2, acc.readUInt16BE(0) + 2));
            }
        });
        s.on("error", reject);
    });
}

let nextId = 1;
export function query(name: string, type = "A", extra: Partial<Packet> = {}): Packet {
    return {
        type: "query",
        id: nextId++ & 0xffff,
        flags: dnsPacket.RECURSION_DESIRED,
        questions: [{ name, type: type as never, class: "IN" }],
        ...extra,
    };
}
