/** A minimal WebSocket client over any duplex (tests only): handshake, masked text frames, frame reader. */
import { randomBytes } from "node:crypto";
import type { Duplex } from "node:stream";

export interface MiniWs {
    status: number;
    headers: string;
    send(text: string): void;
    next(timeoutMs?: number): Promise<string>;
    close(): void;
}

export function wsHandshake(socket: Duplex, path: string, headers: Record<string, string>): Promise<MiniWs> {
    const key = randomBytes(16).toString("base64");
    const lines = [
        `GET ${path} HTTP/1.1`,
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Key: ${key}`,
        "Sec-WebSocket-Version: 13",
        ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
    ];
    socket.write(`${lines.join("\r\n")}\r\n\r\n`);
    return new Promise((resolve, reject) => {
        let buf = Buffer.alloc(0);
        const frames: string[] = [];
        const waiters: Array<(s: string) => void> = [];
        let head: string | null = null;
        const parse = () => {
            for (;;) {
                if (buf.length < 2) return;
                let len = buf[1]! & 0x7f;
                let off = 2;
                if (len === 126) {
                    if (buf.length < 4) return;
                    len = buf.readUInt16BE(2);
                    off = 4;
                } else if (len === 127) {
                    if (buf.length < 10) return;
                    len = Number(buf.readBigUInt64BE(2));
                    off = 10;
                }
                if (buf.length < off + len) return;
                const opcode = buf[0]! & 0x0f;
                const payload = buf.subarray(off, off + len).toString();
                buf = buf.subarray(off + len);
                if (opcode === 1) {
                    const w = waiters.shift();
                    if (w) w(payload);
                    else frames.push(payload);
                }
            }
        };
        socket.on("data", (chunk: Buffer) => {
            buf = Buffer.concat([buf, chunk]);
            if (head === null) {
                const end = buf.indexOf("\r\n\r\n");
                if (end < 0) return;
                head = buf.subarray(0, end).toString("latin1");
                buf = buf.subarray(end + 4);
                const status = Number(head.slice(9, 12));
                resolve({
                    status,
                    headers: head,
                    send(text) {
                        const payload = Buffer.from(text);
                        const mask = randomBytes(4);
                        const len = payload.length;
                        const header =
                            len < 126
                                ? Buffer.from([0x81, 0x80 | len])
                                : Buffer.from([0x81, 0x80 | 126, len >> 8, len & 0xff]);
                        const masked = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]!));
                        socket.write(Buffer.concat([header, mask, masked]));
                    },
                    next(timeoutMs = 5000) {
                        const ready = frames.shift();
                        if (ready !== undefined) return Promise.resolve(ready);
                        return new Promise((res, rej) => {
                            const t = setTimeout(() => rej(new Error("no WebSocket frame")), timeoutMs);
                            waiters.push((s) => {
                                clearTimeout(t);
                                res(s);
                            });
                        });
                    },
                    close() {
                        socket.destroy();
                    },
                });
            }
            parse();
        });
        socket.on("error", reject);
    });
}
