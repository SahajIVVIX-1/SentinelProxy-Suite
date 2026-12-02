/** Small helpers around dns-packet (header flags, rcodes, FORMERR for undecodable queries). */
import dnsPacket, { type Packet, type Answer } from "dns-packet";

export type { Packet, Answer };
export const { RECURSION_DESIRED, RECURSION_AVAILABLE, TRUNCATED_RESPONSE } = dnsPacket;

export const RCODE = {
    NOERROR: 0,
    FORMERR: 1,
    SERVFAIL: 2,
    NXDOMAIN: 3,
    NOTIMP: 4,
    REFUSED: 5,
} as const;
export type RcodeName = keyof typeof RCODE;

export function rcodeOf(buf: Buffer): number {
    return buf.length >= 4 ? buf.readUInt16BE(2) & 0x0f : RCODE.SERVFAIL;
}

export function rcodeName(code: number): string {
    return (Object.entries(RCODE).find(([, v]) => v === code)?.[0] as string | undefined) ?? `RCODE${code}`;
}

/** Flags for a response: QR is added by dns-packet; keep opcode + RD, set RA and the rcode. */
export function responseFlags(queryFlags: number | undefined, rcode: number, extra = 0): number {
    const opcode = (queryFlags ?? 0) & 0x7800;
    const rd = (queryFlags ?? 0) & RECURSION_DESIRED;
    return opcode | rd | RECURSION_AVAILABLE | extra | (rcode & 0x0f);
}

/** FORMERR for a message we could not decode: echo the ID (and opcode) if the header is there. */
export function formerr(raw: Buffer): Buffer | null {
    if (raw.length < 12) return null;
    const out = Buffer.alloc(12);
    raw.copy(out, 0, 0, 2); // ID
    const flags = raw.readUInt16BE(2);
    out.writeUInt16BE(0x8000 | (flags & 0x7800) | RCODE.FORMERR, 2); // QR + opcode + FORMERR
    return out;
}

/** Copy of `raw` with the transaction ID replaced. */
export function withId(raw: Buffer, id: number): Buffer {
    const out = Buffer.from(raw);
    out.writeUInt16BE(id, 0);
    return out;
}

/** A response that only says "truncated, retry over TCP" (header + question). */
export function truncated(query: Packet): Buffer {
    return dnsPacket.encode({
        type: "response",
        id: query.id ?? 0,
        flags: responseFlags(query.flags, RCODE.NOERROR, TRUNCATED_RESPONSE),
        questions: query.questions ?? [],
        answers: [],
        authorities: [],
        additionals: [],
    });
}

/** The EDNS UDP payload size a client advertised, else 512 (RFC 1035). */
export function clientUdpLimit(query: Packet): number {
    const opt = (query.additionals ?? []).find((a) => a.type === "OPT") as
        { udpPayloadSize?: number } | undefined;
    return Math.max(512, Math.min(opt?.udpPayloadSize ?? 512, 4096));
}

export function encode(packet: Packet): Buffer {
    return dnsPacket.encode(packet);
}

export function decode(buf: Buffer): Packet {
    return dnsPacket.decode(buf);
}
