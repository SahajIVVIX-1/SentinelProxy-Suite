/** Locally built answers: blocked names, refused clients, SafeSearch CNAMEs, the dashboard hostname. */
import { networkInterfaces } from "node:os";
import type { Answer, Packet } from "./packet.js";
import { RCODE, responseFlags } from "./packet.js";

export const BLOCK_TTL = 60;

export type BlockMode = "nxdomain" | "null_ip" | "block_page";

/** First non-internal IPv4 (and IPv6) address of this host, for block_page answers. */
export function detectLanIps(): { v4: string | null; v6: string | null } {
    let v4: string | null = null;
    let v6: string | null = null;
    for (const list of Object.values(networkInterfaces())) {
        for (const a of list ?? []) {
            if (a.internal) continue;
            if (a.family === "IPv4" && !v4 && !a.address.startsWith("169.254.")) v4 = a.address;
            if (a.family === "IPv6" && !v6 && !a.address.toLowerCase().startsWith("fe80")) v6 = a.address;
        }
    }
    return { v4, v6 };
}

function reply(query: Packet, rcode: number, answers: Answer[] = [], aa = false): Packet {
    return {
        type: "response",
        id: query.id ?? 0,
        flags: responseFlags(query.flags, rcode, aa ? 0x0400 : 0),
        questions: query.questions ?? [],
        answers,
        authorities: [],
        additionals: [],
    };
}

const address = (name: string, type: "A" | "AAAA", data: string, ttl = BLOCK_TTL): Answer =>
    ({ name, type, class: "IN", ttl, data }) as Answer;

/** Answer for a blocked question, per the block_response setting. */
export function blockedResponse(
    query: Packet,
    mode: BlockMode,
    lanIps: { v4: string | null; v6: string | null },
): Packet {
    const q = query.questions?.[0];
    if (!q || mode === "nxdomain") return reply(query, RCODE.NXDOMAIN);
    if (mode === "null_ip") {
        if (q.type === "A") return reply(query, RCODE.NOERROR, [address(q.name, "A", "0.0.0.0")]);
        if (q.type === "AAAA") return reply(query, RCODE.NOERROR, [address(q.name, "AAAA", "::")]);
        return reply(query, RCODE.NOERROR);
    }
    // block_page: point browsers at this host, which serves the block page (v1 behaviour).
    if (q.type === "A" && lanIps.v4) return reply(query, RCODE.NOERROR, [address(q.name, "A", lanIps.v4)]);
    if (q.type === "AAAA" && lanIps.v6)
        return reply(query, RCODE.NOERROR, [address(q.name, "AAAA", lanIps.v6)]);
    if (q.type === "A") return reply(query, RCODE.NOERROR, [address(q.name, "A", "0.0.0.0")]);
    return reply(query, RCODE.NOERROR); // NODATA for other types
}

export function refusedResponse(query: Packet): Packet {
    return reply(query, RCODE.REFUSED);
}

export function servfailResponse(query: Packet): Packet {
    return reply(query, RCODE.SERVFAIL);
}

export function notImplementedResponse(query: Packet): Packet {
    return reply(query, RCODE.NOTIMP);
}

/** The dashboard hostname resolves to this host (loopback clients get loopback). */
export function localHostResponse(query: Packet, ip: string | null): Packet {
    const q = query.questions![0]!;
    if (q.type === "A" && ip && !ip.includes(":"))
        return reply(query, RCODE.NOERROR, [address(q.name, "A", ip)], true);
    if (q.type === "AAAA" && ip && ip.includes(":"))
        return reply(query, RCODE.NOERROR, [address(q.name, "AAAA", ip)], true);
    return reply(query, RCODE.NOERROR, [], true);
}

/** in-addr.arpa name for an IPv4 address ("192.168.1.5" → "5.1.168.192.in-addr.arpa"). */
export function reverseName(ipv4: string): string {
    return `${ipv4.split(".").reverse().join(".")}.in-addr.arpa`;
}

/** PTR for this host (127.0.0.1 and its LAN IPv4) → the dashboard hostname, as v1 did. */
export function localPtrResponse(query: Packet, hostname: string): Packet {
    const q = query.questions![0]!;
    return reply(
        query,
        RCODE.NOERROR,
        [{ name: q.name, type: "PTR", class: "IN", ttl: BLOCK_TTL, data: hostname } as Answer],
        true,
    );
}

/**
 * SafeSearch: CNAME the question to the provider's safe host, plus that host's A/AAAA answers when the
 * caller could resolve them (otherwise the client follows the CNAME itself).
 */
export function rewriteResponse(query: Packet, target: string, targetAnswers: Answer[]): Packet {
    const q = query.questions![0]!;
    const cname = { name: q.name, type: "CNAME", class: "IN", ttl: 300, data: target } as Answer;
    const follow = targetAnswers.filter((a) => a.type === q.type || a.type === "CNAME");
    return reply(query, RCODE.NOERROR, [cname, ...follow]);
}
