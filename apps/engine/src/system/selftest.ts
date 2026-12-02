/**
 * DNS self-test before the host is pointed at the engine: the listener must answer the dashboard
 * hostname locally, and resolve a public name through an upstream (any answer except SERVFAIL /
 * REFUSED / a timeout counts: NXDOMAIN still proves resolution works).
 */
import { randomInt } from "node:crypto";
import dgram from "node:dgram";
import dnsPacket from "dns-packet";
import { rcodeName, rcodeOf } from "../dns/packet.js";

export async function askUdp(
    host: string,
    port: number,
    name: string,
    timeoutMs = 3000,
): Promise<{ rcode: string; answers: number } | null> {
    const id = randomInt(1, 65535);
    const query = dnsPacket.encode({
        type: "query",
        id,
        flags: dnsPacket.RECURSION_DESIRED,
        questions: [{ type: "A", name, class: "IN" }],
    });
    const sock = dgram.createSocket(host.includes(":") ? "udp6" : "udp4");
    try {
        return await new Promise((resolve) => {
            const timer = setTimeout(() => resolve(null), timeoutMs);
            sock.on("error", () => {
                clearTimeout(timer);
                resolve(null);
            });
            sock.on("message", (msg) => {
                try {
                    const p = dnsPacket.decode(msg);
                    if (p.id !== id) return;
                    clearTimeout(timer);
                    resolve({ rcode: rcodeName(rcodeOf(msg)), answers: p.answers?.length ?? 0 });
                } catch {
                    // ignore garbage
                }
            });
            sock.send(query, port, host);
        });
    } finally {
        sock.close();
    }
}

/** null when DNS through the engine on 127.0.0.1:<port> works, otherwise the reason. */
export async function dnsSelfTest(opts: {
    listenHost: string;
    port: number;
    dashboardHostname: string;
    probeName?: string;
    timeoutMs?: number;
}): Promise<string | null> {
    if (!["0.0.0.0", "127.0.0.1", "::", "localhost"].includes(opts.listenHost)) {
        return `the DNS listener is bound to ${opts.listenHost}, not to this host's loopback address`;
    }
    const local = await askUdp("127.0.0.1", opts.port, opts.dashboardHostname, opts.timeoutMs);
    if (!local) return "the DNS listener does not answer on 127.0.0.1";
    if (local.rcode !== "NOERROR" || local.answers === 0) {
        return `the DNS listener answered the dashboard name with ${local.rcode}`;
    }
    const probe = opts.probeName ?? "example.com";
    const remote = await askUdp("127.0.0.1", opts.port, probe, opts.timeoutMs);
    if (!remote) return `no answer for ${probe} (are the upstream DNS servers reachable?)`;
    if (remote.rcode === "SERVFAIL" || remote.rcode === "REFUSED") {
        return `resolving ${probe} failed with ${remote.rcode} (upstream DNS servers not working)`;
    }
    return null;
}
