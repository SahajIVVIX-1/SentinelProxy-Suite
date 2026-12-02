/**
 * Destination guards for the proxy (AUDIT #25).
 *  - Only ports from proxy.allowed_connect_ports.
 *  - The destination is resolved ONCE, and the proxy connects to exactly that address. A name that
 *    resolves to loopback, private, link-local, multicast or unspecified space is refused unless
 *    proxy.block_private_destinations is false. Because the checked address is the one used, a DNS
 *    rebinding answer that changes between check and connect cannot slip through.
 */
import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";

export interface ResolvedAddress {
    address: string;
    family: 4 | 6;
}

export type Resolve = (host: string) => Promise<ResolvedAddress[]>;

export const systemResolve: Resolve = async (host) =>
    (await lookup(host, { all: true, order: "verbatim" })).map((a) => ({
        address: a.address,
        family: a.family === 6 ? 6 : 4,
    }));

const RESTRICTED: Array<[string, number, "ipv4" | "ipv6", string]> = [
    ["0.0.0.0", 8, "ipv4", "unspecified"],
    ["10.0.0.0", 8, "ipv4", "private"],
    ["100.64.0.0", 10, "ipv4", "private"], // carrier-grade NAT
    ["127.0.0.0", 8, "ipv4", "loopback"],
    ["169.254.0.0", 16, "ipv4", "link-local"],
    ["172.16.0.0", 12, "ipv4", "private"],
    ["192.0.0.0", 24, "ipv4", "private"],
    ["192.168.0.0", 16, "ipv4", "private"],
    ["198.18.0.0", 15, "ipv4", "private"], // benchmarking
    ["224.0.0.0", 4, "ipv4", "multicast"],
    ["240.0.0.0", 4, "ipv4", "reserved"], // includes 255.255.255.255
    ["::", 128, "ipv6", "unspecified"],
    ["::1", 128, "ipv6", "loopback"],
    ["fc00::", 7, "ipv6", "private"],
    ["fe80::", 10, "ipv6", "link-local"],
    ["ff00::", 8, "ipv6", "multicast"],
];
const LISTS = RESTRICTED.map(([addr, bits, family, kind]) => {
    const list = new BlockList();
    list.addSubnet(addr, bits, family);
    return { list, family, kind };
});

/** The kind of restricted address ("loopback", "private", ...), or null for a public address. */
export function restrictedKind(ip: string): string | null {
    let addr = ip.startsWith("[") ? ip.slice(1, -1) : ip;
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(addr);
    if (mapped) addr = mapped[1]!;
    const family = isIP(addr);
    if (!family) return "invalid";
    const type = family === 4 ? "ipv4" : "ipv6";
    for (const { list, family: f, kind } of LISTS) if (f === type && list.check(addr, type)) return kind;
    return null;
}

export type DestinationErrorCode = "bad_host" | "port_not_allowed" | "resolve_failed" | "private_destination";

export class DestinationError extends Error {
    constructor(
        readonly code: DestinationErrorCode,
        message: string,
    ) {
        super(message);
        this.name = "DestinationError";
    }
}

export interface DestinationPolicy {
    allowedPorts: ReadonlySet<number>;
    blockPrivateDestinations: boolean;
}

const HOST_RE = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*\.?$/i;

/** Validate the port, resolve the host once and check the address that will be used. */
export async function resolveDestination(
    host: string,
    port: number,
    policy: DestinationPolicy,
    resolve: Resolve = systemResolve,
): Promise<ResolvedAddress> {
    const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
    const literal = isIP(bare);
    if (!literal && !HOST_RE.test(bare)) throw new DestinationError("bad_host", `invalid host name`);
    if (!Number.isInteger(port) || !policy.allowedPorts.has(port)) {
        throw new DestinationError("port_not_allowed", `port ${port} is not an allowed destination port`);
    }
    let chosen: ResolvedAddress | undefined;
    if (literal) chosen = { address: bare, family: literal === 6 ? 6 : 4 };
    else {
        let answers: ResolvedAddress[];
        try {
            answers = await resolve(bare);
        } catch (err) {
            throw new DestinationError(
                "resolve_failed",
                `cannot resolve ${bare}: ${err instanceof Error ? err.message : String(err)}`,
            );
        }
        chosen = answers[0];
        if (!chosen) throw new DestinationError("resolve_failed", `no address for ${bare}`);
    }
    if (policy.blockPrivateDestinations) {
        const kind = restrictedKind(chosen.address);
        if (kind) {
            throw new DestinationError(
                "private_destination",
                `${bare} resolves to a ${kind} address (${chosen.address}); private destinations are blocked`,
            );
        }
    }
    return chosen;
}
