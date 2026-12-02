/**
 * A ConfigSnapshot from the API compiled into lookup structures. A new CompiledConfig is built off to
 * the side and swapped in as one object, so a query never sees half of an update.
 */
import { BlockList, isIP } from "node:net";
import type { components } from "../control/api-schema.js";
import { compileSchedule, type CompiledSchedule } from "../policy/schedule.js";
import { normalizeQname } from "../policy/rules.js";
import { PORTS } from "./ports.js";

export type ConfigSnapshot = components["schemas"]["ConfigSnapshot"];
type Profile = components["schemas"]["ProfileOut"];

export interface CompiledProfile {
    id: number;
    name: string;
    safeSearch: boolean;
    blockTrackers: boolean;
    blockSuspiciousTlds: boolean;
    blockedDomains: Set<string>;
    schedule: CompiledSchedule;
    outOfScheduleAction: "allow" | "block";
}

export interface DeviceRule {
    profile: CompiledProfile | null;
    privacyShield: boolean;
    label: string;
}

export interface Upstream {
    id: number;
    name: string;
    address: string;
    port: number;
}

export interface CompiledConfig {
    version: number;
    dns: {
        enabled: boolean;
        listenPort: number;
        blockResponse: "nxdomain" | "null_ip" | "block_page";
        cache: { enabled: boolean; maxEntries: number; minTtl: number; maxTtl: number };
        queryLogging: boolean;
        upstreams: Upstream[];
    };
    safeSearch: { enabled: boolean; rewrites: Map<string, string> };
    profiles: Map<number, CompiledProfile>;
    byMac: Map<string, DeviceRule>;
    byIp: Map<string, DeviceRule>;
    adaptive: { trackerKeywords: string[]; suspiciousTlds: string[] };
    access: {
        mode: "lan_open" | "allowlist";
        cidrs: BlockList;
        allowedMacs: Set<string>;
    };
    proxy: {
        enabled: boolean;
        port: number;
        tlsInterception: boolean;
        /** Hosts (and their subdomains) tunnelled without interception. */
        noIntercept: Set<string>;
        allowedPorts: Set<number>;
        blockPrivateDestinations: boolean;
        logMode: "host_only" | "full_url";
        safeSearch: boolean;
    };
    /** The HTTPS dashboard gateway (also on 443/80 with useStandardPorts; needed for block_page). */
    gateway: { httpsPort: number; httpPort: number; useStandardPorts: boolean };
    host: {
        setSystemDns: boolean;
        setSystemProxy: boolean;
        killSwitch: "off" | "proxy_only" | "full";
        failMode: "fail_open" | "fail_closed";
    };
    dashboardHostname: string;
    raw: ConfigSnapshot;
}

function compileProfile(p: Profile): CompiledProfile {
    return {
        id: p.id,
        name: p.name,
        safeSearch: p.safe_search,
        blockTrackers: p.block_trackers,
        blockSuspiciousTlds: p.block_suspicious_tlds,
        blockedDomains: new Set(p.blocked_domains.map(normalizeQname)),
        schedule: compileSchedule(p.schedule ?? {}, p.timezone || "Asia/Kolkata"),
        outOfScheduleAction: p.out_of_schedule_action === "allow" ? "allow" : "block",
    };
}

/** Parse "a.b.c.d/n" or "x::/n" into a BlockList (net.BlockList handles both families). */
export function cidrList(cidrs: readonly string[]): BlockList {
    const list = new BlockList();
    for (const cidr of cidrs) {
        const [addr, bits] = cidr.split("/");
        const family = isIP(addr ?? "");
        if (!family) continue;
        const prefix = bits === undefined ? (family === 4 ? 32 : 128) : Number(bits);
        list.addSubnet(addr!, prefix, family === 4 ? "ipv4" : "ipv6");
    }
    return list;
}

export const DEFAULT_CLIENT_CIDRS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
];

/** True when the host or one of its parent domains is in the set. */
export function suffixIn(set: ReadonlySet<string>, host: string): boolean {
    if (set.size === 0) return false;
    let h = host;
    for (;;) {
        if (set.has(h)) return true;
        const dot = h.indexOf(".");
        if (dot < 0) return false;
        h = h.slice(dot + 1);
    }
}

/** Throws if the snapshot is unusable (the caller keeps the previous configuration). */
export function compileConfig(snapshot: ConfigSnapshot): CompiledConfig {
    const dns = snapshot.dns.settings;
    const profiles = new Map(snapshot.policies.profiles.map((p) => [p.id, compileProfile(p)]));
    const byMac = new Map<string, DeviceRule>();
    const byIp = new Map<string, DeviceRule>();
    for (const a of snapshot.policies.assignments) {
        const rule: DeviceRule = {
            profile: profiles.get(a.profile_id) ?? null,
            privacyShield: a.privacy_shield,
            label: a.label,
        };
        if (a.mac) byMac.set(a.mac.toLowerCase(), rule);
        if (a.ip) byIp.set(a.ip, rule);
    }
    const upstreams = snapshot.dns.upstreams
        .filter((u) => u.enabled && u.selected && (u.protocol ?? "udp") === "udp")
        .map((u) => ({ id: u.id, name: u.name, address: u.address, port: u.port }));
    const system = snapshot.system;
    const proxy = snapshot.proxy;
    // a cached snapshot from before the gateway section existed still compiles (defaults)
    const gateway: Partial<ConfigSnapshot["gateway"]> = snapshot.gateway ?? {};
    return {
        version: snapshot.version,
        dns: {
            enabled: dns.enabled ?? true,
            listenPort: dns.listen_port ?? 53,
            blockResponse: dns.block_response ?? "block_page",
            cache: {
                enabled: dns.cache_enabled ?? true,
                maxEntries: dns.cache_max_entries ?? 10_000,
                minTtl: dns.cache_min_ttl_seconds ?? 0,
                maxTtl: dns.cache_max_ttl_seconds ?? 86_400,
            },
            queryLogging: dns.query_logging ?? true,
            upstreams,
        },
        safeSearch: {
            enabled: snapshot.safesearch.enabled,
            rewrites: new Map(
                snapshot.safesearch.rewrites
                    .filter((r) => r.enabled)
                    .map((r) => [r.host.toLowerCase(), r.target]),
            ),
        },
        profiles,
        byMac,
        byIp,
        adaptive: {
            trackerKeywords: snapshot.adaptive.settings.tracker_keywords ?? [],
            suspiciousTlds: snapshot.adaptive.settings.suspicious_tlds ?? [],
        },
        access: {
            mode: system.access_mode ?? "lan_open",
            cidrs: cidrList(system.allowed_client_cidrs ?? DEFAULT_CLIENT_CIDRS),
            allowedMacs: new Set((snapshot.access?.allowed_macs ?? []).map((m) => m.toLowerCase())),
        },
        proxy: {
            enabled: proxy.enabled ?? true,
            port: proxy.port ?? PORTS.proxy,
            tlsInterception: proxy.tls_interception ?? false,
            noIntercept: new Set((proxy.no_intercept_hosts ?? []).map(normalizeQname)),
            allowedPorts: new Set(proxy.allowed_connect_ports ?? [80, 443, 8443]),
            blockPrivateDestinations: proxy.block_private_destinations ?? true,
            logMode: proxy.log_mode === "full_url" ? "full_url" : "host_only",
            safeSearch: proxy.safesearch_enabled ?? true,
        },
        gateway: {
            httpsPort: gateway.https_port ?? PORTS.gateway_https,
            httpPort: gateway.http_port ?? PORTS.gateway_http,
            useStandardPorts: gateway.use_standard_ports ?? false,
        },
        host: {
            setSystemDns: system.set_system_dns_on_start ?? true,
            setSystemProxy: system.set_system_proxy_on_start ?? true,
            killSwitch: system.kill_switch_mode ?? "off",
            failMode: system.fail_mode ?? "fail_open",
        },
        dashboardHostname: normalizeQname(system.dashboard_hostname ?? "sentinel.local"),
        raw: snapshot,
    };
}
