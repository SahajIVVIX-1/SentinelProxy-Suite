/**
 * The single decision pipeline for a DNS question. Order:
 *   1. access control (access_mode / allowed CIDRs)          → refuse
 *   2. SafeSearch rewrite (global, or the client's profile)   → rewrite (CNAME)
 *   3. blocklist (entries whose applies_to is dns or both)    → block
 *   4. the client's profile: schedule, extra domains, trackers, suspicious TLDs → block
 *   5. allow
 * Profiles are found by MAC (preferred) then IP. Pure: no I/O, `now` is passed in.
 */
import { isIP } from "node:net";
import type { DomainMatcher } from "../blocklist/matcher.js";
import type { CompiledConfig, CompiledProfile, DeviceRule } from "../config/compiled.js";
import { matchSuspiciousTld, matchTrackerKeyword, normalizeQname } from "./rules.js";
import { isAllowedAt } from "./schedule.js";

export interface QueryContext {
    clientIp: string;
    clientMac: string | null;
    qname: string;
    qtype: string;
    now: number;
}

export type BlockReason = "blocklist" | "schedule" | "profile_domain" | "tracker" | "suspicious_tld";

interface Base {
    profile: string | null;
    privacyShield: boolean;
}
export type Decision =
    | (Base & { action: "refuse"; reason: "access"; rule: string })
    | (Base & { action: "rewrite"; reason: "safesearch"; rule: string; target: string })
    | (Base & { action: "block"; reason: BlockReason; rule: string })
    | (Base & { action: "allow" });

export function findDevice(config: CompiledConfig, ip: string, mac: string | null): DeviceRule | null {
    return (mac ? config.byMac.get(mac) : undefined) ?? config.byIp.get(ip) ?? null;
}

const isLoopback = (ip: string): boolean =>
    ip.startsWith("127.") || ip === "::1" || ip === "::ffff:127.0.0.1";

/** Whether a client may use the resolver at all. */
export function accessAllowed(
    config: CompiledConfig,
    ip: string,
    mac: string | null,
    device: DeviceRule | null,
): boolean {
    if (isLoopback(ip)) return true; // this host itself is always allowed
    if (config.access.mode === "allowlist") {
        return device !== null || (mac !== null && config.access.allowedMacs.has(mac));
    }
    const plain = ip.startsWith("::ffff:") && isIP(ip.slice(7)) === 4 ? ip.slice(7) : ip;
    const family = isIP(plain);
    if (!family) return false;
    return config.access.cidrs.check(plain, family === 4 ? "ipv4" : "ipv6");
}

function profileBlock(
    p: CompiledProfile,
    qname: string,
    config: CompiledConfig,
    now: number,
): { reason: BlockReason; rule: string } | null {
    if (p.outOfScheduleAction === "block" && !isAllowedAt(p.schedule, now)) {
        return { reason: "schedule", rule: `profile:${p.name}` };
    }
    if (p.blockedDomains.size) {
        const labels = qname.split(".");
        for (let i = 0; i < labels.length - 1; i++) {
            const candidate = labels.slice(i).join(".");
            if (p.blockedDomains.has(candidate)) return { reason: "profile_domain", rule: candidate };
        }
    }
    if (p.blockTrackers) {
        const k = matchTrackerKeyword(qname, config.adaptive.trackerKeywords);
        if (k) return { reason: "tracker", rule: k };
    }
    if (p.blockSuspiciousTlds) {
        const t = matchSuspiciousTld(qname, config.adaptive.suspiciousTlds);
        if (t) return { reason: "suspicious_tld", rule: t };
    }
    return null;
}

export function decide(config: CompiledConfig, dnsBlocklist: DomainMatcher, q: QueryContext): Decision {
    const qname = normalizeQname(q.qname);
    const device = findDevice(config, q.clientIp, q.clientMac);
    const profile = device?.profile ?? null;
    const base: Base = { profile: profile?.name ?? null, privacyShield: device?.privacyShield ?? false };

    if (!accessAllowed(config, q.clientIp, q.clientMac, device)) {
        return { ...base, action: "refuse", reason: "access", rule: config.access.mode };
    }

    if (config.safeSearch.enabled || profile?.safeSearch) {
        const target = config.safeSearch.rewrites.get(qname);
        if (target && target !== qname)
            return { ...base, action: "rewrite", reason: "safesearch", rule: qname, target };
    }

    const listed = dnsBlocklist.match(qname);
    if (listed) return { ...base, action: "block", reason: "blocklist", rule: listed };

    if (profile) {
        const hit = profileBlock(profile, qname, config, q.now);
        if (hit) return { ...base, action: "block", ...hit };
    }
    return { ...base, action: "allow" };
}
