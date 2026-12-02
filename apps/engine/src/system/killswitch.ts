/**
 * Kill switch firewall rules (system.kill_switch_mode). Windows Firewall gives block rules priority
 * over allow rules, so "block everything except the engine" is built the other way round: the default
 * outbound action of every profile becomes Block (journaled first), and SentinelProxy-KS-* allow rules
 * let through what is permitted.
 *   both modes: the engine's node.exe; loopback, the LAN, link-local, multicast and broadcast (DHCP).
 *   proxy_only: additionally every TCP port except 80/443, every UDP port except 443 (QUIC), ICMP;
 *               so only web traffic is forced through the proxy.
 *   full:       nothing else; DNS goes to the engine over loopback.
 * Allow rules other programs already have keep working (documented in docs/runbook.md).
 */
import type { FirewallRuleSpec } from "./driver.js";

export const KS_PREFIX = "SentinelProxy-KS-";
export type KillSwitchMode = "off" | "proxy_only" | "full";

export const LAN_REMOTE_IPS = [
    "LocalSubnet",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "255.255.255.255",
    "::1",
    "fe80::/10",
    "fc00::/7",
    "ff00::/8",
].join(",");

export function killSwitchRules(mode: KillSwitchMode, enginePath: string): FirewallRuleSpec[] {
    if (mode === "off") return [];
    const rule = (
        name: string,
        rest: Omit<FirewallRuleSpec, "name" | "direction" | "action">,
    ): FirewallRuleSpec => ({
        name: `${KS_PREFIX}${name}`,
        direction: "out",
        action: "allow",
        ...rest,
    });
    const rules = [
        rule("Engine", { program: enginePath, description: "SentinelProxy kill switch: the engine itself" }),
        rule("LAN", {
            remoteIp: LAN_REMOTE_IPS,
            description: "SentinelProxy kill switch: loopback and local network",
        }),
    ];
    if (mode === "proxy_only") {
        rules.push(
            rule("Other-TCP", {
                protocol: "TCP",
                remotePort: "1-79,81-442,444-65535",
                description: "SentinelProxy kill switch proxy_only: non-web TCP",
            }),
            rule("Other-UDP", {
                protocol: "UDP",
                remotePort: "1-442,444-65535",
                description: "SentinelProxy kill switch proxy_only: UDP except QUIC (443)",
            }),
            rule("ICMPv4", { protocol: "ICMPv4", description: "SentinelProxy kill switch proxy_only: ping" }),
            rule("ICMPv6", {
                protocol: "ICMPv6",
                description: "SentinelProxy kill switch proxy_only: ICMPv6",
            }),
        );
    }
    return rules;
}
