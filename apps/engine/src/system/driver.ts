/**
 * Host control: the operations the reconciler and the restore tools need, independent of how they are
 * carried out. windows.ts runs real commands (argument arrays only); dryrun.ts keeps an in-memory host
 * and logs the commands it would run.
 */

/** Configured DNS servers of one address family on one adapter. */
export type DnsSetting = { mode: "dhcp" } | { mode: "static"; servers: string[] };

export interface Adapter {
    index: number;
    name: string;
    description: string;
    guid: string;
    /** Up, Disconnected, Disabled, Not Present, ... */
    status: string;
    /** A real NIC (HardwareInterface) and not flagged Virtual. */
    physical: boolean;
    kind: "ethernet" | "wifi" | "other";
    dns: { v4: DnsSetting; v6: DnsSetting };
    /** DHCP-provided servers (informational). */
    dhcpDns: { v4: string[]; v6: string[] };
}

/** WinINET per-user proxy (HKCU ... Internet Settings). null = the registry value does not exist. */
export interface WinInetProxy {
    enable: boolean;
    server: string | null;
    override: string | null;
    autoConfigUrl: string | null;
}

/** WinHTTP machine proxy. "unknown" = the output could not be read (then it is never changed). */
export type WinHttpProxy =
    | { mode: "direct" }
    | { mode: "proxy"; server: string; bypass: string | null }
    | { mode: "unknown"; raw: string };

export interface FirewallRule {
    name: string;
    direction: "in" | "out";
    action: "allow" | "block";
    enabled: boolean;
}

export interface FirewallRuleSpec {
    name: string;
    direction: "out";
    action: "allow" | "block";
    program?: string;
    protocol?: "TCP" | "UDP" | "ICMPv4" | "ICMPv6";
    remotePort?: string;
    remoteIp?: string;
    description: string;
}

export type FirewallProfileName = "domain" | "private" | "public";
export type FirewallDefault = "allow" | "block" | "notconfigured";
export type FirewallPolicy = Record<
    FirewallProfileName,
    { inbound: FirewallDefault; outbound: FirewallDefault }
>;

export interface HostDriver {
    readonly kind: "windows" | "dryrun";
    isElevated(): Promise<boolean>;
    listAdapters(): Promise<Adapter[]>;
    setAdapterDns(
        adapter: Pick<Adapter, "index" | "name">,
        family: 4 | 6,
        setting: DnsSetting,
    ): Promise<void>;
    getWinInetProxy(): Promise<WinInetProxy>;
    setWinInetProxy(value: WinInetProxy): Promise<void>;
    getWinHttpProxy(): Promise<WinHttpProxy>;
    setWinHttpProxy(value: Exclude<WinHttpProxy, { mode: "unknown" }>): Promise<void>;
    listFirewallRules(): Promise<FirewallRule[]>;
    addFirewallRule(rule: FirewallRuleSpec): Promise<void>;
    deleteFirewallRule(name: string): Promise<void>;
    getFirewallPolicy(): Promise<FirewallPolicy>;
    setFirewallOutbound(
        profile: FirewallProfileName,
        outbound: FirewallDefault,
        inbound: FirewallDefault,
    ): Promise<void>;
}

export const RULE_PREFIX = "SentinelProxy-";
export const LEGACY_RULE_PREFIX = "Chakhdi";
export const PROFILES: readonly FirewallProfileName[] = ["domain", "private", "public"];

/** Names the driver may create or delete: our prefix or v1's, printable, no quotes. */
export function isManagedRuleName(name: string): boolean {
    return (
        (name.startsWith(RULE_PREFIX) || name.startsWith(LEGACY_RULE_PREFIX)) &&
        /^[A-Za-z0-9 _.()-]{1,100}$/.test(name)
    );
}

const VIRTUAL_HINT =
    /virtual|vpn|tap-|tun|wireguard|hyper-v|vmware|virtualbox|loopback|teredo|isatap|bluetooth|tailscale|zerotier|npcap/i;

/**
 * Adapters whose DNS the reconciler manages: Up, physical Ethernet or Wi-Fi, not virtual/VPN.
 * `names` (SYSTEM_ADAPTERS) overrides the selection with an explicit list of adapter names.
 */
export function selectAdapters(adapters: readonly Adapter[], names: readonly string[] = []): Adapter[] {
    if (names.length) {
        const wanted = new Set(names.map((n) => n.toLowerCase()));
        return adapters.filter((a) => wanted.has(a.name.toLowerCase()));
    }
    return adapters.filter(
        (a) =>
            a.status.toLowerCase() === "up" &&
            a.physical &&
            a.kind !== "other" &&
            !VIRTUAL_HINT.test(`${a.name} ${a.description}`),
    );
}

export const sameDns = (a: DnsSetting, b: DnsSetting): boolean =>
    a.mode === b.mode &&
    (a.mode === "dhcp" || a.servers.join(",") === (b as { servers: string[] }).servers.join(","));

export const describeDns = (s: DnsSetting): string =>
    s.mode === "dhcp" ? "dhcp" : s.servers.join(",") || "none";

export const sameWinInet = (a: WinInetProxy, b: WinInetProxy): boolean =>
    a.enable === b.enable &&
    a.server === b.server &&
    a.override === b.override &&
    a.autoConfigUrl === b.autoConfigUrl;

export const sameWinHttp = (a: WinHttpProxy, b: WinHttpProxy): boolean =>
    a.mode === b.mode &&
    (a.mode !== "proxy" ||
        (a.server === (b as { server: string }).server &&
            a.bypass === (b as { bypass: string | null }).bypass));
