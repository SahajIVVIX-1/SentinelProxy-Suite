/**
 * The dry-run host driver (SYSTEM_DRIVER=dryrun, the default outside the production service): an
 * in-memory copy of a Windows host. Every change updates that copy and logs the exact command the
 * Windows driver would run; nothing on the real machine is touched or even read.
 */
import type { Logger } from "../util/log.js";
import {
    type Adapter,
    type DnsSetting,
    type FirewallDefault,
    type FirewallPolicy,
    type FirewallProfileName,
    type FirewallRule,
    type FirewallRuleSpec,
    type HostDriver,
    isManagedRuleName,
    type WinHttpProxy,
    type WinInetProxy,
} from "./driver.js";
import {
    addRuleCommand,
    type Command,
    deleteRuleCommand,
    dnsCommands,
    firewallPolicyCommand,
    formatCommand,
    winHttpCommands,
    winInetCommands,
} from "./windows.js";

export interface DryRunHost {
    elevated: boolean;
    adapters: Adapter[];
    winInet: WinInetProxy;
    winHttp: WinHttpProxy;
    rules: FirewallRule[];
    policy: FirewallPolicy;
}

/** A plausible machine: Wi-Fi on DHCP, a disconnected Ethernet port, a virtual switch. */
export function sampleHost(): DryRunHost {
    const adapter = (over: Partial<Adapter> & Pick<Adapter, "index" | "name">): Adapter => ({
        description: over.name,
        guid: `{00000000-0000-4000-8000-${String(over.index).padStart(12, "0")}}`,
        status: "Up",
        physical: true,
        kind: "ethernet",
        dns: { v4: { mode: "dhcp" }, v6: { mode: "dhcp" } },
        dhcpDns: { v4: ["192.168.1.1"], v6: [] },
        ...over,
    });
    const notConfigured = { inbound: "notconfigured", outbound: "notconfigured" } as const;
    return {
        elevated: true,
        adapters: [
            adapter({ index: 12, name: "Wi-Fi", kind: "wifi", description: "Wireless LAN adapter" }),
            adapter({
                index: 13,
                name: "Ethernet",
                status: "Disconnected",
                dns: { v4: { mode: "static", servers: ["1.1.1.1", "9.9.9.9"] }, v6: { mode: "dhcp" } },
            }),
            adapter({
                index: 30,
                name: "vEthernet (Default Switch)",
                description: "Hyper-V Virtual Ethernet Adapter",
                physical: false,
            }),
        ],
        winInet: { enable: false, server: null, override: null, autoConfigUrl: null },
        winHttp: { mode: "direct" },
        rules: [],
        policy: { domain: { ...notConfigured }, private: { ...notConfigured }, public: { ...notConfigured } },
    };
}

const clone = <T>(v: T): T => structuredClone(v);

export class DryRunDriver implements HostDriver {
    readonly kind = "dryrun" as const;
    readonly host: DryRunHost;
    /** Every command that would have run, in order. */
    readonly commands: Command[] = [];

    constructor(
        private readonly log: Logger | null = null,
        host: DryRunHost = sampleHost(),
    ) {
        this.host = host;
    }

    private would(cmds: Command[]): void {
        for (const cmd of cmds) {
            this.commands.push(cmd);
            this.log?.info({ command: formatCommand(cmd) }, "dry run: would run");
        }
    }

    async isElevated(): Promise<boolean> {
        return this.host.elevated;
    }

    async listAdapters(): Promise<Adapter[]> {
        return clone(this.host.adapters);
    }

    async setAdapterDns(
        adapter: Pick<Adapter, "index" | "name">,
        family: 4 | 6,
        setting: DnsSetting,
    ): Promise<void> {
        const a = this.host.adapters.find((x) => x.index === adapter.index);
        if (!a) throw new Error(`no adapter with index ${adapter.index}`);
        this.would(dnsCommands(adapter.index, family, setting));
        a.dns[family === 4 ? "v4" : "v6"] = clone(setting);
    }

    async getWinInetProxy(): Promise<WinInetProxy> {
        return clone(this.host.winInet);
    }

    async setWinInetProxy(value: WinInetProxy): Promise<void> {
        this.would(winInetCommands(value, this.host.winInet));
        this.host.winInet = clone(value);
    }

    async getWinHttpProxy(): Promise<WinHttpProxy> {
        return clone(this.host.winHttp);
    }

    async setWinHttpProxy(value: Exclude<WinHttpProxy, { mode: "unknown" }>): Promise<void> {
        this.would(winHttpCommands(value));
        this.host.winHttp = clone(value);
    }

    async listFirewallRules(): Promise<FirewallRule[]> {
        return clone(this.host.rules.filter((r) => isManagedRuleName(r.name)));
    }

    async addFirewallRule(rule: FirewallRuleSpec): Promise<void> {
        this.would([addRuleCommand(rule)]);
        this.host.rules.push({ name: rule.name, direction: "out", action: rule.action, enabled: true });
    }

    async deleteFirewallRule(name: string): Promise<void> {
        this.would([deleteRuleCommand(name)]);
        this.host.rules = this.host.rules.filter((r) => r.name !== name);
    }

    async getFirewallPolicy(): Promise<FirewallPolicy> {
        return clone(this.host.policy);
    }

    async setFirewallOutbound(
        profile: FirewallProfileName,
        outbound: FirewallDefault,
        inbound: FirewallDefault,
    ): Promise<void> {
        this.would([firewallPolicyCommand(profile, outbound, inbound)]);
        this.host.policy[profile] = { inbound, outbound };
    }
}
