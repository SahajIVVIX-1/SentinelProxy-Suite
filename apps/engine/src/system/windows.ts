/**
 * The Windows host driver. Every command runs through execFile with an argument array: no shell, and
 * nothing is ever interpolated into a command string (AUDIT #37).
 *  - Reads: constant PowerShell scripts (ps-scripts.ts), `reg query`, `netsh winhttp show proxy`,
 *    `net session` (elevation check).
 *  - Changes: `netsh interface ipv4|ipv6 set|add dnsservers`, `reg add|delete` (WinINET, per user),
 *    `netsh winhttp set|reset proxy`, `netsh advfirewall firewall add|delete rule`,
 *    `netsh advfirewall set <profile>profile firewallpolicy`.
 * Every value placed in an argument is validated first (adapter index, IP addresses, host:port,
 * rule names), and values that cannot be validated are refused.
 */
import { execFile } from "node:child_process";
import { isIP } from "node:net";
import { z } from "zod";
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
    PROFILES,
    type WinHttpProxy,
    type WinInetProxy,
} from "./driver.js";
import { READ_ADAPTERS, READ_FIREWALL_PROFILES, READ_FIREWALL_RULES } from "./ps-scripts.js";

export interface Command {
    file: string;
    args: string[];
    /** False for read-only queries. */
    mutates: boolean;
}

export interface CommandResult {
    stdout: string;
    stderr: string;
    code: number;
}

export type CommandRunner = (cmd: Command) => Promise<CommandResult>;

/** Runs a command for real (execFile, no shell, hidden window, 60 s timeout). */
export const execRunner: CommandRunner = (cmd) =>
    new Promise((resolve) => {
        execFile(
            cmd.file,
            cmd.args,
            { windowsHide: true, timeout: 60_000, maxBuffer: 8 * 1024 * 1024, encoding: "utf8" },
            (err, stdout, stderr) => {
                const code = err
                    ? typeof (err as { code?: unknown }).code === "number"
                        ? (err as { code: number }).code
                        : 1
                    : 0;
                resolve({ stdout: String(stdout), stderr: String(stderr), code });
            },
        );
    });

export class CommandError extends Error {
    constructor(
        readonly command: Command,
        readonly result: CommandResult,
    ) {
        super(
            `${command.file} ${command.args.slice(0, 4).join(" ")} failed (exit ${result.code}): ${(result.stderr || result.stdout).trim().slice(0, 300)}`,
        );
        this.name = "CommandError";
    }
}

export const INTERNET_SETTINGS = String.raw`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`;

const ps = (script: string): Command => ({
    file: "powershell.exe",
    args: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
    mutates: false,
});

// ------------------------------------------------------------------ validation

function ip(value: string): string {
    if (!isIP(value)) throw new Error(`refusing a non-IP DNS server value`);
    return value;
}

function adapterIndex(index: number): string {
    if (!Number.isInteger(index) || index < 1 || index > 1_000_000) throw new Error("invalid adapter index");
    return String(index);
}

const PROXY_SERVER = /^[A-Za-z0-9.:[\]=;_-]{1,500}$/;
const BYPASS = /^[A-Za-z0-9.*<>;:_\-[\]]{0,2000}$/;
const SAFE_VALUE = /^[^\r\n\0"]{0,2000}$/;

function checked(value: string, re: RegExp, what: string): string {
    if (!re.test(value)) throw new Error(`refusing an unexpected ${what} value`);
    return value;
}

// ------------------------------------------------------------------ command builders (also used by the dry run)

export function dnsCommands(index: number, family: 4 | 6, setting: DnsSetting): Command[] {
    const fam = family === 4 ? "ipv4" : "ipv6";
    const name = `name=${adapterIndex(index)}`;
    const cmd = (...args: string[]): Command => ({
        file: "netsh",
        args: ["interface", fam, ...args],
        mutates: true,
    });
    if (setting.mode === "dhcp") return [cmd("set", "dnsservers", name, "source=dhcp")];
    if (setting.servers.length === 0) {
        return [cmd("set", "dnsservers", name, "source=static", "address=none", "validate=no")];
    }
    const [first, ...rest] = setting.servers.map(ip);
    return [
        cmd(
            "set",
            "dnsservers",
            name,
            "source=static",
            `address=${first}`,
            "register=primary",
            "validate=no",
        ),
        ...rest.map((s, i) =>
            cmd("add", "dnsservers", name, `address=${s}`, `index=${i + 2}`, "validate=no"),
        ),
    ];
}

export function winInetCommands(value: WinInetProxy, current: WinInetProxy | null): Command[] {
    const reg = (...args: string[]): Command => ({ file: "reg", args, mutates: true });
    const out: Command[] = [
        reg(
            "add",
            INTERNET_SETTINGS,
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            value.enable ? "1" : "0",
            "/f",
        ),
    ];
    const strings: Array<[keyof WinInetProxy, string]> = [
        ["server", "ProxyServer"],
        ["override", "ProxyOverride"],
        ["autoConfigUrl", "AutoConfigURL"],
    ];
    for (const [key, regName] of strings) {
        const v = value[key] as string | null;
        const before = current ? (current[key] as string | null) : undefined;
        if (v === null) {
            if (before !== null) out.push(reg("delete", INTERNET_SETTINGS, "/v", regName, "/f"));
        } else if (v !== before) {
            out.push(
                reg(
                    "add",
                    INTERNET_SETTINGS,
                    "/v",
                    regName,
                    "/t",
                    "REG_SZ",
                    "/d",
                    checked(v, SAFE_VALUE, regName),
                    "/f",
                ),
            );
        }
    }
    return out;
}

export function winHttpCommands(value: Exclude<WinHttpProxy, { mode: "unknown" }>): Command[] {
    if (value.mode === "direct")
        return [{ file: "netsh", args: ["winhttp", "reset", "proxy"], mutates: true }];
    const args = [
        "winhttp",
        "set",
        "proxy",
        `proxy-server=${checked(value.server, PROXY_SERVER, "proxy server")}`,
    ];
    if (value.bypass) args.push(`bypass-list=${checked(value.bypass, BYPASS, "bypass list")}`);
    return [{ file: "netsh", args, mutates: true }];
}

export function addRuleCommand(rule: FirewallRuleSpec): Command {
    if (!isManagedRuleName(rule.name))
        throw new Error(`refusing to create firewall rule ${JSON.stringify(rule.name)}`);
    const args = [
        "advfirewall",
        "firewall",
        "add",
        "rule",
        `name=${rule.name}`,
        `dir=${rule.direction}`,
        `action=${rule.action}`,
        "enable=yes",
        "profile=any",
    ];
    if (rule.program)
        args.push(`program=${checked(rule.program, /^[A-Za-z]:\\[^"\r\n\0<>|?*]{1,400}$/, "program path")}`);
    if (rule.protocol) args.push(`protocol=${rule.protocol}`);
    if (rule.remotePort) args.push(`remoteport=${checked(rule.remotePort, /^[0-9,-]{1,200}$/, "port list")}`);
    if (rule.remoteIp)
        args.push(`remoteip=${checked(rule.remoteIp, /^[A-Za-z0-9.:/,-]{1,1000}$/, "address list")}`);
    args.push(`description=${checked(rule.description, /^[A-Za-z0-9 .,:;()'/_-]{0,200}$/, "description")}`);
    return { file: "netsh", args, mutates: true };
}

export function deleteRuleCommand(name: string): Command {
    if (!isManagedRuleName(name)) throw new Error(`refusing to delete firewall rule ${JSON.stringify(name)}`);
    return {
        file: "netsh",
        args: ["advfirewall", "firewall", "delete", "rule", `name=${name}`],
        mutates: true,
    };
}

const INBOUND_ARG: Record<FirewallDefault, string> = {
    allow: "allowinbound",
    block: "blockinbound",
    notconfigured: "notconfigured",
};
const OUTBOUND_ARG: Record<FirewallDefault, string> = {
    allow: "allowoutbound",
    block: "blockoutbound",
    notconfigured: "notconfigured",
};

export function firewallPolicyCommand(
    profile: FirewallProfileName,
    outbound: FirewallDefault,
    inbound: FirewallDefault,
): Command {
    if (!PROFILES.includes(profile)) throw new Error("invalid firewall profile");
    return {
        file: "netsh",
        args: [
            "advfirewall",
            "set",
            `${profile}profile`,
            "firewallpolicy",
            `${INBOUND_ARG[inbound]},${OUTBOUND_ARG[outbound]}`,
        ],
        mutates: true,
    };
}

// ------------------------------------------------------------------ parsers

const AdapterRow = z.object({
    index: z.number().int(),
    name: z.string(),
    description: z.string().default(""),
    guid: z.string().default(""),
    status: z.string().default(""),
    hardware: z.boolean().default(false),
    virtual: z.boolean().default(false),
    mediaType: z.string().default(""),
    physicalMediaType: z.string().default(""),
    v4NameServer: z.string().default(""),
    v4Dhcp: z.string().default(""),
    v6NameServer: z.string().default(""),
    v6Dhcp: z.string().default(""),
});

const servers = (raw: string): string[] => raw.split(/[\s,]+/).filter((s) => isIP(s));

/** Parse READ_ADAPTERS output. Static servers in the registry mean "static"; none means DHCP. */
export function parseAdapters(json: string): Adapter[] {
    const text = json.trim();
    if (!text) return [];
    const parsed: unknown = JSON.parse(text);
    const rows = z.array(AdapterRow).parse(Array.isArray(parsed) ? parsed : [parsed]);
    return rows.map((r) => {
        const media = `${r.physicalMediaType} ${r.mediaType}`.toLowerCase();
        const v4 = servers(r.v4NameServer);
        const v6 = servers(r.v6NameServer);
        return {
            index: r.index,
            name: r.name,
            description: r.description,
            guid: r.guid,
            status: r.status,
            physical: r.hardware && !r.virtual,
            kind:
                media.includes("802.11") || media.includes("wireless")
                    ? "wifi"
                    : media.includes("802.3")
                      ? "ethernet"
                      : "other",
            dns: {
                v4: v4.length ? { mode: "static", servers: v4 } : { mode: "dhcp" },
                v6: v6.length ? { mode: "static", servers: v6 } : { mode: "dhcp" },
            },
            dhcpDns: { v4: [...new Set(servers(r.v4Dhcp))], v6: [...new Set(servers(r.v6Dhcp))] },
        };
    });
}

/** Parse `reg query <Internet Settings>` (values of the key itself, not its subkeys). */
export function parseInternetSettings(output: string): WinInetProxy {
    const values = new Map<string, { type: string; data: string }>();
    let inKey = false;
    for (const line of output.split(/\r?\n/)) {
        if (/^HKEY_/i.test(line)) {
            inKey =
                line.trim().toLowerCase() === `hkey_current_user${INTERNET_SETTINGS.slice(4)}`.toLowerCase();
            continue;
        }
        if (!inKey) continue;
        const m = /^\s{2,}(.+?)\s{2,}(REG_\w+)(?:\s{2,}(.*))?$/.exec(line);
        if (m) values.set(m[1]!.toLowerCase(), { type: m[2]!, data: (m[3] ?? "").trim() });
    }
    const str = (name: string) => values.get(name.toLowerCase())?.data ?? null;
    const enable = values.get("proxyenable");
    return {
        enable: enable ? Number.parseInt(enable.data, 16) === 1 || enable.data === "1" : false,
        server: str("ProxyServer"),
        override: str("ProxyOverride"),
        autoConfigUrl: str("AutoConfigURL"),
    };
}

/** Parse `netsh winhttp show proxy` (English output; anything else is "unknown" and left alone). */
export function parseWinHttp(output: string): WinHttpProxy {
    if (/Direct access \(no proxy server\)/i.test(output)) return { mode: "direct" };
    const server = /Proxy Server\(s\)\s*:\s*(\S.*)$/im.exec(output)?.[1]?.trim();
    if (server) {
        const bypass = /Bypass List\s*:\s*(\S.*)$/im.exec(output)?.[1]?.trim() ?? null;
        return { mode: "proxy", server, bypass: !bypass || bypass === "(none)" ? null : bypass };
    }
    return { mode: "unknown", raw: output.trim().slice(0, 500) };
}

const RuleRow = z.object({
    name: z.string(),
    direction: z.string(),
    action: z.string(),
    enabled: z.string(),
});

export function parseFirewallRules(json: string): FirewallRule[] {
    const text = json.trim();
    if (!text) return [];
    const parsed: unknown = JSON.parse(text);
    return z
        .array(RuleRow)
        .parse(Array.isArray(parsed) ? parsed : [parsed])
        .map((r) => ({
            name: r.name,
            direction: r.direction.toLowerCase().startsWith("in") ? "in" : "out",
            action: r.action.toLowerCase() === "allow" ? "allow" : "block",
            enabled: r.enabled.toLowerCase() === "true",
        }));
}

const ProfileRow = z.object({ name: z.string(), inbound: z.string(), outbound: z.string() });
const toDefault = (v: string): FirewallDefault => {
    const s = v.toLowerCase();
    return s === "allow" ? "allow" : s === "block" ? "block" : "notconfigured";
};

export function parseFirewallProfiles(json: string): FirewallPolicy {
    const parsed: unknown = JSON.parse(json.trim() || "[]");
    const rows = z.array(ProfileRow).parse(Array.isArray(parsed) ? parsed : [parsed]);
    const policy = {} as FirewallPolicy;
    for (const p of PROFILES) {
        const row = rows.find((r) => r.name.toLowerCase() === p);
        policy[p] = { inbound: toDefault(row?.inbound ?? ""), outbound: toDefault(row?.outbound ?? "") };
    }
    return policy;
}

// ------------------------------------------------------------------ the driver

export class WindowsDriver implements HostDriver {
    readonly kind = "windows" as const;
    /** Every command run, in order (for logs and the restore report). */
    readonly history: Command[] = [];

    constructor(private readonly runner: CommandRunner = execRunner) {}

    private async run(cmd: Command, { allowFail = false } = {}): Promise<CommandResult> {
        this.history.push(cmd);
        const result = await this.runner(cmd);
        if (result.code !== 0 && !allowFail) throw new CommandError(cmd, result);
        return result;
    }

    async isElevated(): Promise<boolean> {
        const r = await this.run({ file: "net", args: ["session"], mutates: false }, { allowFail: true });
        return r.code === 0;
    }

    async listAdapters(): Promise<Adapter[]> {
        return parseAdapters((await this.run(ps(READ_ADAPTERS))).stdout);
    }

    async setAdapterDns(
        adapter: Pick<Adapter, "index" | "name">,
        family: 4 | 6,
        setting: DnsSetting,
    ): Promise<void> {
        for (const cmd of dnsCommands(adapter.index, family, setting)) await this.run(cmd);
    }

    async getWinInetProxy(): Promise<WinInetProxy> {
        return parseInternetSettings(
            (await this.run({ file: "reg", args: ["query", INTERNET_SETTINGS], mutates: false })).stdout,
        );
    }

    async setWinInetProxy(value: WinInetProxy): Promise<void> {
        const current = await this.getWinInetProxy();
        for (const cmd of winInetCommands(value, current)) await this.run(cmd);
    }

    async getWinHttpProxy(): Promise<WinHttpProxy> {
        return parseWinHttp(
            (await this.run({ file: "netsh", args: ["winhttp", "show", "proxy"], mutates: false })).stdout,
        );
    }

    async setWinHttpProxy(value: Exclude<WinHttpProxy, { mode: "unknown" }>): Promise<void> {
        for (const cmd of winHttpCommands(value)) await this.run(cmd);
    }

    async listFirewallRules(): Promise<FirewallRule[]> {
        return parseFirewallRules((await this.run(ps(READ_FIREWALL_RULES))).stdout);
    }

    async addFirewallRule(rule: FirewallRuleSpec): Promise<void> {
        await this.run(addRuleCommand(rule));
    }

    async deleteFirewallRule(name: string): Promise<void> {
        await this.run(deleteRuleCommand(name));
    }

    async getFirewallPolicy(): Promise<FirewallPolicy> {
        return parseFirewallProfiles((await this.run(ps(READ_FIREWALL_PROFILES))).stdout);
    }

    async setFirewallOutbound(
        profile: FirewallProfileName,
        outbound: FirewallDefault,
        inbound: FirewallDefault,
    ): Promise<void> {
        await this.run(firewallPolicyCommand(profile, outbound, inbound));
    }
}

/**
 * For `restore --dry-run`: read-only commands run for real, changes are only recorded. The read-only
 * check is independent of the `mutates` flag: only these exact query commands are ever executed.
 */
export function isReadOnlyCommand(cmd: Command): boolean {
    if (cmd.file === "net" && cmd.args.join(" ") === "session") return true;
    if (cmd.file === "reg" && cmd.args[0] === "query" && cmd.args.length === 2) return true;
    if (cmd.file === "netsh" && cmd.args.join(" ") === "winhttp show proxy") return true;
    if (cmd.file === "powershell.exe") {
        const script = cmd.args.at(-1);
        return (
            script === READ_ADAPTERS || script === READ_FIREWALL_RULES || script === READ_FIREWALL_PROFILES
        );
    }
    return false;
}

export function planningRunner(planned: Command[], real: CommandRunner = execRunner): CommandRunner {
    return async (cmd) => {
        if (isReadOnlyCommand(cmd)) return real(cmd);
        planned.push(cmd);
        return { stdout: "", stderr: "", code: 0 };
    };
}

/** Records every command and answers from canned outputs; never executes anything (tests). */
export function recordingRunner(
    outputs: Partial<Record<"adapters" | "rules" | "profiles" | "internet" | "winhttp", string>>,
    log: Command[],
    { elevated = true }: { elevated?: boolean } = {},
): CommandRunner {
    return async (cmd) => {
        log.push(cmd);
        const script = cmd.args.at(-1);
        const out = (key: keyof typeof outputs) => ({ stdout: outputs[key] ?? "", stderr: "", code: 0 });
        if (cmd.file === "net") return { stdout: "", stderr: "", code: elevated ? 0 : 2 };
        if (cmd.file === "powershell.exe") {
            if (script === READ_ADAPTERS) return out("adapters");
            if (script === READ_FIREWALL_RULES) return out("rules");
            if (script === READ_FIREWALL_PROFILES) return out("profiles");
        }
        if (cmd.file === "reg" && cmd.args[0] === "query") return out("internet");
        if (cmd.file === "netsh" && cmd.args.join(" ") === "winhttp show proxy") return out("winhttp");
        return { stdout: "Ok.", stderr: "", code: 0 };
    };
}

/** Render a command for logs and reports (argument array joined, quoted where needed). */
export function formatCommand(cmd: Command): string {
    const quote = (a: string) => (/[\s"]/.test(a) ? `"${a.replaceAll('"', '\\"')}"` : a);
    if (cmd.file === "powershell.exe") return "powershell.exe -Command <read-only query>";
    return [cmd.file, ...cmd.args].map(quote).join(" ");
}
