/**
 * Host control. The Windows driver is only ever exercised through recordingRunner (records argv, runs
 * nothing); everything else uses the in-memory DryRunDriver. Parsers are tested on hand-written sample
 * outputs and on real read-only outputs captured from the development PC (sanitized, test/fixtures).
 */
import dgram from "node:dgram";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import dnsPacket from "dns-packet";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { type Adapter, isManagedRuleName, selectAdapters } from "../src/system/driver.js";
import { DryRunDriver, type DryRunHost, sampleHost } from "../src/system/dryrun.js";
import { Journal } from "../src/system/journal.js";
import { killSwitchRules } from "../src/system/killswitch.js";
import { type HostDesired, HostReconciler } from "../src/system/reconciler.js";
import { emergencyReset, restoreFromJournal } from "../src/system/restore.js";
import { dnsSelfTest } from "../src/system/selftest.js";
import {
    addRuleCommand,
    type Command,
    deleteRuleCommand,
    dnsCommands,
    formatCommand,
    INTERNET_SETTINGS,
    isReadOnlyCommand,
    parseAdapters,
    parseFirewallProfiles,
    parseFirewallRules,
    parseInternetSettings,
    parseWinHttp,
    planningRunner,
    recordingRunner,
    winHttpCommands,
    winInetCommands,
    WindowsDriver,
} from "../src/system/windows.js";
import { READ_ADAPTERS } from "../src/system/ps-scripts.js";
import { silentLogger } from "../src/util/log.js";

const FIX = path.join(import.meta.dirname, "fixtures", "windows");
const real = (name: string) => readFileSync(path.join(FIX, name), "utf8");

// ------------------------------------------------------------------ sample outputs

const SAMPLE_ADAPTERS = JSON.stringify({
    index: 7,
    name: "Ethernet 2",
    description: "Intel(R) Ethernet Connection",
    guid: "{11111111-2222-3333-4444-555555555555}",
    status: "Up",
    hardware: true,
    virtual: false,
    mediaType: "802.3",
    physicalMediaType: "802.3",
    v4NameServer: "1.1.1.1,9.9.9.9",
    v4Dhcp: "192.168.1.1",
    v6NameServer: "2606:4700:4700::1111",
    v6Dhcp: "",
}); // a single adapter: PowerShell emits an object, not an array

const SAMPLE_REG = `
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    10.0.0.9:3128
    ProxyOverride    REG_SZ    <local>;*.corp
    AutoConfigURL    REG_SZ    http://wpad/wpad.dat

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections
    ProxyServer    REG_SZ    should-not-be-read:1
`;

const SAMPLE_WINHTTP = `
Current WinHTTP proxy settings:

    Proxy Server(s) :  10.0.0.9:3128
    Bypass List     :  <local>;*.corp
`;

describe("parsers: sample outputs", () => {
    it("adapters: static vs DHCP per family, kind, single-object JSON", () => {
        const [a] = parseAdapters(SAMPLE_ADAPTERS);
        expect(a).toMatchObject({
            index: 7,
            name: "Ethernet 2",
            physical: true,
            kind: "ethernet",
            dns: {
                v4: { mode: "static", servers: ["1.1.1.1", "9.9.9.9"] },
                v6: { mode: "static", servers: ["2606:4700:4700::1111"] },
            },
            dhcpDns: { v4: ["192.168.1.1"], v6: [] },
        });
        expect(parseAdapters("")).toEqual([]);
        expect(() => parseAdapters('[{"name":1}]')).toThrow(/expected/i);
    });
    it("WinINET values from the key itself, never from subkeys", () => {
        expect(parseInternetSettings(SAMPLE_REG)).toEqual({
            enable: true,
            server: "10.0.0.9:3128",
            override: "<local>;*.corp",
            autoConfigUrl: "http://wpad/wpad.dat",
        });
    });
    it("WinHTTP: proxy, direct, unknown (non-English output is never changed)", () => {
        expect(parseWinHttp(SAMPLE_WINHTTP)).toEqual({
            mode: "proxy",
            server: "10.0.0.9:3128",
            bypass: "<local>;*.corp",
        });
        expect(parseWinHttp("Proxy Server(s) :  p:1\n    Bypass List     :  (none)")).toEqual({
            mode: "proxy",
            server: "p:1",
            bypass: null,
        });
        expect(parseWinHttp("Aktuelle WinHTTP-Proxyeinstellungen:\n Direkter Zugriff")).toMatchObject({
            mode: "unknown",
        });
    });
    it("firewall rules and profiles", () => {
        expect(
            parseFirewallRules(
                '{"name":"SentinelProxy-KS-LAN","direction":"Outbound","action":"Allow","enabled":"True"}',
            ),
        ).toEqual([{ name: "SentinelProxy-KS-LAN", direction: "out", action: "allow", enabled: true }]);
        expect(parseFirewallRules("")).toEqual([]);
        expect(
            parseFirewallProfiles(
                '[{"name":"Domain","inbound":"Block","outbound":"Allow"},{"name":"Private","inbound":"NotConfigured","outbound":"Block"}]',
            ),
        ).toEqual({
            domain: { inbound: "block", outbound: "allow" },
            private: { inbound: "notconfigured", outbound: "block" },
            public: { inbound: "notconfigured", outbound: "notconfigured" },
        });
    });
});

describe("parsers: real read-only outputs from this PC (sanitized)", () => {
    const adapters = parseAdapters(real("real-adapters.json"));
    it("reads every adapter; manages only the active physical Wi-Fi", () => {
        expect(adapters.map((a) => [a.name, a.status, a.kind, a.physical])).toEqual([
            ["Bluetooth Network Connection", "Disconnected", "ethernet", false],
            ["Wi-Fi 4", "Not Present", "wifi", true],
            ["Wi-Fi 3", "Not Present", "wifi", true],
            ["Ethernet", "Disconnected", "ethernet", true],
            ["Wi-Fi", "Up", "wifi", true],
        ]);
        expect(adapters.find((a) => a.name === "Ethernet")!.dns.v4).toEqual({
            mode: "static",
            servers: ["192.0.2.10"],
        });
        expect(adapters.find((a) => a.name === "Ethernet")!.dhcpDns.v4).toEqual(["192.0.2.11"]); // duplicate collapsed
        expect(adapters.find((a) => a.name === "Wi-Fi")!.dns).toEqual({
            v4: { mode: "dhcp" },
            v6: { mode: "dhcp" },
        });
        expect(selectAdapters(adapters).map((a) => a.name)).toEqual(["Wi-Fi"]);
        expect(selectAdapters(adapters, ["ethernet"]).map((a) => a.name)).toEqual(["Ethernet"]);
    });
    it("proxy settings: WinINET off, WinHTTP direct", () => {
        expect(parseInternetSettings(real("real-reg-internet-settings.txt"))).toEqual({
            enable: false,
            server: null,
            override: null,
            autoConfigUrl: null,
        });
        expect(parseWinHttp(real("real-winhttp-show-proxy.txt"))).toEqual({ mode: "direct" });
    });
    it("firewall: three legacy Chakhdi inbound rules, default policies", () => {
        const rules = parseFirewallRules(real("real-firewall-rules.json"));
        expect(rules.map((r) => r.name)).toEqual([
            "Chakhdi DNS (UDP 53)",
            "Chakhdi DNS (TCP 53)",
            "Chakhdi DNS Web UI (TCP 5959)",
        ]);
        expect(rules.every((r) => r.direction === "in" && isManagedRuleName(r.name))).toBe(true);
        expect(parseFirewallProfiles(real("real-firewall-profiles.json")).public).toEqual({
            inbound: "notconfigured",
            outbound: "notconfigured",
        });
    });
});

// ------------------------------------------------------------------ argv snapshots (recorded, never run)

describe("Windows driver commands (argument arrays only)", () => {
    const mutating = (log: Command[]) => log.filter((c) => c.mutates).map((c) => [c.file, ...c.args]);

    it("DNS: static list, DHCP, cleared", async () => {
        const log: Command[] = [];
        const d = new WindowsDriver(recordingRunner({}, log));
        await d.setAdapterDns({ index: 12, name: "Wi-Fi" }, 4, {
            mode: "static",
            servers: ["127.0.0.1", "1.1.1.1"],
        });
        await d.setAdapterDns({ index: 12, name: "Wi-Fi" }, 6, { mode: "static", servers: [] });
        await d.setAdapterDns({ index: 12, name: "Wi-Fi" }, 4, { mode: "dhcp" });
        expect(mutating(log)).toEqual([
            [
                "netsh",
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=12",
                "source=static",
                "address=127.0.0.1",
                "register=primary",
                "validate=no",
            ],
            [
                "netsh",
                "interface",
                "ipv4",
                "add",
                "dnsservers",
                "name=12",
                "address=1.1.1.1",
                "index=2",
                "validate=no",
            ],
            [
                "netsh",
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                "name=12",
                "source=static",
                "address=none",
                "validate=no",
            ],
            ["netsh", "interface", "ipv4", "set", "dnsservers", "name=12", "source=dhcp"],
        ]);
    });

    it("WinINET: sets values, deletes values that did not exist before", async () => {
        const log: Command[] = [];
        const d = new WindowsDriver(recordingRunner({ internet: SAMPLE_REG }, log));
        await d.setWinInetProxy({
            enable: true,
            server: "127.0.0.1:5309",
            override: "<local>",
            autoConfigUrl: null,
        });
        expect(mutating(log)).toEqual([
            ["reg", "add", INTERNET_SETTINGS, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"],
            [
                "reg",
                "add",
                INTERNET_SETTINGS,
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                "127.0.0.1:5309",
                "/f",
            ],
            ["reg", "add", INTERNET_SETTINGS, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", "<local>", "/f"],
            ["reg", "delete", INTERNET_SETTINGS, "/v", "AutoConfigURL", "/f"],
        ]);
        // restoring a state where the values never existed deletes them
        expect(
            winInetCommands(
                { enable: false, server: null, override: null, autoConfigUrl: null },
                { enable: true, server: "a:1", override: null, autoConfigUrl: null },
            ).map((c) => c.args.slice(0, 4)),
        ).toEqual([
            ["add", INTERNET_SETTINGS, "/v", "ProxyEnable"],
            ["delete", INTERNET_SETTINGS, "/v", "ProxyServer"],
        ]);
    });

    it("WinHTTP, firewall rules and policy", async () => {
        expect(
            winHttpCommands({ mode: "proxy", server: "127.0.0.1:5309", bypass: "<local>" })[0]!.args,
        ).toEqual(["winhttp", "set", "proxy", "proxy-server=127.0.0.1:5309", "bypass-list=<local>"]);
        expect(winHttpCommands({ mode: "direct" })[0]!.args).toEqual(["winhttp", "reset", "proxy"]);
        const [engine, lan] = killSwitchRules("full", "C:\\Program Files\\nodejs\\node.exe");
        expect(addRuleCommand(engine!).args).toEqual([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=SentinelProxy-KS-Engine",
            "dir=out",
            "action=allow",
            "enable=yes",
            "profile=any",
            "program=C:\\Program Files\\nodejs\\node.exe",
            "description=SentinelProxy kill switch: the engine itself",
        ]);
        expect(addRuleCommand(lan!).args).toContain(
            "remoteip=LocalSubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,127.0.0.0/8,224.0.0.0/4,255.255.255.255,::1,fe80::/10,fc00::/7,ff00::/8",
        );
        expect(deleteRuleCommand("Chakhdi DNS (UDP 53)").args).toEqual([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=Chakhdi DNS (UDP 53)",
        ]);
        const log: Command[] = [];
        await new WindowsDriver(recordingRunner({}, log)).setFirewallOutbound(
            "public",
            "block",
            "notconfigured",
        );
        expect(mutating(log)).toEqual([
            ["netsh", "advfirewall", "set", "publicprofile", "firewallpolicy", "notconfigured,blockoutbound"],
        ]);
    });

    it("refuses values that could change the meaning of a command", () => {
        expect(() => dnsCommands(12, 4, { mode: "static", servers: ["1.1.1.1 & calc"] })).toThrow(/non-IP/);
        expect(() => dnsCommands(0, 4, { mode: "dhcp" })).toThrow(/adapter index/);
        expect(() => winHttpCommands({ mode: "proxy", server: "x:1 & calc", bypass: null })).toThrow(
            /unexpected proxy server/,
        );
        expect(() =>
            winInetCommands({ enable: true, server: 'a"b\r\n', override: null, autoConfigUrl: null }, null),
        ).toThrow(/unexpected ProxyServer/);
        expect(() => deleteRuleCommand("Windows Defender Firewall")).toThrow(/refusing/);
        expect(() =>
            addRuleCommand({
                name: "SentinelProxy-x",
                direction: "out",
                action: "allow",
                program: "..\\evil.exe",
                description: "",
            }),
        ).toThrow(/unexpected program path/);
        expect(isManagedRuleName('SentinelProxy-"x')).toBe(false);
    });

    it("only fixed queries ever run in a dry run; changes are recorded", async () => {
        const executed: Command[] = [];
        const planned: Command[] = [];
        const fake = recordingRunner({ adapters: real("real-adapters.json") }, executed);
        const d = new WindowsDriver(planningRunner(planned, fake));
        expect((await d.listAdapters()).length).toBe(5);
        await d.setAdapterDns({ index: 12, name: "Wi-Fi" }, 4, { mode: "dhcp" });
        expect(executed.map(formatCommand)).toEqual(["powershell.exe -Command <read-only query>"]);
        expect(planned.map(formatCommand)).toEqual([
            "netsh interface ipv4 set dnsservers name=12 source=dhcp",
        ]);
        expect(
            isReadOnlyCommand({
                file: "powershell.exe",
                args: ["-Command", "Remove-Item C:\\"],
                mutates: false,
            }),
        ).toBe(false);
        expect(
            isReadOnlyCommand({ file: "powershell.exe", args: ["-Command", READ_ADAPTERS], mutates: false }),
        ).toBe(true);
        expect(isReadOnlyCommand({ file: "reg", args: ["add", "x"], mutates: false })).toBe(false);
        expect(isReadOnlyCommand({ file: "net", args: ["session"], mutates: false })).toBe(true);
    });

    it("emergency reset on this PC's real state: the exact commands (recorded, not run)", async () => {
        const log: Command[] = [];
        const d = new WindowsDriver(
            recordingRunner(
                {
                    adapters: real("real-adapters.json"),
                    rules: real("real-firewall-rules.json"),
                    profiles: real("real-firewall-profiles.json"),
                    internet: real("real-reg-internet-settings.txt"),
                    winhttp: real("real-winhttp-show-proxy.txt"),
                },
                log,
            ),
        );
        const report = await emergencyReset(d);
        expect(report.errors).toEqual([]);
        expect(log.filter((c) => c.mutates).map(formatCommand)).toEqual([
            'netsh advfirewall firewall delete rule "name=Chakhdi DNS (UDP 53)"',
            'netsh advfirewall firewall delete rule "name=Chakhdi DNS (TCP 53)"',
            'netsh advfirewall firewall delete rule "name=Chakhdi DNS Web UI (TCP 5959)"',
            "netsh interface ipv4 set dnsservers name=13 source=dhcp",
        ]);
        expect(report.changes).toContain("dns: Ethernet IPv4 192.0.2.10 → dhcp");
    });

    it("elevation check", async () => {
        expect(await new WindowsDriver(recordingRunner({}, [])).isElevated()).toBe(true);
        expect(await new WindowsDriver(recordingRunner({}, [], { elevated: false })).isElevated()).toBe(
            false,
        );
    });
});

// ------------------------------------------------------------------ journal, reconciler, restore (dry run)

let dir: string;
let journal: Journal;
let driver: DryRunDriver;
let original: DryRunHost;
let selfTestResult: string | null;
let reconciler: HostReconciler;

const desired = (over: Partial<HostDesired> = {}): HostDesired => ({
    systemDns: true,
    systemProxy: true,
    killSwitch: "off",
    failMode: "fail_open",
    dnsPort: 53,
    proxyPort: 5309,
    proxyBypass: ["sentinel.local"],
    enginePath: "C:\\Program Files\\nodejs\\node.exe",
    ...over,
});

beforeEach(() => {
    dir = mkdtempSync(path.join(tmpdir(), "sentinel-host-"));
    journal = new Journal(path.join(dir, "host-state"));
    driver = new DryRunDriver(null);
    original = structuredClone(driver.host);
    selfTestResult = null;
    reconciler = new HostReconciler({
        driver,
        journal,
        log: silentLogger,
        selfTest: async () => selfTestResult,
    });
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const wifi = () => driver.host.adapters.find((a) => a.name === "Wi-Fi")!;

describe("journal + restore exactness (AUDIT #48)", () => {
    it("applies DNS/proxy/kill switch, journals the exact previous state, restores it exactly", async () => {
        driver.host.winInet = {
            enable: false,
            server: "old:8080",
            override: "<local>;*.home",
            autoConfigUrl: "http://wpad/x.pac",
        };
        driver.host.adapters[0]!.dns.v4 = { mode: "static", servers: ["9.9.9.9", "1.1.1.1"] };
        original = structuredClone(driver.host);

        const st = await reconciler.reconcile(desired({ killSwitch: "full" }));
        expect(st).toMatchObject({
            systemDnsApplied: true,
            systemProxyApplied: true,
            killSwitchActive: true,
            drift: [],
        });
        expect(wifi().dns).toEqual({
            v4: { mode: "static", servers: ["127.0.0.1"] },
            v6: { mode: "static", servers: [] },
        });
        expect(driver.host.adapters.find((a) => a.name === "Ethernet")!.dns).toEqual(
            original.adapters[1]!.dns,
        ); // disconnected: untouched
        expect(driver.host.adapters.find((a) => a.physical === false)!.dns).toEqual(
            original.adapters[2]!.dns,
        ); // virtual: untouched
        expect(driver.host.winInet).toMatchObject({
            enable: true,
            server: "127.0.0.1:5309",
            autoConfigUrl: null,
        });
        expect(driver.host.winInet.override).toContain("sentinel.local");
        expect(driver.host.winHttp).toEqual({ mode: "proxy", server: "127.0.0.1:5309", bypass: "<local>" });
        expect(driver.host.rules.map((r) => r.name)).toEqual([
            "SentinelProxy-KS-Engine",
            "SentinelProxy-KS-LAN",
        ]);
        expect(Object.values(driver.host.policy).every((p) => p.outbound === "block")).toBe(true);

        const j = (await journal.load())!;
        expect(j.adapters).toEqual([
            {
                index: 12,
                name: "Wi-Fi",
                guid: wifi().guid,
                v4: { mode: "static", servers: ["9.9.9.9", "1.1.1.1"] },
                v6: { mode: "dhcp" },
            },
        ]);
        expect(j.winInet).toEqual(original.winInet);
        expect(j.winHttp).toEqual({ mode: "direct" });
        expect(j.firewallPolicy).toEqual(original.policy);

        // idempotent: a second pass changes nothing
        const before = driver.commands.length;
        await reconciler.reconcile(desired({ killSwitch: "full" }));
        expect(driver.commands.length).toBe(before);

        // a "crash" and a new process: the journal still holds the pre-SentinelProxy state
        const again = new HostReconciler({ driver, journal, log: silentLogger, selfTest: async () => null });
        await again.reconcile(desired({ killSwitch: "full" }));
        expect((await journal.load())!.adapters[0]!.v4).toEqual({
            mode: "static",
            servers: ["9.9.9.9", "1.1.1.1"],
        });

        const report = await again.stop("fail_open");
        expect(report!.errors).toEqual([]);
        expect(driver.host).toEqual(original); // exactly the previous state
        expect(await journal.load()).toBeNull();
    });

    it("fail_closed keeps everything in place on stop", async () => {
        await reconciler.reconcile(desired({ failMode: "fail_closed", killSwitch: "proxy_only" }));
        expect(await reconciler.stop("fail_closed")).toBeNull();
        expect(wifi().dns.v4).toEqual({ mode: "static", servers: ["127.0.0.1"] });
        expect(await journal.loadFailMode()).toBe("fail_closed");
        expect(await journal.load()).not.toBeNull();
        // a later explicit restore still returns to the original
        await restoreFromJournal(driver, journal);
        expect(driver.host).toEqual(original);
    });

    it("keeps journal entries it could not restore", async () => {
        await reconciler.reconcile(desired({ systemProxy: false }));
        driver.host.adapters = driver.host.adapters.filter((a) => a.name !== "Wi-Fi"); // adapter vanished
        const report = await restoreFromJournal(driver, journal);
        expect(report.errors[0]).toContain("no longer present");
        expect((await journal.load())!.adapters).toHaveLength(1);
    });

    it("reports nothing to do without a journal", async () => {
        expect(await restoreFromJournal(driver, journal)).toEqual({
            source: "none",
            changes: [],
            errors: [],
        });
        expect(await journal.loadFailMode()).toBe("fail_open"); // unknown → fail_open
    });
});

describe("reconciler", () => {
    it("never points DNS at 127.0.0.1 unless the listener is on 53 and the self-test passes", async () => {
        let st = await reconciler.reconcile(desired({ dnsPort: 15353 }));
        expect(st.systemDnsApplied).toBe(false);
        expect(st.drift[0]!.message).toContain("port 15353");
        expect(wifi().dns.v4).toEqual({ mode: "dhcp" });
        st = await reconciler.reconcile(desired({ dnsPort: null }));
        expect(st.drift[0]!.message).toContain("not running");
        selfTestResult = "no answer for example.com";
        st = await reconciler.reconcile(desired());
        expect(st.drift[0]!.message).toContain("no answer for example.com");
        expect(wifi().dns.v4).toEqual({ mode: "dhcp" });
        // applied, then the self-test starts failing: DNS goes back to the journaled value (fail_open)
        selfTestResult = null;
        await reconciler.reconcile(desired());
        expect(wifi().dns.v4).toEqual({ mode: "static", servers: ["127.0.0.1"] });
        selfTestResult = "upstreams down";
        await reconciler.reconcile(desired());
        expect(wifi().dns).toEqual(original.adapters[0]!.dns);
    });

    it("detects drift (changed outside SentinelProxy), reports it and re-applies", async () => {
        await reconciler.reconcile(desired({ killSwitch: "proxy_only" }));
        wifi().dns.v4 = { mode: "static", servers: ["8.8.8.8"] };
        driver.host.winInet.enable = false;
        driver.host.rules = driver.host.rules.filter((r) => r.name !== "SentinelProxy-KS-Other-UDP");
        driver.host.policy.private.outbound = "allow";
        const st = await reconciler.reconcile(desired({ killSwitch: "proxy_only" }));
        expect(st.drift.map((d) => d.field)).toEqual([
            "system_dns.Wi-Fi",
            "system_proxy.wininet",
            "kill_switch.SentinelProxy-KS-Other-UDP",
            "kill_switch.private",
        ]);
        expect(st.drift[0]).toMatchObject({ desired: "127.0.0.1", actual: "8.8.8.8" });
        expect(wifi().dns.v4).toEqual({ mode: "static", servers: ["127.0.0.1"] });
        expect(driver.host.winInet.enable).toBe(true);
        expect(driver.host.rules).toHaveLength(6);
        // the journal still has the original values, not the outside change
        expect((await journal.load())!.adapters[0]!.v4).toEqual({ mode: "dhcp" });
        expect((await reconciler.reconcile(desired({ killSwitch: "proxy_only" }))).drift).toEqual([]);
    });

    it("kill switch modes: proxy_only rules, switch to full, then off restores the policy", async () => {
        await reconciler.reconcile(
            desired({ systemDns: false, systemProxy: false, killSwitch: "proxy_only" }),
        );
        expect(driver.host.rules.map((r) => r.name)).toEqual([
            "SentinelProxy-KS-Engine",
            "SentinelProxy-KS-LAN",
            "SentinelProxy-KS-Other-TCP",
            "SentinelProxy-KS-Other-UDP",
            "SentinelProxy-KS-ICMPv4",
            "SentinelProxy-KS-ICMPv6",
        ]);
        const proxyOnly = killSwitchRules("proxy_only", "C:\\n.exe");
        expect(proxyOnly.find((r) => r.name.endsWith("Other-TCP"))!.remotePort).toBe("1-79,81-442,444-65535");
        expect(proxyOnly.find((r) => r.name.endsWith("Other-UDP"))!.remotePort).toBe("1-442,444-65535"); // QUIC blocked
        expect(killSwitchRules("off", "x")).toEqual([]);
        await reconciler.reconcile(desired({ systemDns: false, systemProxy: false, killSwitch: "full" }));
        expect(driver.host.rules.map((r) => r.name)).toEqual([
            "SentinelProxy-KS-Engine",
            "SentinelProxy-KS-LAN",
        ]);
        const st = await reconciler.reconcile(
            desired({ systemDns: false, systemProxy: false, killSwitch: "off" }),
        );
        expect(st.killSwitchActive).toBe(false);
        expect(driver.host.rules).toEqual([]);
        expect(driver.host.policy).toEqual(original.policy);
    });

    it("turning a setting off restores just that part", async () => {
        await reconciler.reconcile(desired());
        await reconciler.reconcile(desired({ systemProxy: false }));
        expect(driver.host.winInet).toEqual(original.winInet);
        expect(driver.host.winHttp).toEqual(original.winHttp);
        expect(wifi().dns.v4).toEqual({ mode: "static", servers: ["127.0.0.1"] }); // DNS still applied
        await reconciler.reconcile(desired({ systemProxy: false, systemDns: false }));
        expect(driver.host).toEqual(original);
        expect(await journal.load()).toBeNull();
    });

    it("leaves an unreadable WinHTTP setting alone, and reports a missing proxy listener", async () => {
        driver.host.winHttp = { mode: "unknown", raw: "???" };
        let st = await reconciler.reconcile(desired({ systemDns: false }));
        expect(st.systemProxyApplied).toBe(false);
        expect(st.drift[0]!.message).toContain("not understood");
        expect(driver.host.winHttp).toEqual({ mode: "unknown", raw: "???" });
        st = await reconciler.reconcile(desired({ systemDns: false, proxyPort: null }));
        expect(st.drift.some((d) => d.message.includes("proxy is not listening"))).toBe(true);
        expect(driver.host.winInet).toEqual(original.winInet); // put back
    });

    it("reports a missing adapter and driver errors as drift instead of failing", async () => {
        driver.host.adapters = [];
        let st = await reconciler.reconcile(desired({ systemProxy: false }));
        expect(st.drift[0]!.message).toContain("no active physical");
        const broken = new DryRunDriver(null, sampleHost());
        broken.getWinInetProxy = async () => {
            throw new Error("registry unavailable");
        };
        const r = new HostReconciler({
            driver: broken,
            journal,
            log: silentLogger,
            selfTest: async () => null,
        });
        st = await r.reconcile(desired());
        expect(st.systemDnsApplied).toBe(true);
        expect(st.systemProxyApplied).toBe(false);
        expect(st.drift.some((d) => d.message.includes("registry unavailable"))).toBe(true);
    });

    it("does nothing without administrator rights (Windows driver, recorded)", async () => {
        const log: Command[] = [];
        const win = new WindowsDriver(
            recordingRunner({ adapters: real("real-adapters.json") }, log, { elevated: false }),
        );
        const r = new HostReconciler({ driver: win, journal, log: silentLogger, selfTest: async () => null });
        const st = await r.reconcile(desired({ killSwitch: "full" }));
        expect(st.drift[0]!.message).toContain("not running as administrator");
        expect(log.filter((c) => c.mutates)).toEqual([]);
    });

    it("applies the real PC's Wi-Fi through the Windows driver (recorded argv)", async () => {
        const log: Command[] = [];
        const win = new WindowsDriver(
            recordingRunner(
                {
                    adapters: real("real-adapters.json"),
                    rules: "[]",
                    profiles: real("real-firewall-profiles.json"),
                    internet: real("real-reg-internet-settings.txt"),
                    winhttp: real("real-winhttp-show-proxy.txt"),
                },
                log,
            ),
        );
        const r = new HostReconciler({ driver: win, journal, log: silentLogger, selfTest: async () => null });
        await r.reconcile(desired({ killSwitch: "full" }));
        expect(log.filter((c) => c.mutates).map(formatCommand)).toEqual([
            "netsh interface ipv4 set dnsservers name=12 source=static address=127.0.0.1 register=primary validate=no",
            "netsh interface ipv6 set dnsservers name=12 source=static address=none validate=no",
            `reg add "${INTERNET_SETTINGS}" /v ProxyEnable /t REG_DWORD /d 1 /f`,
            `reg add "${INTERNET_SETTINGS}" /v ProxyServer /t REG_SZ /d 127.0.0.1:5309 /f`,
            `reg add "${INTERNET_SETTINGS}" /v ProxyOverride /t REG_SZ /d localhost;127.*;10.*;192.168.*;sentinel.local;<local> /f`,
            "netsh winhttp set proxy proxy-server=127.0.0.1:5309 bypass-list=<local>",
            `netsh advfirewall firewall add rule name=SentinelProxy-KS-Engine dir=out action=allow enable=yes profile=any "program=C:\\Program Files\\nodejs\\node.exe" "description=SentinelProxy kill switch: the engine itself"`,
            expect.stringContaining("name=SentinelProxy-KS-LAN"),
            "netsh advfirewall set domainprofile firewallpolicy notconfigured,blockoutbound",
            "netsh advfirewall set privateprofile firewallpolicy notconfigured,blockoutbound",
            "netsh advfirewall set publicprofile firewallpolicy notconfigured,blockoutbound",
        ]);
        expect((await journal.load())!.adapters).toEqual([
            {
                index: 12,
                name: "Wi-Fi",
                guid: "{00000000-0000-4000-8000-000000000005}",
                v4: { mode: "dhcp" },
                v6: { mode: "dhcp" },
            },
        ]);
    });
});

describe("emergency reset (dry run)", () => {
    it("DHCP everywhere, proxy off, WinHTTP direct, managed rules removed, outbound reopened", async () => {
        driver.host.winInet = { enable: true, server: "127.0.0.1:5309", override: null, autoConfigUrl: null };
        driver.host.winHttp = { mode: "proxy", server: "127.0.0.1:5309", bypass: null };
        driver.host.rules = [
            { name: "SentinelProxy-KS-LAN", direction: "out", action: "allow", enabled: true },
            { name: "Chakhdi DNS (UDP 53)", direction: "in", action: "allow", enabled: true },
            { name: "ChakhdiKillSwitch", direction: "out", action: "block", enabled: true },
        ];
        driver.host.policy.public.outbound = "block";
        driver.host.adapters[0]!.dns = {
            v4: { mode: "static", servers: ["127.0.0.1"] },
            v6: { mode: "static", servers: [] },
        };
        await journal.recordWinInet(original.winInet);
        const report = await emergencyReset(driver, journal);
        expect(report.errors).toEqual([]);
        expect(report.changes).toHaveLength(9);
        expect(
            driver.host.adapters.every((a: Adapter) => a.dns.v4.mode === "dhcp" && a.dns.v6.mode === "dhcp"),
        ).toBe(true);
        expect(driver.host.winInet.enable).toBe(false);
        expect(driver.host.winHttp).toEqual({ mode: "direct" });
        expect(driver.host.rules).toEqual([]);
        expect(driver.host.policy.public.outbound).toBe("allow");
        expect(await journal.load()).toBeNull();
        expect((await emergencyReset(driver)).changes).toEqual([]); // second run: nothing left
    });
});

// ------------------------------------------------------------------ DNS self-test

describe("DNS self-test", () => {
    let server: dgram.Socket;
    let port: number;
    let probeRcode: number;
    beforeEach(async () => {
        probeRcode = 3; // NXDOMAIN still proves resolution works
        server = dgram.createSocket("udp4");
        server.on("message", (msg, rinfo) => {
            const q = dnsPacket.decode(msg);
            const name = q.questions?.[0]?.name;
            const local = name === "sentinel.local";
            const out = dnsPacket.encode({
                type: "response",
                id: q.id,
                flags: dnsPacket.RECURSION_DESIRED | (local ? 0 : probeRcode),
                questions: q.questions,
                answers: local ? [{ type: "A", name: "sentinel.local", data: "127.0.0.1", ttl: 60 }] : [],
            });
            server.send(out, rinfo.port, rinfo.address);
        });
        await new Promise<void>((r) => server.bind(0, "127.0.0.1", r));
        port = server.address().port;
    });
    afterEach(() => server.close());

    it("passes when the dashboard name answers locally and a public name resolves", async () => {
        expect(
            await dnsSelfTest({ listenHost: "0.0.0.0", port, dashboardHostname: "sentinel.local" }),
        ).toBeNull();
    });
    it("fails on SERVFAIL, a missing local answer, no listener, or a non-loopback bind", async () => {
        probeRcode = 2;
        expect(
            await dnsSelfTest({ listenHost: "127.0.0.1", port, dashboardHostname: "sentinel.local" }),
        ).toContain("SERVFAIL");
        expect(
            await dnsSelfTest({ listenHost: "127.0.0.1", port, dashboardHostname: "other.local" }),
        ).toContain("answered the dashboard name");
        const free = dgram.createSocket("udp4");
        await new Promise<void>((r) => free.bind(0, "127.0.0.1", r));
        const freePort = free.address().port;
        free.close();
        expect(
            await dnsSelfTest({
                listenHost: "127.0.0.1",
                port: freePort,
                dashboardHostname: "sentinel.local",
                timeoutMs: 300,
            }),
        ).toContain("does not answer");
        expect(
            await dnsSelfTest({ listenHost: "192.168.1.5", port, dashboardHostname: "sentinel.local" }),
        ).toContain("bound to 192.168.1.5");
    });
});

describe("journal file", () => {
    it("is written atomically, separately for the dry run, and validated on load", async () => {
        const data = mkdtempSync(path.join(tmpdir(), "sentinel-j-"));
        expect(Journal.forDataDir(data, "dryrun").dir).toBe(path.join(data, "host-state-dryrun"));
        const j = Journal.forDataDir(data);
        await j.recordWinHttp({ mode: "direct" });
        await j.recordWinHttp({ mode: "proxy", server: "x:1", bypass: null }); // first value wins
        expect((await j.load())!.winHttp).toEqual({ mode: "direct" });
        const { writeFileSync } = await import("node:fs");
        writeFileSync(j.file, '{"version":2}');
        await expect(j.load()).rejects.toThrow(/version/);
        rmSync(data, { recursive: true, force: true });
    });
});
