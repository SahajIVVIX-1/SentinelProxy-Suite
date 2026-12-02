/**
 * The host reconciler: compares the desired host state (system settings, fail_mode, kill switch mode,
 * what the engine is listening on) with the actual one, and changes only what differs. It runs after
 * every configuration change and every HOST_RECONCILE_SECONDS, so a setting changed behind its back is
 * noticed (reported as drift) and put back.
 *  - System DNS points at 127.0.0.1 only when the DNS listener is on port 53 and a self-test query
 *    through it succeeds; IPv6 DNS servers are cleared so they cannot bypass it. If the self-test fails
 *    later, the journaled DNS is put back (fail_open) rather than leaving the host without DNS.
 *  - System proxy: WinINET (per user) and WinHTTP (machine) point at 127.0.0.1:<proxy port>.
 *  - Kill switch: killswitch.ts.
 *  - Every first change of a setting is journaled before it is made (journal.ts).
 *  - Trial mode (trial.ts): a new host change must be confirmed in time, or it is undone and kept
 *    undone until the setting is turned off and on again.
 * On a graceful stop: fail_open restores the journal; fail_closed leaves everything in place.
 */
import type { Logger } from "../util/log.js";
import {
    type DnsSetting,
    describeDns,
    type HostDriver,
    PROFILES,
    sameDns,
    sameWinHttp,
    sameWinInet,
    selectAdapters,
    type WinInetProxy,
} from "./driver.js";
import type { FailMode, Journal } from "./journal.js";
import { KS_PREFIX, type KillSwitchMode, killSwitchRules } from "./killswitch.js";
import { type RestoreReport, restoreFromJournal } from "./restore.js";
import { PART_LABEL, type PendingTrial, type TrialKeys, type TrialPart, type TrialStore } from "./trial.js";

export interface HostDesired {
    systemDns: boolean;
    systemProxy: boolean;
    killSwitch: KillSwitchMode;
    failMode: FailMode;
    /** Port the DNS listener is bound to (null: not listening). */
    dnsPort: number | null;
    /** Port the proxy is bound to (null: not listening). */
    proxyPort: number | null;
    /** Extra WinINET bypass entries (the dashboard hostname). */
    proxyBypass: string[];
    /** Path of the engine's node.exe (kill switch exemption). */
    enginePath: string;
}

export interface HostDriftItem {
    field: string;
    desired: string | null;
    actual: string | null;
    message: string;
}

export interface HostStatus {
    systemDnsApplied: boolean;
    systemProxyApplied: boolean;
    killSwitchActive: boolean;
    drift: HostDriftItem[];
    checkedAt: string | null;
    /** The host changes waiting for confirmation (trial mode), if any. */
    trial: PendingTrial | null;
}

export interface ReconcilerOptions {
    driver: HostDriver;
    journal: Journal;
    log: Logger;
    /** null when DNS through the engine works; otherwise the reason it does not. */
    selfTest: () => Promise<string | null>;
    /** SYSTEM_ADAPTERS: explicit adapter names (default: active physical Ethernet/Wi-Fi). */
    adapterNames?: readonly string[];
    now?: () => Date;
    /** Trial mode; without it every change is applied for good at once. */
    trial?: TrialStore;
}

const LOOPBACK_DNS: DnsSetting = { mode: "static", servers: ["127.0.0.1"] };
const NO_DNS: DnsSetting = { mode: "static", servers: [] };
const clip = (s: string, n = 200) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const message = (err: unknown) => (err instanceof Error ? err.message : String(err));

export class HostReconciler {
    status: HostStatus = {
        systemDnsApplied: false,
        systemProxyApplied: false,
        killSwitchActive: false,
        drift: [],
        checkedAt: null,
        trial: null,
    };
    private chain: Promise<unknown> = Promise.resolve();
    /** What this process has applied, to tell "changed outside SentinelProxy" from a first apply. */
    private applied = { dns: false, proxy: false, killSwitch: false };

    constructor(private readonly o: ReconcilerOptions) {}

    /** Serialised: concurrent calls run one after another. */
    reconcile(desired: HostDesired): Promise<HostStatus> {
        const run = () => this.run(desired);
        const next = this.chain.then(run, run);
        this.chain = next.catch(() => {});
        return next;
    }

    private async run(d: HostDesired): Promise<HostStatus> {
        const drift: HostDriftItem[] = [];
        const add = (field: string, desired: string | null, actual: string | null, msg: string) =>
            drift.push({
                field,
                desired: desired && clip(desired),
                actual: actual && clip(actual),
                message: clip(msg, 300),
            });
        const { driver, journal, log } = this.o;
        await journal
            .saveFailMode(d.failMode)
            .catch((err: unknown) => log.warn({ err }, "cannot save fail mode"));

        if (driver.kind === "windows" && !(await driver.isElevated().catch(() => false))) {
            const wanted = d.systemDns || d.systemProxy || d.killSwitch !== "off";
            if (wanted)
                add(
                    "host",
                    "elevated",
                    "not elevated",
                    "host settings not applied: the engine is not running as administrator",
                );
            this.status = {
                systemDnsApplied: false,
                systemProxyApplied: false,
                killSwitchActive: false,
                drift,
                checkedAt: this.now(),
                trial: this.status.trial,
            };
            return this.status;
        }
        let trial: PendingTrial | null = null;
        if (this.o.trial) {
            const decision = await this.o.trial.gate(this.trialKeys(d));
            trial = decision.pending;
            const seconds = this.o.trial.seconds;
            for (const p of decision.expiredNow)
                log.warn(
                    { part: p },
                    `trial expired: the ${PART_LABEL[p]} change was not confirmed within ${seconds} s; undoing it`,
                );
            if (decision.started.length)
                log.warn(
                    { parts: decision.started, id: trial?.id, deadline: trial?.deadline },
                    `trial started (${decision.started.map((p) => PART_LABEL[p]).join(", ")}): keep it with ` +
                        `\`sentinel-engine confirm\` or "Keep these changes" in the dashboard within ${seconds} s, or it is undone`,
                );
            for (const p of decision.suppressed)
                add(
                    `trial.${p}`,
                    "confirmed",
                    "undone",
                    `the ${PART_LABEL[p]} change was not confirmed in time and was undone; turn the setting off and on again to retry`,
                );
            d = this.suppress(d, decision.suppressed);
        }

        const dns = await this.reconcileDns(d, add).catch((err: unknown) => {
            add("system_dns", "127.0.0.1", null, `system DNS: ${message(err)}`);
            return false;
        });
        const proxy = await this.reconcileProxy(d, add).catch((err: unknown) => {
            add("system_proxy", null, null, `system proxy: ${message(err)}`);
            return false;
        });
        const ks = await this.reconcileKillSwitch(d, add).catch((err: unknown) => {
            add("kill_switch", d.killSwitch, null, `kill switch: ${message(err)}`);
            return false;
        });
        this.status = {
            systemDnsApplied: dns,
            systemProxyApplied: proxy,
            killSwitchActive: ks,
            drift,
            checkedAt: this.now(),
            trial,
        };
        if (drift.length) log.warn({ drift: drift.map((x) => x.message) }, "host drift");
        return this.status;
    }

    /** Part -> key of the settings it would apply (absent: the part changes nothing). */
    private trialKeys(d: HostDesired): TrialKeys {
        const keys: TrialKeys = {};
        if (d.systemDns && d.dnsPort === 53)
            keys.dns = JSON.stringify({ server: "127.0.0.1", adapters: this.o.adapterNames ?? [] });
        if (d.systemProxy && d.proxyPort !== null)
            keys.proxy = JSON.stringify({ server: `127.0.0.1:${d.proxyPort}`, bypass: d.proxyBypass });
        if (d.killSwitch !== "off") keys.killSwitch = d.killSwitch;
        return keys;
    }

    private suppress(d: HostDesired, parts: TrialPart[]): HostDesired {
        if (!parts.length) return d;
        return {
            ...d,
            systemDns: parts.includes("dns") ? false : d.systemDns,
            systemProxy: parts.includes("proxy") ? false : d.systemProxy,
            killSwitch: parts.includes("killSwitch") ? "off" : d.killSwitch,
        };
    }

    /** Keep the host changes on trial (all of them, or only trial `id`). Returns what was kept. */
    async confirm(id?: string): Promise<TrialPart[] | null> {
        if (!this.o.trial) return null;
        const parts = await this.o.trial.confirm(id);
        if (parts) {
            this.o.log.info({ parts, id }, "trial confirmed: the host changes are kept");
            this.status = { ...this.status, trial: null };
        }
        return parts;
    }

    private now(): string {
        return (this.o.now?.() ?? new Date()).toISOString();
    }

    private async undo(
        parts: Array<"dns" | "proxy" | "firewall">,
        add: (f: string, d: string | null, a: string | null, m: string) => void,
    ): Promise<void> {
        const report = await restoreFromJournal(this.o.driver, this.o.journal, parts);
        for (const c of report.changes) this.o.log.info({ change: c }, "host setting restored");
        for (const e of report.errors)
            add(parts[0] === "firewall" ? "kill_switch" : `system_${parts[0]}`, null, null, e);
    }

    // ------------------------------------------------------------------ system DNS

    private async reconcileDns(
        d: HostDesired,
        add: (f: string, d: string | null, a: string | null, m: string) => void,
    ): Promise<boolean> {
        if (!d.systemDns) {
            if (this.applied.dns || (await this.o.journal.load())?.adapters.length)
                await this.undo(["dns"], add);
            this.applied.dns = false;
            return false;
        }
        const why =
            d.dnsPort === null
                ? "the DNS listener is not running"
                : d.dnsPort !== 53
                  ? `the DNS listener is on port ${d.dnsPort}; Windows can only use DNS servers on port 53`
                  : await this.o.selfTest();
        if (why) {
            add("system_dns", "127.0.0.1", "not applied", `system DNS not pointed at SentinelProxy: ${why}`);
            // never leave the host pointed at a DNS server that does not answer
            if (d.failMode === "fail_open" && (await this.o.journal.load())?.adapters.length)
                await this.undo(["dns"], add);
            this.applied.dns = false;
            return false;
        }
        const adapters = selectAdapters(await this.o.driver.listAdapters(), this.o.adapterNames);
        if (!adapters.length) {
            add(
                "system_dns",
                "127.0.0.1",
                "no adapter",
                "no active physical Ethernet or Wi-Fi adapter to configure",
            );
            return false;
        }
        for (const a of adapters) {
            for (const [fam, want] of [
                [4, LOOPBACK_DNS],
                [6, NO_DNS],
            ] as const) {
                const key = fam === 4 ? "v4" : "v6";
                const current = a.dns[key];
                if (sameDns(current, want)) continue;
                if (this.applied.dns) {
                    add(
                        `system_dns.${a.name}`,
                        describeDns(want),
                        describeDns(current),
                        `${a.name}: IPv${fam} DNS was changed outside SentinelProxy (${describeDns(current)}); re-applied`,
                    );
                }
                await this.o.journal.recordAdapterDns(a, fam, current);
                await this.o.driver.setAdapterDns(a, fam, want);
                this.o.log.info(
                    { adapter: a.name, family: fam, from: describeDns(current), to: describeDns(want) },
                    "system DNS set",
                );
            }
        }
        this.applied.dns = true;
        return true;
    }

    // ------------------------------------------------------------------ system proxy

    private async reconcileProxy(
        d: HostDesired,
        add: (f: string, d: string | null, a: string | null, m: string) => void,
    ): Promise<boolean> {
        if (!d.systemProxy) {
            const j = await this.o.journal.load();
            if (this.applied.proxy || j?.winInet || j?.winHttp) await this.undo(["proxy"], add);
            this.applied.proxy = false;
            return false;
        }
        if (d.proxyPort === null) {
            add(
                "system_proxy",
                "127.0.0.1",
                "not applied",
                "system proxy not set: the proxy is not listening",
            );
            const j = await this.o.journal.load();
            if (j?.winInet || j?.winHttp) await this.undo(["proxy"], add);
            this.applied.proxy = false;
            return false;
        }
        const server = `127.0.0.1:${d.proxyPort}`;
        const bypass = ["localhost", "127.*", "10.*", "192.168.*", ...d.proxyBypass, "<local>"];
        const wantInet: WinInetProxy = {
            enable: true,
            server,
            override: bypass.join(";"),
            autoConfigUrl: null,
        };
        const inet = await this.o.driver.getWinInetProxy();
        if (!sameWinInet(inet, wantInet)) {
            if (this.applied.proxy)
                add(
                    "system_proxy.wininet",
                    server,
                    inet.enable ? (inet.server ?? "on") : "off",
                    "WinINET proxy was changed outside SentinelProxy; re-applied",
                );
            await this.o.journal.recordWinInet(inet);
            await this.o.driver.setWinInetProxy(wantInet);
            this.o.log.info({ server }, "WinINET proxy set");
        }
        let ok = true;
        const http = await this.o.driver.getWinHttpProxy();
        if (http.mode === "unknown") {
            ok = false;
            add(
                "system_proxy.winhttp",
                server,
                "unknown",
                "WinHTTP proxy output not understood (non-English Windows?); left unchanged",
            );
        } else {
            const wantHttp = { mode: "proxy" as const, server, bypass: "<local>" };
            if (!sameWinHttp(http, wantHttp)) {
                if (this.applied.proxy)
                    add(
                        "system_proxy.winhttp",
                        server,
                        http.mode,
                        "WinHTTP proxy was changed outside SentinelProxy; re-applied",
                    );
                await this.o.journal.recordWinHttp(http);
                await this.o.driver.setWinHttpProxy(wantHttp);
                this.o.log.info({ server }, "WinHTTP proxy set");
            }
        }
        this.applied.proxy = true;
        return ok;
    }

    // ------------------------------------------------------------------ kill switch

    private async reconcileKillSwitch(
        d: HostDesired,
        add: (f: string, d: string | null, a: string | null, m: string) => void,
    ): Promise<boolean> {
        const existing = (await this.o.driver.listFirewallRules()).filter((r) =>
            r.name.startsWith(KS_PREFIX),
        );
        if (d.killSwitch === "off") {
            if (existing.length || (await this.o.journal.load())?.firewallPolicy)
                await this.undo(["firewall"], add);
            this.applied.killSwitch = false;
            return false;
        }
        const wanted = killSwitchRules(d.killSwitch, d.enginePath);
        const names = new Set(wanted.map((r) => r.name));
        // allow rules first, so the engine never loses its connection when outbound turns to Block
        for (const r of existing) if (!names.has(r.name)) await this.o.driver.deleteFirewallRule(r.name);
        const have = new Set(existing.map((r) => r.name));
        for (const r of wanted) {
            if (have.has(r.name)) continue;
            if (this.applied.killSwitch)
                add(
                    `kill_switch.${r.name}`,
                    "present",
                    "missing",
                    `firewall rule ${r.name} was removed outside SentinelProxy; re-added`,
                );
            await this.o.driver.addFirewallRule(r);
        }
        const policy = await this.o.driver.getFirewallPolicy();
        if (PROFILES.some((p) => policy[p].outbound !== "block")) {
            await this.o.journal.recordFirewallPolicy(policy);
            for (const p of PROFILES) {
                if (policy[p].outbound === "block") continue;
                if (this.applied.killSwitch)
                    add(
                        `kill_switch.${p}`,
                        "block",
                        policy[p].outbound,
                        `${p} profile outbound default was changed outside SentinelProxy; re-applied`,
                    );
                await this.o.driver.setFirewallOutbound(p, "block", policy[p].inbound);
            }
            this.o.log.info({ mode: d.killSwitch }, "kill switch engaged");
        }
        this.applied.killSwitch = true;
        return true;
    }

    // ------------------------------------------------------------------ stop / restore

    /** Graceful stop: fail_open puts the journaled state back; fail_closed leaves it. */
    async stop(failMode: FailMode): Promise<RestoreReport | null> {
        await this.chain;
        if (failMode === "fail_closed") {
            this.o.log.warn(
                "fail_closed: host settings stay pointed at SentinelProxy while the engine is stopped",
            );
            return null;
        }
        const report = await restoreFromJournal(this.o.driver, this.o.journal);
        for (const c of report.changes) this.o.log.info({ change: c }, "host setting restored");
        for (const e of report.errors) this.o.log.error({ error: e }, "host restore problem");
        this.applied = { dns: false, proxy: false, killSwitch: false };
        return report;
    }
}
