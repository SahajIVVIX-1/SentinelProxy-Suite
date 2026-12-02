/**
 * Putting the host back.
 *  - restoreFromJournal: exactly the journaled previous state (all of it, or only some parts), then
 *    the firewall rules SentinelProxy created (and v1's Chakhdi* rules on a full restore).
 *  - emergencyReset: no journal needed. Every adapter's DNS back to DHCP, system proxy off, WinHTTP
 *    direct, SentinelProxy-* / Chakhdi* rules removed, a blocked outbound default reopened.
 * Both return the list of changes they made (for `sentinel-engine restore` and the logs).
 */
import {
    type FirewallRule,
    type HostDriver,
    isManagedRuleName,
    LEGACY_RULE_PREFIX,
    PROFILES,
    sameDns,
    sameWinHttp,
    sameWinInet,
    describeDns,
} from "./driver.js";
import type { Journal } from "./journal.js";
import { KS_PREFIX } from "./killswitch.js";

export interface RestoreReport {
    source: "journal" | "emergency" | "none";
    changes: string[];
    errors: string[];
}

export type RestorePart = "dns" | "proxy" | "firewall";
const ALL: readonly RestorePart[] = ["dns", "proxy", "firewall"];

const message = (err: unknown) => (err instanceof Error ? err.message : String(err));

async function deleteRules(driver: HostDriver, rules: FirewallRule[], report: RestoreReport): Promise<void> {
    for (const r of rules) {
        try {
            await driver.deleteFirewallRule(r.name);
            report.changes.push(`firewall: removed rule "${r.name}"`);
        } catch (err) {
            report.errors.push(`firewall: cannot remove "${r.name}": ${message(err)}`);
        }
    }
}

/**
 * Restore the journaled state. With `parts`, only those parts are restored and removed from the
 * journal; the journal file is deleted once nothing is left in it.
 */
export async function restoreFromJournal(
    driver: HostDriver,
    journal: Journal,
    parts: readonly RestorePart[] = ALL,
): Promise<RestoreReport> {
    const report: RestoreReport = { source: "journal", changes: [], errors: [] };
    const j = await journal.load();
    const full = parts.length === ALL.length;

    if (parts.includes("firewall")) {
        let ok = true;
        // reopen the default outbound policy first, then remove the rules
        if (j?.firewallPolicy) {
            try {
                const current = await driver.getFirewallPolicy();
                for (const p of PROFILES) {
                    const want = j.firewallPolicy[p].outbound;
                    if (current[p].outbound !== want) {
                        await driver.setFirewallOutbound(p, want, current[p].inbound);
                        report.changes.push(
                            `firewall: ${p} profile default outbound ${current[p].outbound} → ${want}`,
                        );
                    }
                }
            } catch (err) {
                ok = false;
                report.errors.push(`firewall policy: ${message(err)}`);
            }
        }
        try {
            const rules = (await driver.listFirewallRules()).filter(
                (r) =>
                    isManagedRuleName(r.name) &&
                    (full || r.name.startsWith(KS_PREFIX)) &&
                    (full || !r.name.startsWith(LEGACY_RULE_PREFIX)),
            );
            const before = report.errors.length;
            await deleteRules(driver, rules, report);
            if (report.errors.length > before) ok = false;
        } catch (err) {
            ok = false;
            report.errors.push(`firewall rules: ${message(err)}`);
        }
        if (j && ok) j.firewallPolicy = null;
    }

    if (j && parts.includes("dns") && j.adapters.length) {
        try {
            const adapters = await driver.listAdapters();
            j.adapters = (
                await Promise.all(
                    j.adapters.map(async (entry) => {
                        const a =
                            adapters.find((x) => x.guid === entry.guid) ??
                            adapters.find((x) => x.index === entry.index);
                        if (!a) {
                            report.errors.push(
                                `dns: adapter "${entry.name}" is no longer present; its journal entry is kept`,
                            );
                            return entry;
                        }
                        let keep = false;
                        for (const fam of [4, 6] as const) {
                            const key = fam === 4 ? "v4" : "v6";
                            const want = entry[key];
                            if (!want) continue;
                            try {
                                if (!sameDns(a.dns[key], want)) {
                                    await driver.setAdapterDns(a, fam, want);
                                    report.changes.push(
                                        `dns: ${a.name} IPv${fam} ${describeDns(a.dns[key])} → ${describeDns(want)}`,
                                    );
                                }
                                delete entry[key];
                            } catch (err) {
                                keep = true;
                                report.errors.push(`dns: ${a.name} IPv${fam}: ${message(err)}`);
                            }
                        }
                        return keep ? entry : null;
                    }),
                )
            ).filter((e): e is NonNullable<typeof e> => e !== null);
        } catch (err) {
            report.errors.push(`dns: ${message(err)}`);
        }
    }

    if (j && parts.includes("proxy")) {
        if (j.winInet) {
            try {
                const current = await driver.getWinInetProxy();
                if (!sameWinInet(current, j.winInet)) {
                    await driver.setWinInetProxy(j.winInet);
                    report.changes.push(
                        `proxy: WinINET ${current.enable ? `on (${current.server ?? ""})` : "off"} → ${j.winInet.enable ? `on (${j.winInet.server ?? ""})` : "off"}`,
                    );
                }
                j.winInet = null;
            } catch (err) {
                report.errors.push(`proxy: WinINET: ${message(err)}`);
            }
        }
        if (j.winHttp) {
            try {
                const current = await driver.getWinHttpProxy();
                if (current.mode === "unknown") throw new Error("cannot read the current WinHTTP proxy");
                if (!sameWinHttp(current, j.winHttp)) {
                    await driver.setWinHttpProxy(j.winHttp);
                    report.changes.push(`proxy: WinHTTP ${current.mode} → ${j.winHttp.mode}`);
                }
                j.winHttp = null;
            } catch (err) {
                report.errors.push(`proxy: WinHTTP: ${message(err)}`);
            }
        }
    }

    if (j) await journal.save(j);
    if (!j && !report.changes.length) report.source = "none";
    return report;
}

/** Reset without a journal (`sentinel-engine restore --emergency`, scripts/emergency-restore.ps1). */
export async function emergencyReset(driver: HostDriver, journal?: Journal): Promise<RestoreReport> {
    const report: RestoreReport = { source: "emergency", changes: [], errors: [] };
    try {
        const policy = await driver.getFirewallPolicy();
        for (const p of PROFILES) {
            if (policy[p].outbound === "block") {
                await driver.setFirewallOutbound(p, "allow", policy[p].inbound);
                report.changes.push(`firewall: ${p} profile default outbound block → allow`);
            }
        }
    } catch (err) {
        report.errors.push(`firewall policy: ${message(err)}`);
    }
    try {
        await deleteRules(
            driver,
            (await driver.listFirewallRules()).filter((r) => isManagedRuleName(r.name)),
            report,
        );
    } catch (err) {
        report.errors.push(`firewall rules: ${message(err)}`);
    }
    try {
        for (const a of await driver.listAdapters()) {
            for (const fam of [4, 6] as const) {
                const key = fam === 4 ? "v4" : "v6";
                if (a.dns[key].mode === "static") {
                    try {
                        await driver.setAdapterDns(a, fam, { mode: "dhcp" });
                        report.changes.push(`dns: ${a.name} IPv${fam} ${describeDns(a.dns[key])} → dhcp`);
                    } catch (err) {
                        report.errors.push(`dns: ${a.name} IPv${fam}: ${message(err)}`);
                    }
                }
            }
        }
    } catch (err) {
        report.errors.push(`dns: ${message(err)}`);
    }
    try {
        const inet = await driver.getWinInetProxy();
        if (inet.enable) {
            await driver.setWinInetProxy({ ...inet, enable: false });
            report.changes.push(`proxy: WinINET on (${inet.server ?? ""}) → off`);
        }
    } catch (err) {
        report.errors.push(`proxy: WinINET: ${message(err)}`);
    }
    try {
        const http = await driver.getWinHttpProxy();
        if (http.mode === "proxy") {
            await driver.setWinHttpProxy({ mode: "direct" });
            report.changes.push(`proxy: WinHTTP ${http.server} → direct`);
        } else if (http.mode === "unknown") {
            report.errors.push(
                "proxy: WinHTTP output not understood; run `netsh winhttp reset proxy` by hand",
            );
        }
    } catch (err) {
        report.errors.push(`proxy: WinHTTP: ${message(err)}`);
    }
    if (journal && !report.errors.length) await journal.remove();
    return report;
}
