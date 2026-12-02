/**
 * The host-state journal: DATA_DIR/host-state/journal.json (AUDIT #48).
 *  - Before the engine changes a setting for the first time, the exact previous value is written here
 *    (per adapter and address family: the static server list or DHCP; the WinINET values; the WinHTTP
 *    proxy; the firewall default policy).
 *  - An entry is never overwritten while the journal exists, so after a crash and a restart the journal
 *    still holds the state from before SentinelProxy, not SentinelProxy's own settings.
 *  - Restore puts back exactly these values, removes SentinelProxy-* (and v1 Chakhdi*) firewall rules,
 *    and deletes the journal.
 * Writes are atomic (temp file + rename). host-state/desired.json remembers the last fail_mode, so the
 * supervisor knows what to do when the engine dies.
 */
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { DnsSetting, FirewallPolicy, WinHttpProxy, WinInetProxy } from "./driver.js";

const Dns = z.union([
    z.object({ mode: z.literal("dhcp") }),
    z.object({ mode: z.literal("static"), servers: z.array(z.string()) }),
]);
const Default = z.enum(["allow", "block", "notconfigured"]);
const Policy = z.object({
    domain: z.object({ inbound: Default, outbound: Default }),
    private: z.object({ inbound: Default, outbound: Default }),
    public: z.object({ inbound: Default, outbound: Default }),
});

export const JournalSchema = z.object({
    version: z.literal(1),
    createdAt: z.string(),
    adapters: z.array(
        z.object({
            index: z.number().int(),
            name: z.string(),
            guid: z.string(),
            v4: Dns.optional(),
            v6: Dns.optional(),
        }),
    ),
    winInet: z
        .object({
            enable: z.boolean(),
            server: z.string().nullable(),
            override: z.string().nullable(),
            autoConfigUrl: z.string().nullable(),
        })
        .nullable(),
    winHttp: z
        .union([
            z.object({ mode: z.literal("direct") }),
            z.object({ mode: z.literal("proxy"), server: z.string(), bypass: z.string().nullable() }),
        ])
        .nullable(),
    firewallPolicy: Policy.nullable(),
});

export type HostJournal = z.infer<typeof JournalSchema>;
export type FailMode = "fail_open" | "fail_closed";

async function atomicWrite(file: string, data: string): Promise<void> {
    await mkdir(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    await writeFile(tmp, data, { encoding: "utf8", mode: 0o600 });
    await rename(tmp, file);
}

export class Journal {
    readonly file: string;
    readonly desiredFile: string;
    private queue: Promise<unknown> = Promise.resolve();

    constructor(
        readonly dir: string,
        private readonly now: () => Date = () => new Date(),
    ) {
        this.file = path.join(dir, "journal.json");
        this.desiredFile = path.join(dir, "desired.json");
    }

    /**
     * DATA_DIR/host-state for the Windows driver. The dry-run driver journals its simulated host in
     * DATA_DIR/host-state-dryrun, so a real restore can never apply simulated values.
     */
    static forDataDir(dataDir: string, driver: "windows" | "dryrun" = "windows"): Journal {
        return new Journal(path.join(dataDir, driver === "windows" ? "host-state" : "host-state-dryrun"));
    }

    async load(): Promise<HostJournal | null> {
        let text: string;
        try {
            text = await readFile(this.file, "utf8");
        } catch (err) {
            if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
            throw err;
        }
        return JournalSchema.parse(JSON.parse(text));
    }

    /** Serialised read-modify-write; `change` returns false to skip writing. */
    private update(change: (j: HostJournal) => boolean): Promise<void> {
        const run = async () => {
            const j = (await this.load()) ?? {
                version: 1 as const,
                createdAt: this.now().toISOString(),
                adapters: [],
                winInet: null,
                winHttp: null,
                firewallPolicy: null,
            };
            if (change(j)) await atomicWrite(this.file, `${JSON.stringify(j, null, 2)}\n`);
        };
        const next = this.queue.then(run, run);
        this.queue = next.catch(() => {});
        return next;
    }

    /** Remember an adapter's DNS for one family, unless it is already journaled. */
    recordAdapterDns(
        adapter: { index: number; name: string; guid: string },
        family: 4 | 6,
        before: DnsSetting,
    ): Promise<void> {
        const key = family === 4 ? "v4" : "v6";
        return this.update((j) => {
            let entry = j.adapters.find((a) => a.guid === adapter.guid && a.index === adapter.index);
            if (!entry) {
                entry = { index: adapter.index, name: adapter.name, guid: adapter.guid };
                j.adapters.push(entry);
            }
            if (entry[key]) return false;
            entry[key] = structuredClone(before);
            return true;
        });
    }

    recordWinInet(before: WinInetProxy): Promise<void> {
        return this.update((j) => (j.winInet ? false : ((j.winInet = structuredClone(before)), true)));
    }

    recordWinHttp(before: Exclude<WinHttpProxy, { mode: "unknown" }>): Promise<void> {
        return this.update((j) => (j.winHttp ? false : ((j.winHttp = structuredClone(before)), true)));
    }

    recordFirewallPolicy(before: FirewallPolicy): Promise<void> {
        return this.update((j) =>
            j.firewallPolicy ? false : ((j.firewallPolicy = structuredClone(before)), true),
        );
    }

    /** Write back a journal with some entries removed (after a partial restore). */
    async save(j: HostJournal): Promise<void> {
        const empty = !j.adapters.some((a) => a.v4 || a.v6) && !j.winInet && !j.winHttp && !j.firewallPolicy;
        if (empty) await this.remove();
        else await atomicWrite(this.file, `${JSON.stringify(j, null, 2)}\n`);
    }

    async remove(): Promise<void> {
        await rm(this.file, { force: true });
    }

    async saveFailMode(failMode: FailMode): Promise<void> {
        await atomicWrite(
            this.desiredFile,
            `${JSON.stringify({ failMode, savedAt: this.now().toISOString() })}\n`,
        );
    }

    async loadFailMode(): Promise<FailMode> {
        try {
            const v = JSON.parse(await readFile(this.desiredFile, "utf8")) as { failMode?: unknown };
            return v.failMode === "fail_closed" ? "fail_closed" : "fail_open";
        } catch {
            return "fail_open"; // unknown: never leave the host pointed at a dead engine
        }
    }
}
