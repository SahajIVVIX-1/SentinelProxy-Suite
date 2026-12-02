/**
 * Trial mode for host changes (DATA_DIR/host-state/trial.json).
 *
 * Every host change (system DNS, system proxy, kill switch) is a "part". The first time a part is
 * applied with a given configuration it is only on trial: it must be confirmed within HOST_TRIAL_SECONDS
 * (default 180) with `sentinel-engine confirm` or the dashboard's "Keep these changes" button.
 * Otherwise the reconciler undoes it (restore from the journal) and keeps it undone ("reverted") until
 * the setting is turned off and on again (or changed). A confirmed part is applied without a new trial
 * until its configuration changes.
 *
 * Parts are tracked separately: confirming DNS and then letting a proxy trial expire undoes only the
 * proxy. A part that joins a pending trial restarts its countdown.
 *
 * Confirmation requests come from another process (CLI) or from the API (heartbeat ack), so they are a
 * separate file (confirm-request.json) that only the engine consumes; trial.json is written only by the
 * engine. The supervisor reads trial.json as a watchdog: a pending trial far past its deadline means the
 * engine is stuck, so it kills the engine and restores the host itself.
 */
import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";

export const TRIAL_PARTS = ["dns", "proxy", "killSwitch"] as const;
export type TrialPart = (typeof TRIAL_PARTS)[number];
export type TrialKeys = Partial<Record<TrialPart, string>>;

const Keys = z.object({
    dns: z.string().optional(),
    proxy: z.string().optional(),
    killSwitch: z.string().optional(),
});

export const TrialSchema = z.object({
    version: z.literal(1),
    confirmed: Keys,
    reverted: Keys,
    pending: z
        .object({
            id: z.string(),
            startedAt: z.string(),
            deadline: z.string(),
            parts: Keys,
        })
        .nullable(),
    lastRevertedAt: z.string().nullable().default(null),
});
export type TrialFile = z.infer<typeof TrialSchema>;

export interface PendingTrial {
    id: string;
    deadline: string;
    parts: TrialPart[];
}

/** What the reconciler may do with each part right now. */
export interface TrialDecision {
    /** Parts that must not be applied (their trial expired): treat them as turned off. */
    suppressed: TrialPart[];
    /** Parts whose trial expired during this call (to be logged / reported once). */
    expiredNow: TrialPart[];
    /** Parts that just started a trial. */
    started: TrialPart[];
    pending: PendingTrial | null;
}

const EMPTY = (): TrialFile => ({
    version: 1,
    confirmed: {},
    reverted: {},
    pending: null,
    lastRevertedAt: null,
});

async function atomicWrite(file: string, data: string): Promise<void> {
    await mkdir(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    await writeFile(tmp, data, { encoding: "utf8", mode: 0o600 });
    await rename(tmp, file);
}

async function readJson(file: string): Promise<unknown> {
    try {
        return JSON.parse(await readFile(file, "utf8"));
    } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
        throw err;
    }
}

export function pendingOf(t: TrialFile | null): PendingTrial | null {
    if (!t?.pending) return null;
    return {
        id: t.pending.id,
        deadline: t.pending.deadline,
        parts: TRIAL_PARTS.filter((p) => t.pending!.parts[p] !== undefined),
    };
}

export class TrialStore {
    readonly file: string;
    readonly requestFile: string;
    private queue: Promise<unknown> = Promise.resolve();

    constructor(
        readonly dir: string,
        readonly seconds: number,
        private readonly now: () => Date = () => new Date(),
    ) {
        this.file = path.join(dir, "trial.json");
        this.requestFile = path.join(dir, "confirm-request.json");
    }

    async load(): Promise<TrialFile | null> {
        let v: unknown;
        try {
            v = await readJson(this.file);
        } catch (err) {
            if (err instanceof SyntaxError) return EMPTY();
            throw err;
        }
        if (v === null) return null;
        const parsed = TrialSchema.safeParse(v);
        // a damaged file must never keep changes applied: start over (every part goes on trial again)
        return parsed.success ? parsed.data : EMPTY();
    }

    private serial<T>(fn: () => Promise<T>): Promise<T> {
        const next = this.queue.then(fn, fn);
        this.queue = next.catch(() => {});
        return next;
    }

    private async save(t: TrialFile): Promise<void> {
        const empty =
            !t.pending &&
            !Object.keys(t.confirmed).length &&
            !Object.keys(t.reverted).length &&
            !t.lastRevertedAt;
        if (empty) await rm(this.file, { force: true });
        else await atomicWrite(this.file, `${JSON.stringify(t, null, 2)}\n`);
    }

    /**
     * Decide, for the parts the configuration wants applied (`want`: part -> key of its settings),
     * which may be applied. Starts trials for new parts, expires overdue ones and forgets parts that
     * are no longer wanted (so turning a setting off and on again retries it).
     */
    gate(want: TrialKeys): Promise<TrialDecision> {
        return this.serial(async () => {
            const t = (await this.load()) ?? EMPTY();
            const before = JSON.stringify(t);
            const now = this.now();
            const decision: TrialDecision = { suppressed: [], expiredNow: [], started: [], pending: null };

            // expire first, so a part re-wanted with the same key stays reverted
            if (t.pending && Date.parse(t.pending.deadline) <= now.getTime()) {
                for (const p of TRIAL_PARTS) {
                    const k = t.pending.parts[p];
                    if (k === undefined) continue;
                    t.reverted[p] = k;
                    decision.expiredNow.push(p);
                }
                t.pending = null;
                t.lastRevertedAt = now.toISOString();
            }

            for (const p of TRIAL_PARTS) {
                const k = want[p];
                if (k === undefined) {
                    delete t.confirmed[p];
                    delete t.reverted[p];
                    if (t.pending) delete t.pending.parts[p];
                    continue;
                }
                if (t.confirmed[p] === k) continue;
                if (t.reverted[p] === k) {
                    decision.suppressed.push(p);
                    continue;
                }
                delete t.confirmed[p];
                delete t.reverted[p];
                if (t.pending?.parts[p] === k) continue;
                const deadline = new Date(now.getTime() + this.seconds * 1000).toISOString();
                t.pending ??= { id: randomUUID(), startedAt: now.toISOString(), deadline, parts: {} };
                t.pending.parts[p] = k;
                t.pending.deadline = deadline; // a new part restarts the countdown
                decision.started.push(p);
            }
            if (t.pending && !TRIAL_PARTS.some((p) => t.pending!.parts[p] !== undefined)) t.pending = null;
            decision.pending = pendingOf(t);
            if (JSON.stringify(t) !== before) await this.save(t);
            return decision;
        });
    }

    /** Confirm the pending trial (only if `id` matches, when given). Returns the confirmed parts. */
    confirm(id?: string): Promise<TrialPart[] | null> {
        return this.serial(async () => {
            const t = await this.load();
            if (!t?.pending || (id !== undefined && t.pending.id !== id)) return null;
            if (Date.parse(t.pending.deadline) <= this.now().getTime()) return null; // too late
            const parts: TrialPart[] = [];
            for (const p of TRIAL_PARTS) {
                const k = t.pending.parts[p];
                if (k === undefined) continue;
                t.confirmed[p] = k;
                parts.push(p);
            }
            t.pending = null;
            await this.save(t);
            return parts;
        });
    }

    /** Written by `sentinel-engine confirm` (another process); consumed by the engine. */
    async requestConfirm(id: string): Promise<void> {
        await atomicWrite(
            this.requestFile,
            `${JSON.stringify({ id, requestedAt: this.now().toISOString() })}\n`,
        );
    }

    /** Take a pending confirmation request, if any (deletes the file). */
    async takeRequest(): Promise<string | null> {
        const v = (await readJson(this.requestFile).catch(() => null)) as { id?: unknown } | null;
        if (v === null) return null;
        await rm(this.requestFile, { force: true });
        return typeof v.id === "string" ? v.id : null;
    }

    async pending(): Promise<PendingTrial | null> {
        return pendingOf(await this.load());
    }
}

/** Seconds left before a pending trial is undone (0 when overdue). */
export function secondsLeft(p: PendingTrial, now = new Date()): number {
    return Math.max(0, Math.ceil((Date.parse(p.deadline) - now.getTime()) / 1000));
}

export const PART_LABEL: Record<TrialPart, string> = {
    dns: "system DNS",
    proxy: "system proxy",
    killSwitch: "kill switch",
};
