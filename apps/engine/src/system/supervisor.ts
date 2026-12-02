/**
 * `sentinel-engine supervise`: runs the engine as a child process and keeps the host usable.
 *  - Abnormal exit (crash, kill): with fail_mode = fail_open the host is restored from the journal
 *    immediately, then the engine is restarted with backoff (1 s, 2 s, 4 s ... 60 s).
 *  - 5 crashes within 10 minutes: stop restarting. The host stays restored (fail_open) or stays
 *    pointed at SentinelProxy (fail_closed), and the reason is logged.
 *  - Exit code 2 (invalid environment) is not retried: restarting cannot fix it.
 *  - Graceful stop (Ctrl+C, SIGTERM, service stop): the child is asked to stop over IPC (Windows has
 *    no SIGTERM), so it restores the host itself per fail_mode. The supervisor checks afterwards and
 *    restores whatever is left (fail_open only).
 *  - Trial watchdog: while the child runs, the trial file is checked every few seconds. A host change
 *    still unconfirmed well past its deadline means the engine did not undo it itself (stuck), so the
 *    supervisor kills it and restores the host from the journal, whatever the fail_mode. The restarted
 *    engine then sees the expired trial and keeps the change undone.
 */
import type { Logger } from "../util/log.js";
import type { FailMode } from "./journal.js";
import type { RestoreReport } from "./restore.js";

export interface ChildHandle {
    /** Resolves with the exit code (null when killed by a signal). */
    exited: Promise<{ code: number | null; signal: string | null }>;
    /** Ask for a graceful stop. */
    requestStop(): void;
    /** Kill immediately. */
    kill(): void;
}

export interface SupervisorOptions {
    spawn: () => ChildHandle;
    restore: () => Promise<RestoreReport>;
    failMode: () => Promise<FailMode>;
    log: Logger;
    now?: () => number;
    sleep?: (ms: number) => Promise<void>;
    maxCrashes?: number;
    windowMs?: number;
    backoffMs?: (crashNumber: number) => number;
    /** How long a graceful stop may take before the child is killed. */
    stopTimeoutMs?: number;
    /** Deadline (ms epoch) of the pending host-change trial, or null. */
    trialDeadline?: () => Promise<number | null>;
    /** How long past the deadline the engine has to undo the change itself (default 30 s). */
    trialGraceMs?: number;
    /** How often the trial is checked (default 5 s). */
    trialCheckMs?: number;
}

export const EXIT_BAD_ENV = 2;

export class Supervisor {
    private stopping = false;
    private child: ChildHandle | null = null;
    private readonly crashes: number[] = [];
    starts = 0;
    restores = 0;
    trialKills = 0;
    private trialRestore: Promise<void> | null = null;
    private wake: (() => void) | null = null;

    constructor(private readonly o: SupervisorOptions) {}

    private get now(): number {
        return (this.o.now ?? Date.now)();
    }

    private sleep(ms: number): Promise<void> {
        if (this.o.sleep) return this.o.sleep(ms);
        return new Promise((resolve) => {
            const t = setTimeout(resolve, ms);
            this.wake = () => {
                clearTimeout(t);
                resolve();
            };
        });
    }

    private async restore(why: string): Promise<void> {
        try {
            const report = await this.o.restore();
            this.restores++;
            this.o.log.warn(
                { why, changes: report.changes, errors: report.errors },
                report.changes.length ? "host restored" : "host restore: nothing to change",
            );
        } catch (err) {
            this.o.log.error({ err, why }, "host restore failed; run `sentinel-engine restore --emergency`");
        }
    }

    /** Runs until a graceful stop, a configuration error or too many crashes. Returns the exit code. */
    async run(): Promise<number> {
        const max = this.o.maxCrashes ?? 5;
        const windowMs = this.o.windowMs ?? 10 * 60_000;
        const backoff = this.o.backoffMs ?? ((n: number) => Math.min(60_000, 1000 * 2 ** (n - 1)));
        for (;;) {
            if (this.stopping) return 0;
            this.starts++;
            this.child = this.o.spawn();
            this.o.log.info({ start: this.starts }, "engine started by the supervisor");
            const stopWatch = this.watchTrial(this.child);
            const { code, signal } = await this.child.exited;
            stopWatch();
            await this.trialRestore; // the watchdog restores first; the crash path below finds nothing left
            this.trialRestore = null;
            this.child = null;
            const failMode = await this.o.failMode();

            if (this.stopping || code === 0) {
                if (failMode === "fail_open") await this.restore("engine stopped");
                this.o.log.info({ code, failMode }, "engine stopped; supervisor exiting");
                return 0;
            }
            if (code === EXIT_BAD_ENV) {
                if (failMode === "fail_open") await this.restore("engine configuration error");
                this.o.log.error("the engine environment is invalid (exit code 2); not restarting");
                return EXIT_BAD_ENV;
            }

            const now = this.now;
            this.crashes.push(now);
            while (this.crashes.length && this.crashes[0]! <= now - windowMs) this.crashes.shift();
            this.o.log.error(
                { code, signal, recentCrashes: this.crashes.length, failMode },
                "engine exited abnormally",
            );
            if (failMode === "fail_open") await this.restore("engine crashed (fail_open)");
            else this.o.log.warn("fail_closed: host settings stay pointed at SentinelProxy");

            if (this.crashes.length >= max) {
                this.o.log.error(
                    { crashes: this.crashes.length, windowMinutes: windowMs / 60_000, failMode },
                    failMode === "fail_open"
                        ? "too many crashes: giving up; the host stays restored (unfiltered) until the engine is started again"
                        : "too many crashes: giving up; fail_closed keeps the host pointed at SentinelProxy (no internet) — run `sentinel-engine restore` to undo",
                );
                return 1;
            }
            const delay = backoff(this.crashes.length);
            this.o.log.info({ delayMs: delay }, "restarting the engine");
            await this.sleep(delay);
        }
    }

    /** Starts the trial watchdog for one child; returns its stop function. */
    private watchTrial(child: ChildHandle): () => void {
        const deadlineOf = this.o.trialDeadline;
        if (!deadlineOf) return () => {};
        const grace = this.o.trialGraceMs ?? 30_000;
        let busy = false;
        let fired = false;
        const timer = setInterval(() => {
            if (busy || fired || this.stopping) return;
            busy = true;
            void deadlineOf()
                .then(async (deadline) => {
                    if (deadline === null || this.now < deadline + grace) return;
                    fired = true;
                    this.trialKills++;
                    this.o.log.error(
                        { overdueMs: this.now - deadline },
                        "host-change trial overdue and not undone by the engine: killing it and restoring the host",
                    );
                    this.trialRestore = (async () => {
                        child.kill();
                        await child.exited;
                        await this.restore("trial expired (watchdog)");
                    })();
                    await this.trialRestore;
                })
                .catch((err: unknown) => this.o.log.warn({ err }, "trial check failed"))
                .finally(() => (busy = false));
        }, this.o.trialCheckMs ?? 5000);
        timer.unref();
        return () => clearInterval(timer);
    }

    /** Graceful stop: ask the child, kill it after the timeout. */
    async stop(): Promise<void> {
        if (this.stopping) return;
        this.stopping = true;
        this.wake?.();
        const child = this.child;
        if (!child) return;
        child.requestStop();
        const timeout = this.o.stopTimeoutMs ?? 20_000;
        const timer = new Promise<"timeout">((r) => setTimeout(() => r("timeout"), timeout).unref());
        if ((await Promise.race([child.exited, timer])) === "timeout") {
            this.o.log.warn("the engine did not stop in time; killing it");
            child.kill();
        }
    }
}
