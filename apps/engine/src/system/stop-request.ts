/**
 * Graceful stop of `sentinel-engine supervise` from another process (`sentinel-engine stop`).
 *
 * Windows cannot send Ctrl+C / SIGTERM to a process in another console, and Stop-ScheduledTask or
 * Stop-Process terminate it hard, so the supervisor would never restore the host. Instead:
 *  - the supervisor writes DATA_DIR/run/supervisor.json ({pid, startedAt, hostDriver}) at start and
 *    removes it when it exits;
 *  - `stop` writes DATA_DIR/run/stop-request.json; the supervisor polls for it every second and runs
 *    its normal graceful stop (the engine restores the host per fail_mode, then the supervisor checks).
 */
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";

export interface SupervisorInfo {
    pid: number;
    startedAt: string;
    hostDriver: "windows" | "dryrun";
}

export class RunDir {
    readonly dir: string;
    readonly infoFile: string;
    readonly requestFile: string;

    constructor(dataDir: string) {
        this.dir = path.join(dataDir, "run");
        this.infoFile = path.join(this.dir, "supervisor.json");
        this.requestFile = path.join(this.dir, "stop-request.json");
    }

    private async write(file: string, value: unknown): Promise<void> {
        await mkdir(this.dir, { recursive: true });
        const tmp = `${file}.${process.pid}.tmp`;
        await writeFile(tmp, `${JSON.stringify(value)}\n`, "utf8");
        await rename(tmp, file);
    }

    /** At supervisor start: announce it and drop any stale stop request. */
    async announce(info: SupervisorInfo): Promise<void> {
        await rm(this.requestFile, { force: true });
        await this.write(this.infoFile, info);
    }

    async clear(): Promise<void> {
        await rm(this.infoFile, { force: true });
        await rm(this.requestFile, { force: true });
    }

    /** The running supervisor, or null (none, or its process is gone). */
    async running(isAlive: (pid: number) => boolean = pidAlive): Promise<SupervisorInfo | null> {
        try {
            const info = JSON.parse(await readFile(this.infoFile, "utf8")) as SupervisorInfo;
            return Number.isInteger(info.pid) && isAlive(info.pid) ? info : null;
        } catch {
            return null;
        }
    }

    async requestStop(): Promise<void> {
        await this.write(this.requestFile, { requestedAt: new Date().toISOString() });
    }

    /** True once per request (the file is removed). */
    async takeStopRequest(): Promise<boolean> {
        try {
            await readFile(this.requestFile);
        } catch {
            return false;
        }
        await rm(this.requestFile, { force: true });
        return true;
    }
}

export function pidAlive(pid: number): boolean {
    try {
        process.kill(pid, 0);
        return true;
    } catch (err) {
        return (err as NodeJS.ErrnoException).code === "EPERM";
    }
}
