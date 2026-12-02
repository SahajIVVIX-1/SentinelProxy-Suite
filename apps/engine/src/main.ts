/**
 * Bootstrap: load env, start the engine, shut down gracefully on SIGINT / SIGTERM / SIGBREAK
 * (Windows Ctrl+C / Ctrl+Break) or on a {type:"stop"} IPC message from the supervisor (Windows has no
 * catchable SIGTERM for child processes). A graceful stop restores the host per fail_mode.
 * An uncaught error still tries to restore the host (fail_open) before exiting with code 1; under
 * `sentinel-engine supervise` the supervisor restores as well.
 * Exit codes: 0 clean stop, 1 runtime failure, 2 invalid environment.
 */
import { loadEnv, EnvError } from "./config/env.js";
import { Engine } from "./engine.js";

export const EXIT = { OK: 0, FAILURE: 1, BAD_ENV: 2 } as const;

export async function runEngine(): Promise<number> {
    let env;
    try {
        env = loadEnv();
    } catch (err) {
        if (err instanceof EnvError) {
            process.stderr.write(`${err.message}\n`);
            return EXIT.BAD_ENV;
        }
        throw err;
    }
    const engine = new Engine(env);
    let stopping: Promise<void> | null = null;
    const done = new Promise<number>((resolve) => {
        const shutdown = (signal: string): void => {
            if (stopping) {
                engine.log.warn({ signal }, "second signal: exiting now");
                process.exit(EXIT.FAILURE);
            }
            engine.log.info({ signal }, "shutting down");
            const force = setTimeout(() => process.exit(EXIT.FAILURE), 20_000);
            force.unref();
            stopping = engine.stop().then(
                () => resolve(EXIT.OK),
                () => resolve(EXIT.FAILURE),
            );
        };
        for (const sig of ["SIGINT", "SIGTERM", "SIGBREAK"] as const) process.on(sig, () => shutdown(sig));
        process.on("message", (m: unknown) => {
            if ((m as { type?: unknown } | null)?.type === "stop") shutdown("supervisor");
        });
    });
    process.on("unhandledRejection", (reason) =>
        engine.log.error({ err: reason }, "unhandled promise rejection"),
    );
    process.on("uncaughtException", (err) => {
        engine.log.fatal({ err }, "uncaught exception: restoring the host (fail_open) and exiting");
        const force = setTimeout(() => process.exit(EXIT.FAILURE), 10_000);
        force.unref();
        void engine.journal
            .loadFailMode()
            .then((mode) => (mode === "fail_open" ? engine.host.stop(mode) : null))
            .finally(() => process.exit(EXIT.FAILURE));
    });
    try {
        await engine.start();
    } catch (err) {
        engine.log.fatal({ err }, "engine failed to start");
        await engine.stop().catch(() => {});
        return EXIT.FAILURE;
    }
    return done;
}
