/**
 * Bootstrap: load env, start the engine, shut down gracefully on SIGINT / SIGTERM / SIGBREAK
 * (Windows Ctrl+C / Ctrl+Break). Exit codes: 0 clean stop, 1 runtime failure, 2 invalid environment.
 * Step 6a never changes host settings (system DNS, proxy, firewall): that is the 6b host reconciler.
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
            const force = setTimeout(() => process.exit(EXIT.FAILURE), 15_000);
            force.unref();
            stopping = engine.stop().then(
                () => resolve(EXIT.OK),
                () => resolve(EXIT.FAILURE),
            );
        };
        for (const sig of ["SIGINT", "SIGTERM", "SIGBREAK"] as const) process.on(sig, () => shutdown(sig));
    });
    process.on("unhandledRejection", (reason) =>
        engine.log.error({ err: reason }, "unhandled promise rejection"),
    );
    try {
        await engine.start();
    } catch (err) {
        engine.log.fatal({ err }, "engine failed to start");
        await engine.stop().catch(() => {});
        return EXIT.FAILURE;
    }
    return done;
}
