/**
 * JSON logging with pino. Warnings and errors are also handed to a sink (the engine forwards them to
 * the API as engine_log events and keeps the latest ones for the heartbeat's last_errors).
 */
import { pino, type Logger, type LevelWithSilent } from "pino";

export type { Logger } from "pino";

export type LogSink = (level: "warn" | "error", component: string, message: string) => void;

export function createLogger(
    level: LevelWithSilent,
    sink?: LogSink,
    destination?: pino.DestinationStream,
): Logger {
    const options: pino.LoggerOptions = {
        level,
        base: { app: "sentinel-engine" },
        timestamp: pino.stdTimeFunctions.isoTime,
        redact: {
            paths: [
                "token",
                "*.token",
                "authorization",
                "*.authorization",
                "passphrase",
                "*.passphrase",
                "CA_PASSPHRASE",
                "*.CA_PASSPHRASE",
            ],
            censor: "[redacted]",
        },
        hooks: {
            logMethod(args, method, levelNumber) {
                if (sink && levelNumber >= 40) {
                    const bindings = (this as Logger).bindings() as { component?: string };
                    const msg = args.find((a): a is string => typeof a === "string") ?? "engine error";
                    const err =
                        args[0] instanceof Error ? args[0] : (args[0] as { err?: unknown } | undefined)?.err;
                    const detail = err instanceof Error ? `: ${err.message}` : "";
                    sink(
                        levelNumber >= 50 ? "error" : "warn",
                        bindings.component ?? "engine",
                        `${msg}${detail}`,
                    );
                }
                method.apply(this, args as Parameters<typeof method>);
            },
        },
    };
    return destination ? pino(options, destination) : pino(options);
}

/** A logger that discards everything (tests). */
export const silentLogger: Logger = pino({ level: "silent" });
