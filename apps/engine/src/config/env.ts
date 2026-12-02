/**
 * Engine settings from the environment, validated with zod. Everything about *what* to filter comes
 * from the API (GET /engine/config); the environment only says how to reach the API and where to listen.
 */
import path from "node:path";
import { z } from "zod";

const bool = z
    .union([z.boolean(), z.string()])
    .transform((v) =>
        typeof v === "boolean" ? v : ["1", "true", "yes", "on"].includes(v.trim().toLowerCase()),
    );

const port = z.coerce.number().int().min(1).max(65535);

export const EnvSchema = z.object({
    API_URL: z.url({ protocol: /^https?$/ }).default("http://127.0.0.1:8000"),
    ENGINE_API_TOKEN: z.string().min(16, "ENGINE_API_TOKEN must be at least 16 characters"),
    DATA_DIR: z.string().min(1).default("data"),
    /** Address the DNS server binds. Use 127.0.0.1 for local testing. */
    DNS_HOST: z.string().min(1).default("0.0.0.0"),
    /** Overrides dns.settings.listen_port from the API (tests and development use a high port). */
    DNS_PORT: port.optional(),
    /** The IP answered for block_page and the dashboard hostname. Auto-detected (first LAN IPv4) if unset. */
    ENGINE_LAN_IP: z.union([z.ipv4(), z.ipv6()]).optional(),
    /** pino level; Python spellings shared with the API's .env (INFO, WARNING, CRITICAL) are accepted. */
    LOG_LEVEL: z
        .string()
        .transform((v) => ({ warning: "warn", critical: "fatal" })[v.toLowerCase()] ?? v.toLowerCase())
        .pipe(z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]))
        .default("info"),
    HEARTBEAT_SECONDS: z.coerce.number().min(1).max(300).default(10),
    POLL_SECONDS: z.coerce.number().min(1).max(3600).default(30),
    /** Open the SSE stream (/engine/stream). With false the engine relies on polling only. */
    ENGINE_SSE: bool.default(true),
    EVENT_FLUSH_MS: z.coerce.number().int().min(50).max(60_000).default(1000),
    EVENT_BATCH_SIZE: z.coerce.number().int().min(1).max(5000).default(2000),
    EVENT_QUEUE_MAX: z.coerce.number().int().min(100).max(1_000_000).default(100_000),
    SPOOL_MAX_MB: z.coerce.number().min(1).max(10_000).default(50),
    UPSTREAM_TIMEOUT_MS: z.coerce.number().int().min(100).max(30_000).default(2000),
    API_TIMEOUT_MS: z.coerce.number().int().min(500).max(120_000).default(10_000),
    /** Look up client MACs in the OS neighbour (ARP) table. */
    ARP_ENABLED: bool.default(true),
});

export type Env = z.infer<typeof EnvSchema> & { dataDir: string };

export class EnvError extends Error {
    constructor(readonly issues: string[]) {
        super(`Invalid engine environment:\n  ${issues.join("\n  ")}`);
        this.name = "EnvError";
    }
}

/** Parse and validate; never echoes the token. */
export function loadEnv(source: NodeJS.ProcessEnv = process.env): Env {
    const picked: Record<string, string | undefined> = {};
    for (const key of Object.keys(EnvSchema.shape)) {
        const value = source[key];
        if (value !== undefined && value !== "") picked[key] = value;
    }
    const parsed = EnvSchema.safeParse(picked);
    if (!parsed.success) {
        throw new EnvError(parsed.error.issues.map((i) => `${i.path.join(".") || "env"}: ${i.message}`));
    }
    return { ...parsed.data, dataDir: path.resolve(parsed.data.DATA_DIR) };
}
