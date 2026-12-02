/**
 * Engine settings from the environment, validated with zod. Everything about *what* to filter comes
 * from the API (GET /engine/config); the environment only says how to reach the API and where to listen.
 */
import path from "node:path";
import { z } from "zod";
import { PORTS } from "./ports.js";

const bool = z
    .union([z.boolean(), z.string()])
    .transform((v) =>
        typeof v === "boolean" ? v : ["1", "true", "yes", "on"].includes(v.trim().toLowerCase()),
    );

const port = z.coerce.number().int().min(1).max(65535);

export const EnvSchema = z.object({
    API_URL: z.url({ protocol: /^https?$/ }).default(`http://127.0.0.1:${PORTS.api}`),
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

    /** "production" = started as the Windows service (supervise); changes the SYSTEM_DRIVER default. */
    ENGINE_ENV: z.enum(["development", "production"]).default("development"),
    /** Address the HTTP/HTTPS proxy binds. */
    PROXY_HOST: z.string().min(1).default("0.0.0.0"),
    /** Overrides proxy.port from the API (`run --dev` uses dev_proxy from shared/ports.json). */
    PROXY_PORT: port.optional(),
    /** The HTTPS dashboard gateway (reverse proxy to the API) and the block-page listeners. */
    GATEWAY_ENABLED: bool.default(true),
    GATEWAY_HOST: z.string().min(1).default("0.0.0.0"),
    /** Override gateway.https_port / http_port from the API (`run --dev` uses the dev_gateway ports). */
    GATEWAY_HTTPS_PORT: port.optional(),
    GATEWAY_HTTP_PORT: port.optional(),
    /** Overrides gateway.use_standard_ports (also listen on 443/80). `run --dev` forces false. */
    GATEWAY_STANDARD_PORTS: bool.optional(),
    /** Root CA (sentinel-root-ca.crt/.key) for interception and the gateway. Default DATA_DIR/certs/root. */
    CA_DIR: z.string().min(1).optional(),
    /** Decrypts the CA key. Without it, interception and the HTTPS gateway stay off (logged). */
    CA_PASSPHRASE: z.string().optional(),
    /** windows = really change system DNS/proxy/firewall; dryrun = log the commands only. */
    SYSTEM_DRIVER: z.enum(["dryrun", "windows"]).optional(),
    /** Comma-separated adapter names whose DNS is managed (default: active physical Ethernet/Wi-Fi). */
    SYSTEM_ADAPTERS: z
        .string()
        .transform((v) =>
            v
                .split(",")
                .map((n) => n.trim())
                .filter(Boolean),
        )
        .default([]),
    /** How often the host reconciler re-checks the system settings for drift. */
    HOST_RECONCILE_SECONDS: z.coerce.number().min(5).max(3600).default(60),
    /** Trial mode: a new host change is undone unless confirmed within this many seconds (0 = off). */
    HOST_TRIAL_SECONDS: z.coerce.number().int().min(0).max(3600).default(180),
});

export type Env = z.infer<typeof EnvSchema> & {
    dataDir: string;
    caDir: string;
    systemDriver: "dryrun" | "windows";
};

/** Used by `pnpm dev:engine` (`run --dev`) when the variables are not set: the dev ports from
 * shared/ports.json, never 53/80/443, and the dry-run host driver. */
export const DEV_DEFAULTS: Readonly<Record<string, string>> = {
    DNS_PORT: String(PORTS.dev_dns),
    PROXY_PORT: String(PORTS.dev_proxy),
    GATEWAY_HTTPS_PORT: String(PORTS.dev_gateway_https),
    GATEWAY_HTTP_PORT: String(PORTS.dev_gateway_http),
    GATEWAY_STANDARD_PORTS: "false",
    SYSTEM_DRIVER: "dryrun",
};

export class EnvError extends Error {
    constructor(readonly issues: string[]) {
        super(`Invalid engine environment:\n  ${issues.join("\n  ")}`);
        this.name = "EnvError";
    }
}

/** Parse and validate; never echoes the token or the CA passphrase. */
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
    const dataDir = path.resolve(parsed.data.DATA_DIR);
    return {
        ...parsed.data,
        dataDir,
        caDir: path.resolve(parsed.data.CA_DIR ?? path.join(dataDir, "certs", "root")),
        // the real Windows driver only when asked for, or when started as the production service
        systemDriver:
            parsed.data.SYSTEM_DRIVER ?? (parsed.data.ENGINE_ENV === "production" ? "windows" : "dryrun"),
    };
}
