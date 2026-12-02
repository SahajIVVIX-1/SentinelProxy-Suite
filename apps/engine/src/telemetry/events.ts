/** Contract events (docs/engine-contract.md §d) built by the engine. */
import { randomFillSync } from "node:crypto";
import type { components } from "../control/api-schema.js";

export type DnsQueryEvent = components["schemas"]["DnsQueryEvent"];
export type EngineLogEvent = components["schemas"]["EngineLogEvent"];
export type ProxyRequestEvent = components["schemas"]["ProxyRequestEvent"];
export type CertIssuedEvent = components["schemas"]["CertIssuedEvent"];
export type EngineEvent = DnsQueryEvent | EngineLogEvent | ProxyRequestEvent | CertIssuedEvent;

// Random bytes are drawn from a pool refilled 4 KiB at a time (one syscall per ~400 events).
const POOL = Buffer.alloc(4096);
let poolOffset = POOL.length;

function random10(): Buffer {
    if (poolOffset + 10 > POOL.length) {
        randomFillSync(POOL);
        poolOffset = 0;
    }
    poolOffset += 10;
    return POOL.subarray(poolOffset - 10, poolOffset);
}

/** RFC 9562 UUID version 7: 48-bit Unix milliseconds, then 74 random bits (time-ordered, unique). */
export function uuidv7(now: number = Date.now()): string {
    const b = Buffer.allocUnsafe(16);
    b.writeUIntBE(now, 0, 6);
    random10().copy(b, 6);
    b[6] = (b[6]! & 0x0f) | 0x70; // version 7
    b[8] = (b[8]! & 0x3f) | 0x80; // RFC 9562 variant
    const h = b.toString("hex");
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export interface DnsQueryFields {
    clientIp: string;
    clientMac: string | null;
    qname: string;
    qtype: string;
    action: DnsQueryEvent["action"];
    reason?: string | null;
    rule?: string | null;
    upstream?: string | null;
    rcode?: string | null;
    latencyMs?: number | null;
    profile?: string | null;
}

const clip = (value: string | null | undefined, max: number): string | null =>
    value == null ? null : value.length > max ? value.slice(0, max) : value;

export function dnsQueryEvent(f: DnsQueryFields, now: number = Date.now()): DnsQueryEvent {
    return {
        type: "dns_query",
        uuid: uuidv7(now),
        ts: new Date(now).toISOString(),
        client_ip: f.clientIp,
        client_mac: f.clientMac,
        qname: clip(f.qname || ".", 253)!,
        qtype: clip(f.qtype.toUpperCase(), 10)!,
        action: f.action,
        reason: clip(f.reason, 64),
        rule: clip(f.rule, 253),
        upstream: clip(f.upstream, 64),
        rcode: clip(f.rcode?.toUpperCase(), 16),
        latency_ms:
            f.latencyMs == null ? null : Math.min(600_000, Math.max(0, Math.round(f.latencyMs * 100) / 100)),
        profile: clip(f.profile, 32),
    };
}

export function engineLogEvent(
    level: "warn" | "error",
    component: string,
    message: string,
    now: number = Date.now(),
): EngineLogEvent {
    return {
        type: "engine_log",
        uuid: uuidv7(now),
        ts: new Date(now).toISOString(),
        level,
        component: component.slice(0, 32) || "engine",
        message: message.slice(0, 2000) || "error",
    };
}

export interface ProxyRequestFields {
    clientIp: string;
    clientMac: string | null;
    method: string;
    host: string;
    port: number;
    path?: string | null;
    status?: number | null;
    bytesIn?: number;
    bytesOut?: number;
    intercepted?: boolean;
    action: ProxyRequestEvent["action"];
    reason?: string | null;
    latencyMs?: number | null;
}

export function proxyRequestEvent(f: ProxyRequestFields, now: number = Date.now()): ProxyRequestEvent {
    return {
        type: "proxy_request",
        uuid: uuidv7(now),
        ts: new Date(now).toISOString(),
        client_ip: f.clientIp,
        client_mac: f.clientMac,
        method: clip(f.method.toUpperCase(), 16) || "GET",
        host: clip(f.host || "unknown", 253)!,
        port: f.port,
        path: clip(f.path, 2048),
        status: f.status ?? null,
        bytes_in: Math.max(0, Math.trunc(f.bytesIn ?? 0)),
        bytes_out: Math.max(0, Math.trunc(f.bytesOut ?? 0)),
        intercepted: f.intercepted ?? false,
        action: f.action,
        reason: clip(f.reason, 64),
        latency_ms:
            f.latencyMs == null ? null : Math.min(600_000, Math.max(0, Math.round(f.latencyMs * 100) / 100)),
    };
}

/** Only real issuances are reported; cache hits produce nothing (AUDIT #43). */
export function certIssuedEvent(
    host: string,
    serial: string,
    notAfter: string,
    now: number = Date.now(),
): CertIssuedEvent {
    return {
        type: "cert_issued",
        uuid: uuidv7(now),
        ts: new Date(now).toISOString(),
        host: clip(host, 253)!,
        serial: serial.slice(0, 64),
        not_after: notAfter,
        cache_hit: false,
    };
}
