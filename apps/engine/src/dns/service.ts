/** The DNS request handler: decide → answer (local, cache or upstream) → report one dns_query event. */
import type { DomainMatcher } from "../blocklist/matcher.js";
import type { CompiledConfig } from "../config/compiled.js";
import type { ArpTable } from "../devices/arp.js";
import { decide, type Decision } from "../policy/decide.js";
import { normalizeQname } from "../policy/rules.js";
import { dnsQueryEvent, type DnsQueryEvent } from "../telemetry/events.js";
import { DnsCache } from "./cache.js";
import {
    decode,
    encode,
    type Answer,
    type Packet,
    RCODE,
    rcodeName,
    responseFlags,
    withId,
} from "./packet.js";
import { ResolveError, type Resolver } from "./resolver.js";
import {
    blockedResponse,
    localHostResponse,
    localPtrResponse,
    reverseName,
    notImplementedResponse,
    refusedResponse,
    rewriteResponse,
    servfailResponse,
} from "./responder.js";
import type { ClientInfo } from "./server.js";

export interface RuntimeState {
    config: CompiledConfig;
    dnsBlocklist: DomainMatcher;
}

export interface DnsCounters {
    dns_queries: number;
    dns_allowed: number;
    dns_blocked: number;
    dns_rewritten: number;
    dns_refused: number;
    dns_errors: number;
    dns_cache_hits: number;
}

export interface DnsServiceDeps {
    state: () => RuntimeState | null;
    resolver: Resolver;
    cache: DnsCache;
    arp: Pick<ArpTable, "lookup"> | null;
    emit: (event: DnsQueryEvent) => void;
    lanIps: () => { v4: string | null; v6: string | null };
    now?: () => number;
}

const DNSSEC_OK = 1 << 15;
const CHECKING_DISABLED = 1 << 4;

const plainIp = (ip: string): string => (ip.startsWith("::ffff:") && ip.includes(".") ? ip.slice(7) : ip);

export class DnsService {
    readonly counters: DnsCounters = {
        dns_queries: 0,
        dns_allowed: 0,
        dns_blocked: 0,
        dns_rewritten: 0,
        dns_refused: 0,
        dns_errors: 0,
        dns_cache_hits: 0,
    };

    constructor(private readonly deps: DnsServiceDeps) {}

    private now(): number {
        return (this.deps.now ?? Date.now)();
    }

    readonly handle = async (query: Packet, _raw: Buffer, client: ClientInfo): Promise<Buffer | null> => {
        const started = performance.now();
        this.counters.dns_queries++;
        const state = this.deps.state();
        if (!state) return encode(servfailResponse(query)); // no configuration yet
        const q = query.questions?.[0];
        if (!q || (query.questions?.length ?? 0) !== 1) {
            return encode({ ...servfailResponse(query), flags: responseFlags(query.flags, RCODE.FORMERR) });
        }
        if (((query.flags ?? 0) & 0x7800) !== 0) return encode(notImplementedResponse(query)); // only QUERY opcode

        const ip = plainIp(client.ip);
        const mac = this.deps.arp?.lookup(ip) ?? null;
        const now = this.now();
        const decision = decide(state.config, state.dnsBlocklist, {
            clientIp: ip,
            clientMac: mac,
            qname: q.name,
            qtype: q.type,
            now,
        });
        const report = (
            fields: Partial<Parameters<typeof dnsQueryEvent>[0]> & { action: DnsQueryEvent["action"] },
        ): void => {
            if (decision.privacyShield || !state.config.dns.queryLogging) return;
            this.deps.emit(
                dnsQueryEvent(
                    {
                        clientIp: ip,
                        clientMac: mac,
                        qname: normalizeQname(q.name) || ".",
                        qtype: q.type,
                        profile: decision.profile,
                        latencyMs: performance.now() - started,
                        ...fields,
                    },
                    now,
                ),
            );
        };

        switch (decision.action) {
            case "refuse":
                this.counters.dns_refused++;
                report({ action: "blocked", reason: decision.reason, rule: decision.rule, rcode: "REFUSED" });
                return encode(refusedResponse(query));
            case "block": {
                this.counters.dns_blocked++;
                const response = blockedResponse(query, state.config.dns.blockResponse, this.deps.lanIps());
                report({
                    action: "blocked",
                    reason: decision.reason,
                    rule: decision.rule,
                    rcode: rcodeName((response.flags ?? 0) & 0x0f),
                });
                return encode(response);
            }
            case "rewrite": {
                this.counters.dns_rewritten++;
                const follow = await this.addresses(decision.target, q.type, state);
                report({
                    action: "rewritten",
                    reason: decision.reason,
                    rule: decision.target,
                    rcode: "NOERROR",
                });
                return encode(rewriteResponse(query, decision.target, follow));
            }
            case "allow":
                return this.forward(query, q, ip, state, decision, report);
        }
    };

    private async forward(
        query: Packet,
        q: NonNullable<Packet["questions"]>[number],
        clientIp: string,
        state: RuntimeState,
        decision: Decision,
        report: (
            f: Partial<Parameters<typeof dnsQueryEvent>[0]> & { action: DnsQueryEvent["action"] },
        ) => void,
    ): Promise<Buffer> {
        const qname = normalizeQname(q.name);
        if (q.type === "PTR" && qname) {
            const lan = this.deps.lanIps().v4;
            if (qname === "1.0.0.127.in-addr.arpa" || (lan && qname === reverseName(lan))) {
                this.counters.dns_allowed++;
                report({ action: "allowed", reason: "local", rcode: "NOERROR" });
                return encode(localPtrResponse(query, state.config.dashboardHostname));
            }
        }
        if (qname && qname === state.config.dashboardHostname) {
            this.counters.dns_allowed++;
            const loop = clientIp.startsWith("127.") || clientIp === "::1";
            const ips = this.deps.lanIps();
            report({ action: "allowed", reason: "local", rcode: "NOERROR" });
            return encode(
                localHostResponse(
                    query,
                    loop ? (q.type === "AAAA" ? "::1" : "127.0.0.1") : q.type === "AAAA" ? ips.v6 : ips.v4,
                ),
            );
        }

        const cacheOn = state.config.dns.cache.enabled;
        const key = DnsCache.key(q.name, q.type, q.class ?? "IN");
        if (cacheOn) {
            const cached = this.deps.cache.get(key);
            if (cached) {
                this.counters.dns_allowed++;
                this.counters.dns_cache_hits++;
                const out = encode({
                    ...cached,
                    id: query.id ?? 0,
                    questions: query.questions ?? cached.questions,
                });
                report({ action: "allowed", rcode: rcodeName((cached.flags ?? 0) & 0x0f), reason: "cache" });
                return out;
            }
        }

        const opt = (query.additionals ?? []).find((a) => a.type === "OPT") as { flags?: number } | undefined;
        try {
            const result = await this.deps.resolver.resolve(
                { name: q.name, type: q.type, class: q.class ?? "IN" },
                {
                    dnssecOk: !!((opt?.flags ?? 0) & DNSSEC_OK),
                    cd: !!((query.flags ?? 0) & CHECKING_DISABLED),
                },
            );
            if (cacheOn) {
                try {
                    this.deps.cache.set(key, decode(result.response));
                } catch {
                    /* an undecodable answer is passed through but not cached */
                }
            }
            this.counters.dns_allowed++;
            report({
                action: "allowed",
                upstream: result.upstream.name || result.upstream.address,
                rcode: rcodeName(result.rcode),
                latencyMs: result.latencyMs,
            });
            void decision;
            return withId(result.response, query.id ?? 0);
        } catch (err) {
            this.counters.dns_errors++;
            report({
                action: "error",
                reason:
                    err instanceof ResolveError && !this.deps.resolver.configured.length
                        ? "no_upstreams"
                        : "upstream_failed",
                rcode: "SERVFAIL",
            });
            return encode(servfailResponse(query));
        }
    }

    /** A/AAAA records for a SafeSearch target (cache first). Empty when it cannot be resolved. */
    private async addresses(target: string, qtype: string, state: RuntimeState): Promise<Answer[]> {
        if (qtype !== "A" && qtype !== "AAAA") return [];
        const key = DnsCache.key(target, qtype);
        const cached = state.config.dns.cache.enabled ? this.deps.cache.get(key) : undefined;
        if (cached) return cached.answers ?? [];
        try {
            const result = await this.deps.resolver.resolve({ name: target, type: qtype, class: "IN" });
            const packet = decode(result.response);
            if (state.config.dns.cache.enabled) this.deps.cache.set(key, packet);
            return packet.answers ?? [];
        } catch {
            return [];
        }
    }
}
