/**
 * Engine benchmarks (local only: 127.0.0.1, random ports, a fake upstream in a worker thread).
 *   pnpm bench            (runs with --expose-gc for the memory figure)
 * 1. DNS throughput + p50/p99 latency, cache hits and cache misses (UDP, load generator in a worker)
 * 2. Blocklist matcher: build time and memory for 1,000,000 synthetic domains, lookup cost
 * 3. Event pipeline overhead per query: building a dns_query event + EventSink.push
 */
import { Worker } from "node:worker_threads";
import { DomainMatcher } from "../src/blocklist/matcher.js";
import { compileConfig } from "../src/config/compiled.js";
import { EventSink } from "../src/control/event-sink.js";
import { DnsCache } from "../src/dns/cache.js";
import { Resolver } from "../src/dns/resolver.js";
import { DnsServer } from "../src/dns/server.js";
import { DnsService, type RuntimeState } from "../src/dns/service.js";
import { dnsQueryEvent } from "../src/telemetry/events.js";
import { silentLogger } from "../src/util/log.js";
import { makeSnapshot, upstream } from "../test/helpers/fake-api.js";

const gc = (globalThis as { gc?: () => void }).gc;
const fmt = (n: number, d = 1) => n.toLocaleString("en-US", { maximumFractionDigits: d });

// ------------------------------------------------------------------ worker sources (plain JS)

const UPSTREAM_WORKER = `
const dgram = require("node:dgram");
const { parentPort } = require("node:worker_threads");
const sock = dgram.createSocket("udp4");
sock.on("message", (msg, rinfo) => {
  let off = 12;
  while (off < msg.length && msg[off] !== 0) off += msg[off] + 1;
  const qEnd = off + 5;
  const out = Buffer.from(msg.subarray(0, qEnd));
  out.writeUInt16BE(0x8180, 2); out.writeUInt16BE(1, 6); out.writeUInt16BE(0, 8); out.writeUInt16BE(0, 10);
  const rr = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 192, 0, 2, 7]);
  sock.send(Buffer.concat([out, rr]), rinfo.port, rinfo.address);
});
sock.bind(0, "127.0.0.1", () => parentPort.postMessage(sock.address().port));
`;

const LOAD_WORKER = `
const dgram = require("node:dgram");
const { parentPort, workerData } = require("node:worker_threads");
const { port, durationMs, concurrency, mode } = workerData;
const sock = dgram.createSocket("udp4");
const inflight = new Map();
const lat = [];
let sent = 0, done = 0, timeouts = 0, seq = 0, stopAt = 0, nextId = 1;
function q(name) {
  const id = nextId = (nextId + 1) & 0xffff || 1;
  const h = Buffer.alloc(12); h.writeUInt16BE(id, 0); h.writeUInt16BE(0x0100, 2); h.writeUInt16BE(1, 4);
  const parts = name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  return { id, buf: Buffer.concat([h, ...parts, Buffer.from([0, 0, 1, 0, 1])]) };
}
function fire() {
  if (Date.now() >= stopAt) return;
  const name = mode === "hit" ? "h" + (seq++ % 100) + ".bench.example" : "m" + (seq++) + ".bench.example";
  const { id, buf } = q(name);
  inflight.set(id, process.hrtime.bigint());
  sent++;
  sock.send(buf, port, "127.0.0.1");
}
sock.on("message", (msg) => {
  const id = msg.readUInt16BE(0);
  const t = inflight.get(id);
  if (t === undefined) return;
  inflight.delete(id);
  done++;
  lat.push(Number(process.hrtime.bigint() - t) / 1e6);
  fire();
});
sock.bind(0, "127.0.0.1", () => {
  stopAt = Date.now() + durationMs;
  const started = Date.now();
  for (let i = 0; i < concurrency; i++) fire();
  const sweep = setInterval(() => {
    const now = process.hrtime.bigint();
    for (const [id, t] of inflight) if (Number(now - t) / 1e6 > 1000) { inflight.delete(id); timeouts++; fire(); }
    if (Date.now() >= stopAt + 1000 || (Date.now() >= stopAt && inflight.size === 0)) {
      clearInterval(sweep);
      sock.close();
      lat.sort((a, b) => a - b);
      const pct = (p) => lat.length ? lat[Math.min(lat.length - 1, Math.floor(lat.length * p))] : 0;
      parentPort.postMessage({ sent, done, timeouts, seconds: (Math.min(Date.now(), stopAt) - started) / 1000, p50: pct(0.5), p99: pct(0.99) });
    }
  }, 50);
});
`;

function worker<T>(source: string, data?: unknown): Promise<{ w: Worker; first: T }> {
    const w = new Worker(source, { eval: true, workerData: data });
    return new Promise((resolve, reject) => {
        w.once("message", (first: T) => resolve({ w, first }));
        w.once("error", reject);
    });
}

// ------------------------------------------------------------------ 1. DNS throughput

async function dnsBench() {
    const { w: upWorker, first: upPort } = await worker<number>(UPSTREAM_WORKER);
    const config = compileConfig(
        makeSnapshot({
            dns: { settings: { cache_max_entries: 200_000 }, upstreams: [upstream(upPort)] },
        }),
    );
    const resolver = new Resolver({ timeoutMs: 2000 });
    resolver.setUpstreams(config.dns.upstreams);
    const cache = new DnsCache({ maxEntries: 200_000, minTtl: 0, maxTtl: 86400 });
    const sink = new EventSink({
        client: { postEvents: async () => ({ accepted: 0, duplicate: 0, rejected: 0, errors: [] }) },
        spoolDir: "unused",
        log: silentLogger,
        maxQueue: 1_000_000,
        flushMs: 1000,
    });
    const blocklist = await DomainMatcher.build(
        Array.from({ length: 100_000 }, (_, i) => `blocked${i}.example`).join("\n"),
    );
    const state: RuntimeState = { config, dnsBlocklist: blocklist };
    let events = 0;
    const service = new DnsService({
        state: () => state,
        resolver,
        cache,
        arp: null,
        emit: (e) => {
            events++;
            sink.push(e);
            if (sink.size > 100_000) sink["take"](100_000); // discard (no network in the benchmark)
        },
        lanIps: () => ({ v4: "192.168.1.5", v6: null }),
    });
    const server = new DnsServer(service.handle, silentLogger);
    await server.start("127.0.0.1", 0);
    const port = server.address()!.port;

    const run = async (mode: "hit" | "miss", durationMs: number, concurrency: number) => {
        const { w, first } = await worker<{
            sent: number;
            done: number;
            timeouts: number;
            seconds: number;
            p50: number;
            p99: number;
        }>(LOAD_WORKER, { port, durationMs, concurrency, mode });
        await w.terminate();
        return { mode, concurrency, qps: first.done / first.seconds, ...first };
    };
    // warm the cache for the hit run
    await run("hit", 500, 8);
    const results = [];
    for (const c of [1, 32]) {
        results.push(await run("hit", 5000, c));
        results.push(await run("miss", 5000, c));
    }
    await server.stop();
    resolver.close();
    await upWorker.terminate();
    return { results, events, cacheEntries: cache.size };
}

// ------------------------------------------------------------------ 2. matcher

async function matcherBench() {
    gc?.();
    const baseline = process.memoryUsage().heapUsed;
    let text: string | null = Array.from(
        { length: 1_000_000 },
        (_, i) => `host${i}.sub${i % 997}.bench-domain${i % 50_000}.example`,
    ).join("\n");
    const started = performance.now();
    const m = await DomainMatcher.build(text);
    const buildMs = performance.now() - started;
    text = null; // only the matcher (and whatever its strings still reference) stays reachable
    gc?.();
    const heapDelta = process.memoryUsage().heapUsed - baseline;
    const probes = Array.from({ length: 200_000 }, (_, i) =>
        i % 2
            ? `deep.a.b.host${i}.sub${i % 997}.bench-domain${i % 50_000}.example`
            : `miss${i}.nowhere.example`,
    );
    const t0 = performance.now();
    let hits = 0;
    for (const p of probes) if (m.match(p)) hits++;
    const lookupNs = ((performance.now() - t0) * 1e6) / probes.length;
    return { entries: m.size, buildMs, heapMB: heapDelta / 1024 / 1024, lookupNs, hits, gcExposed: !!gc };
}

// ------------------------------------------------------------------ 3. event overhead

function eventBench() {
    const sink = new EventSink({
        client: { postEvents: async () => ({ accepted: 0, duplicate: 0, rejected: 0, errors: [] }) },
        spoolDir: "unused",
        log: silentLogger,
        maxQueue: 2_000_000,
    });
    const n = 1_000_000;
    const t0 = performance.now();
    for (let i = 0; i < n; i++) {
        sink.push(
            dnsQueryEvent({
                clientIp: "192.168.1.20",
                clientMac: "aa:bb:cc:dd:ee:01",
                qname: "www.example.com",
                qtype: "A",
                action: "allowed",
                upstream: "cloudflare",
                rcode: "NOERROR",
                latencyMs: 12.3,
            }),
        );
    }
    const perEventNs = ((performance.now() - t0) * 1e6) / n;
    const t1 = performance.now();
    const batch = sink["take"](2000) as unknown[];
    const json = JSON.stringify({ events: batch });
    const serializeMs = performance.now() - t1;
    return { perEventNs, batchOf2000: { serializeMs, bytes: json.length } };
}

const dns = await dnsBench();
const matcher = await matcherBench();
const events = eventBench();

console.log("\n== DNS (UDP, 127.0.0.1, fake upstream in a worker thread, query logging on) ==");
for (const r of dns.results) {
    console.log(
        `${r.mode === "hit" ? "cache hit " : "cache miss"}  concurrency ${String(r.concurrency).padStart(2)}  ` +
            `${fmt(r.qps, 0).padStart(7)} qps  p50 ${fmt(r.p50, 3)} ms  p99 ${fmt(r.p99, 3)} ms  timeouts ${r.timeouts}`,
    );
}
console.log("\n== Blocklist matcher, 1,000,000 synthetic domains ==");
console.log(
    `build ${fmt(matcher.buildMs, 0)} ms, heap +${fmt(matcher.heapMB)} MB${matcher.gcExposed ? "" : " (run with --expose-gc for a precise figure)"}, ` +
        `lookup ${fmt(matcher.lookupNs, 0)} ns/query (mixed hits/misses, ${matcher.hits} hits)`,
);
console.log("\n== Event pipeline ==");
console.log(
    `dns_query event + EventSink.push: ${fmt(events.perEventNs, 0)} ns/query; ` +
        `serialising a 2000-event batch: ${fmt(events.batchOf2000.serializeMs)} ms (${fmt(events.batchOf2000.bytes / 1024, 0)} KiB before gzip)`,
);
console.log(JSON.stringify({ dns: dns.results, matcher, events }, null, 2));
process.exit(0);
