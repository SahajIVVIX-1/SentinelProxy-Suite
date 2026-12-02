# @sentinel/engine

The SentinelProxy **data plane**, in TypeScript (Node 24, ESM, strict).

- It pulls configuration and blocklists from the control-plane API (`apps/api`), reports events and heartbeats, and answers DNS.
- The HTTPS proxy and the host reconciler (system DNS, system proxy, firewall) follow in Step 6b.
- The v1 engine is kept read-only in `apps/engine-legacy` for reference until the end of 6b. It is not built or tested.

The wire contract is [docs/engine-contract.md](../../docs/engine-contract.md); the system design is [docs/architecture.md](../../docs/architecture.md).

## Safety model

- **6a never changes a host setting.** No system DNS, no system proxy, no firewall rule, no certificate store. The heartbeat therefore reports `system_dns_applied: false` and `system_proxy_applied: false`.
- **It binds only what you tell it to.**
    - The DNS listener uses `DNS_HOST` and `DNS_PORT`. Without `DNS_PORT`, it uses `dns.settings.listen_port` from the API (53 by default), so **set `DNS_PORT` when testing**.
    - Tests and `pnpm e2e:engine` use `127.0.0.1` and high or random ports (DNS on 15353).
- **No shell.** Child processes (the ARP lookup) use `execFile` with argument arrays (AUDIT #37).
- **Secrets stay secret.**
    - The engine token is never logged (pino redaction). `check` prints only its length.
    - CA keys stay encrypted on disk, and a CA is never generated implicitly (AUDIT #23).
- **A failing API never breaks DNS.**
    - Queries are answered from the last good configuration, which is cached on disk.
    - Events go to a bounded queue and spill to a capped disk spool.

## Architecture

```
            ┌────────────────────── control plane ───────────────────────┐
  API  ◀──  │ api-client (bearer, ETag/304, timeouts; types from openapi) │
            │ config-sync: initial pull → SSE /engine/stream (hello,      │
            │   config_changed, blocklist_changed; jittered reconnect)    │
            │   + 30 s polling while the stream is down                   │
            │ blocklist-sync: gzip export per target, ETag, chunked build │
            │ local-cache: DATA_DIR/engine-cache (last good snapshot+lists)│
            │ event-sink: queue → 1 s / 2000-event gzip batches → backoff │
            │   → DATA_DIR/engine-spool/*.ndjson (≤ 50 MB) → replay       │
            │ heartbeat: every 10 s; ack.desired → re-fetch when ahead    │
            └──────────────────────────────┬──────────────────────────────┘
                                           │ compile → swap (one object)
                                  CompiledConfig + DomainMatcher
                                           │
   client ──UDP/TCP──▶ dns/server ──▶ dns/service ──▶ policy/decide
                       (FORMERR,          │             access → SafeSearch → blocklist
                        TC → TCP)         │             → profile (schedule, domains,
                                          │               trackers, TLDs) → allow
                                          ├─ responder (nxdomain | null_ip | block_page, CNAME)
                                          ├─ cache (LRU, TTL, RFC 2308 negative)
                                          └─ resolver (priority failover, 1 socket/upstream,
                                             ID+question+source checks, TCP fallback)
```

- **Atomic updates.** A new snapshot is compiled into a new `CompiledConfig`, and only then swapped in. A snapshot that fails to compile is rejected, and the previous configuration keeps running. Blocklists are built in 50k-line chunks (the event loop keeps answering queries), then swapped in.
- **Decision order** (`policy/decide.ts`):
    1. Access control: `lan_open` checks the CIDRs; `allowlist` admits only assigned devices or MACs bound on the Users page; loopback is always allowed. Refused clients get REFUSED.
    2. SafeSearch: global, or from the device's profile. Answered as a CNAME plus the target's addresses.
    3. Blocklist: entries that apply to dns or both; suffix match on label boundaries.
    4. Profile: out-of-schedule action, extra domains, tracker tokens, suspicious TLDs.
    5. Allow.

    Devices are matched by MAC first, then IP.

- **Privacy shield and `query_logging: false`.** No `dns_query` event is produced.
- **Shared rules.** `policy/rules.ts` (normalisation/IDN, tracker tokens, TLDs, NXDOMAIN burst window) and `policy/schedule.ts` implement the same rules as the API. Both are checked against [shared/test-vectors/rules.json](../../shared/test-vectors/rules.json).
- **Certificates** (`certs/`, used by the 6b proxy):
    - an encrypted root CA;
    - leaf certificates generated asynchronously on the thread pool (AUDIT #24);
    - an LRU cache, with in-flight issuance shared between concurrent requests;
    - random 16-byte serial numbers.

## Environment

| Variable                                                  | Default                                   | Meaning                                                                              |
| --------------------------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------ |
| `API_URL`                                                 | `http://127.0.0.1:8000`                   | Control-plane API                                                                    |
| `ENGINE_API_TOKEN`                                        | required (≥ 16 chars)                     | Bearer token, the same value as the API's `ENGINE_API_TOKEN`                         |
| `DATA_DIR`                                                | `data`                                    | `engine-cache/` and `engine-spool/` live here                                        |
| `DNS_HOST`                                                | `0.0.0.0`                                 | Listen address (UDP + TCP)                                                           |
| `DNS_PORT`                                                | from the API (`dns.settings.listen_port`) | Overrides the port. Use a high port for testing                                      |
| `ENGINE_LAN_IP`                                           | first LAN IPv4                            | Answer for `block_page` and for the dashboard hostname                               |
| `LOG_LEVEL`                                               | `info`                                    | pino level (JSON to stdout)                                                          |
| `HEARTBEAT_SECONDS` / `POLL_SECONDS`                      | `10` / `30`                               | Heartbeat interval; polling interval while SSE is down                               |
| `ENGINE_SSE`                                              | `true`                                    | `false` = polling only                                                               |
| `EVENT_FLUSH_MS` / `EVENT_BATCH_SIZE` / `EVENT_QUEUE_MAX` | `1000` / `2000` / `100000`                | Event batching and the in-memory bound                                               |
| `SPOOL_MAX_MB`                                            | `50`                                      | Disk spool cap while the API is down. The oldest files are dropped and counted       |
| `UPSTREAM_TIMEOUT_MS` / `API_TIMEOUT_MS`                  | `2000` / `10000`                          | Timeouts                                                                             |
| `ARP_ENABLED`                                             | `true`                                    | Look up client MACs in the OS neighbour table (cached; refreshed at most every 30 s) |

## Commands

```bash
pnpm --filter @sentinel/engine build        # tsc → dist/
node dist/cli.js run                        # start (or: pnpm start:engine from the repo root)
node dist/cli.js check                      # validate env, reach the API, inspect the local cache; binds nothing
node dist/cli.js version
node dist/cli.js run --env-file ../../.env  # load variables from a file first
pnpm dev:engine                             # tsx watch (set DNS_PORT!)
pnpm test:engine                            # Vitest + coverage (≥ 85 % lines)
pnpm lint:engine                            # oxlint, tsc --noEmit, prettier, stale API types
pnpm e2e:engine                             # real API + engine on 127.0.0.1:15353 + local fake upstream
pnpm bench:engine                           # DNS qps/latency, 1M-domain matcher, event overhead
pnpm ca:generate                            # root CA in data/certs/root (CA_PASSPHRASE from .env)
pnpm --filter @sentinel/engine gen:api      # regenerate src/control/api-schema.d.ts from apps/api/openapi.json
```

Exit codes: `0` stopped cleanly, `1` runtime or startup failure, `2` invalid environment. Ctrl+C (SIGINT), SIGTERM and Ctrl+Break (SIGBREAK) stop it gracefully. A graceful stop closes the listeners, makes a last delivery attempt, and spools whatever is left. A second signal exits immediately.

## Layout

```
src/
  main.ts  cli.ts  engine.ts
  config/   env.ts (zod), compiled.ts (snapshot → lookup structures)
  control/  api-client.ts  config-sync.ts  blocklist-sync.ts  local-cache.ts  event-sink.ts  heartbeat.ts
            api-schema.d.ts (generated)
  dns/      server.ts  service.ts  resolver.ts  cache.ts  responder.ts  packet.ts
  policy/   rules.ts  schedule.ts  decide.ts
  blocklist/matcher.ts
  devices/  arp.ts
  telemetry/events.ts
  certs/    ca.ts  leaf.ts
  util/     log.ts
test/       Vitest suites + helpers (fake API with SSE, fake upstream DNS)
scripts/    bench.ts, check-api-types.mjs
```
