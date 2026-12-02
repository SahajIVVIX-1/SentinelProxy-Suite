# @sentinel/engine

The SentinelProxy **data plane**, in TypeScript (Node 24, ESM, strict): a filtering DNS server, an
HTTP/HTTPS proxy with optional TLS interception, the HTTPS dashboard gateway, and the host reconciler
(system DNS, system proxy, kill switch). It pulls configuration and blocklists from the control-plane API
(`apps/api`) and reports events and heartbeats back.

Contract: [docs/engine-contract.md](../../docs/engine-contract.md) · design: [docs/architecture.md](../../docs/architecture.md) ·
operations: [docs/runbook.md](../../docs/runbook.md) · v1 parity: [docs/engine-parity.md](../../docs/engine-parity.md).

## Safety model

- **Host settings change only with the real driver.** `SYSTEM_DRIVER=dryrun` (the default unless
  `ENGINE_ENV=production`) keeps an in-memory host and logs the exact `netsh`/`reg` commands it would run.
  The Windows driver uses `execFile` with argument arrays only, validates every value, and reads with
  constant PowerShell scripts (AUDIT #37).
- **Everything is undoable.** The previous state is journaled before the first change
  (`DATA_DIR/host-state/journal.json`); `sentinel-engine restore` puts back exactly that (AUDIT #48);
  `restore --emergency` and `scripts/emergency-restore.ps1` work without a journal.
- **DNS is never pointed at a dead resolver.** System DNS → 127.0.0.1 only when the listener is on port 53
  and a self-test query resolves.
- **Ports** (all from `shared/ports.json`): `pnpm dev:engine` (`run --dev`) uses DNS 5959, proxy 5960,
  gateway 5961/5962 and the dry run. `start:engine` and the service use the API settings (DNS
  `listen_port` 53, `proxy.port` 5954, gateway 5955/5956, plus 443/80 only with `use_standard_ports`).
- **Secrets:** the engine token and CA passphrase are never logged (pino redaction). The root CA is never
  generated implicitly (AUDIT #23); without `CA_PASSPHRASE` interception and the gateway stay off.
- **A failing API never breaks filtering:** last good config cached on disk, events spooled.

## Architecture

```
            ┌───────────────────── control plane ─────────────────────┐
  API  ◀──  │ api-client · config-sync (ETag, SSE, 30 s poll) · blocklist-sync │
            │ local-cache · event-sink (spool) · heartbeat (+ host drift)      │
            └──────────────────────────┬──────────────────────────────┘
                                       │ compile → swap
                              CompiledConfig + DomainMatchers (dns, proxy)
                                       │
 client ─UDP/TCP 53──▶ dns/server ──▶ decide() ──▶ responder / cache / resolver
 client ─HTTP/CONNECT─▶ proxy/server ─▶ decide() (same pipeline, request host)
                          │  guards: allowed ports, resolve once, no private destinations
                          │  mitm (tls_interception): leaf certs, upstream verified (OS store)
                          │  safesearch · redact (log_mode) · pages (block/error)
 browser ─HTTPS 443──▶ gateway ─▶ API (dashboard host, WebSocket, X-Forwarded-*) | block page
                                       │
 system/reconciler ─▶ driver (windows | dryrun) ─▶ DNS adapters, WinINET/WinHTTP, firewall
          journal.json ◀─ before first change      supervisor: restore on crash (fail_open)
```

**Decision order** (`policy/decide.ts`, DNS and proxy alike): access (`lan_open`: allowed ranges;
`allowlist`: allowed ranges AND a known device; loopback always) → SafeSearch → blocklist → profile
(schedule, domains, trackers, TLDs) → allow.

**Privacy shield** (per device assignment): no `dns_query` / `proxy_request` events for that device;
filtering and aggregate counters still apply.

## Environment

| Variable                                                                   | Default                             | Meaning                                         |
| -------------------------------------------------------------------------- | ----------------------------------- | ----------------------------------------------- |
| `API_URL`                                                                  | `http://127.0.0.1:5953`             | Control-plane API (also the gateway's upstream) |
| `ENGINE_API_TOKEN`                                                         | required (≥ 16)                     | Bearer token shared with the API                |
| `DATA_DIR`                                                                 | `data`                              | `engine-cache/`, `engine-spool/`, `host-state/` |
| `DNS_HOST` / `DNS_PORT`                                                    | `0.0.0.0` / from API                | DNS listener                                    |
| `PROXY_HOST` / `PROXY_PORT`                                                | `0.0.0.0` / from API (`proxy.port`) | Proxy listener                                  |
| `GATEWAY_ENABLED` / `GATEWAY_HOST`                                         | `true` / `0.0.0.0`                  | Dashboard gateway                               |
| `GATEWAY_HTTPS_PORT` / `GATEWAY_HTTP_PORT`                                 | from API (`gateway.*_port`)         | Gateway ports (5955/5956)                       |
| `GATEWAY_STANDARD_PORTS`                                                   | from API (`use_standard_ports`)     | Also listen on 443/80 (block page)              |
| `CA_DIR` / `CA_PASSPHRASE`                                                 | `DATA_DIR/certs/root` / unset       | Root CA for interception and the gateway        |
| `ENGINE_ENV`                                                               | `development`                       | `production` = real host driver by default      |
| `SYSTEM_DRIVER`                                                            | `dryrun` (`windows` in production)  | Host driver                                     |
| `SYSTEM_ADAPTERS`                                                          | active physical Ethernet/Wi-Fi      | Comma-separated adapter names to manage         |
| `HOST_RECONCILE_SECONDS`                                                   | `60`                                | Drift check interval                            |
| `ENGINE_LAN_IP`                                                            | first LAN IPv4                      | block_page answer, gateway certificate SAN      |
| `LOG_LEVEL`                                                                | `info`                              | pino level                                      |
| `HEARTBEAT_SECONDS` / `POLL_SECONDS` / `ENGINE_SSE`                        | `10` / `30` / `true`                | Control plane                                   |
| `EVENT_FLUSH_MS` / `EVENT_BATCH_SIZE` / `EVENT_QUEUE_MAX` / `SPOOL_MAX_MB` | `1000` / `2000` / `100000` / `50`   | Events                                          |
| `UPSTREAM_TIMEOUT_MS` / `API_TIMEOUT_MS`                                   | `2000` / `10000`                    | Timeouts                                        |
| `ARP_ENABLED`                                                              | `true`                              | MAC lookup in the neighbour table               |

## Commands

```bash
pnpm build:engine                                # tsc → dist/
pnpm dev:engine                                  # tsx watch, run --dev (high ports, dry run)
node dist/cli.js run [--dev|--production]        # start
node dist/cli.js supervise [--production]        # run as a supervised child (restore on crash)
node dist/cli.js restore [--emergency] [--dry-run]
node dist/cli.js check                           # env, API, cache, journal; binds nothing
node dist/cli.js ca-generate --dir <dir>         # or: pnpm ca:generate
pnpm test:engine                                 # Vitest + coverage (≥ 85 % lines)
pnpm lint:engine                                 # oxlint, tsc, prettier, stale API types
pnpm e2e:engine                                  # real API + engine on 127.0.0.1 (DNS 5959, proxy 5960, gateway 5961)
pnpm bench:engine
```

`scripts/register-service.ps1` installs the scheduled task (`-Uninstall` removes it). Exit codes: 0
clean stop, 1 failure, 2 invalid environment (the supervisor does not retry 2).

## Layout

```
src/
  main.ts  cli.ts  engine.ts
  config/    env.ts, compiled.ts
  control/   api-client, config-sync, blocklist-sync, local-cache, event-sink, heartbeat, api-schema.d.ts
  dns/       server, service, resolver, cache, responder, packet
  proxy/     server, mitm, guards, safesearch, redact, pages, http-util
  gateway/   gateway
  system/    driver, windows, dryrun, ps-scripts, journal, reconciler, killswitch, restore, selftest, supervisor
  policy/    rules, schedule, decide
  blocklist/ matcher     devices/ arp     certs/ ca, leaf     telemetry/ events     util/ log
test/        Vitest suites; fixtures/windows = sanitized real read-only outputs from a dev PC
scripts/     bench.ts, check-api-types.mjs, register-service.ps1
```
