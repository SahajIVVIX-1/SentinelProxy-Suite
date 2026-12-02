# SentinelProxy v2 architecture

## The rule

> **The API (`apps/api`) is the single source of truth for configuration and the store for events.
> The engine (`apps/engine`) is a data plane: it pulls configuration, reports events, and reconciles
> the host to the desired state.**

```mermaid
flowchart LR
    subgraph clients[Admins / viewers]
        web[Web dashboard<br/>apps/web]
        cli[sentinel-api CLI]
    end
    subgraph api[Control plane: apps/api · FastAPI]
        auth[Auth · sessions · CSRF · RBAC]
        cfg[(Config store<br/>sentinel.db)]
        ver[config_version +<br/>blocklist versions]
        audit[(Audit events)]
        events[(dns_queries · proxy_requests<br/>cert_events · engine_logs<br/>+ hourly rollups)]
        hub{{In-process hub}}
        sched[Scheduler]
    end
    subgraph engine[Data plane: apps/engine · Node/TypeScript]
        dns[DNS server :53]
        proxy[HTTPS proxy :5954]
        gw[HTTPS gateway :5955]
        host[Host reconciler<br/>system DNS · proxy · firewall]
    end
    web -- "HTTPS :5955 + cookie + X-CSRF-Token" --> gw
    gw -- "reverse proxy to 127.0.0.1:5953<br/>X-Forwarded-*" --> auth
    cli --> cfg
    auth --> cfg
    cfg --> ver
    auth --> audit
    engine -- "GET /engine/config · /engine/blocklist/export<br/>(ETag, 304)" --> ver
    hub -- "SSE /engine/stream<br/>config_changed · blocklist_changed" --> engine
    engine -- "POST /engine/events (gzip, ≤5000)<br/>POST /engine/heartbeat" --> events
    events --> hub
    sched --> hub
    hub -- "WS /ws: live.dns · live.proxy · engine.status<br/>jobs · config · adaptive" --> web
    host -. applies desired state from<br/>/system/settings .-> engine
```

ASCII version:

```
  web / CLI ──(session, CSRF, RBAC)──▶  API  ──▶ sentinel.db  (config + versions + audit + events)
     ▲                                   ▲  │
     │ WS /ws (live.*, engine.status,…)  │  │  GET /engine/config, /engine/blocklist/export (ETag/304)
     └─────────── hub ◀── ingest ────────┘  │  SSE /engine/stream (config_changed, blocklist_changed)
                                  POST /engine/events, /heartbeat
                                         │  ▼
                                       ENGINE  (DNS :53, proxy :5954, gateway :5955, reconciles host DNS/proxy/firewall)
```

The wire contract is in [engine-contract.md](engine-contract.md).

## Every configuration change

Every endpoint that changes configuration:

1. **Validates** input with a strict pydantic model. Unknown fields are rejected, and domains, IPs, MACs, ports, schedules and timezones are normalized and checked (fixes AUDIT #33 and #34).
2. **Writes an audit event.** The actor comes from the server-side session, never from request headers (#12).
3. **Bumps `config_meta.version` exactly once**, in the same transaction as the change.

Changes that change nothing (a PATCH with identical values, a bulk add where every domain already exists, a re-sync that yields the same entries) write no audit event and don't bump the version.

`services/config_service.record_change()` does steps 2 and 3 together, and every service calls it. The test suite checks "+1 per change, +0 for no-ops" for every domain.

Access: **viewers can read every configuration endpoint; only admins can change anything**. CSRF (`X-CSRF-Token`) is required on every POST, PUT, PATCH and DELETE.

## Configuration domains (Step 4b)

| Domain | Storage | Endpoints |
|---|---|---|
| DNS settings | `settings['dns']` document | `GET/PATCH /dns/settings` |
| DNS upstreams | `dns_upstreams` | `/dns/upstreams` CRUD. Failover order is ascending `priority`, then `id` |
| SafeSearch | `settings['safesearch']` + `safesearch_rewrites` | `GET/PATCH /safesearch`, `/safesearch/rewrites` CRUD |
| Proxy settings | `settings['proxy']` | `GET/PATCH /proxy/settings` |
| Policies | `policy_profiles`, `device_assignments` | `/policies/profiles`, `/policies/assignments` |
| Blocklists | `blocklist_sources`, `blocklist_entries`, `jobs` | `/blocklists/*`, `/jobs` |
| Adaptive blocking | `settings['adaptive']` + `adaptive_suggestions` | `/adaptive/settings`, `/adaptive/suggestions` |
| System (desired host state) | `settings['system']` | `GET/PATCH /system/settings` |
| Snapshot | (read model) | `GET /config/version`, `GET /config/snapshot` |

Singleton settings are pydantic-validated JSON documents in one `settings` table, so a new field doesn't need a migration. The pydantic model is the schema, and missing documents read as model defaults. Collections with identity are real tables.

### Semantics the engine must follow

- **Blocklist entries** block the domain **and every subdomain**: `example.com` blocks `example.com`, `a.example.com` and `a.b.example.com`, but not `badexample.com`. Domains are stored lower-case, in IDN/punycode form (`bücher.example` becomes `xn--bcher-kva.example`), and validated strictly (#36). A leading `*.` is accepted and means the same thing. `applies_to` is `dns`, `proxy` or `both`. Custom entries have `source_id = null`.
- **Tracker keywords** match whole tokens: a domain's labels, further split on `-`. `ads` matches `ads.example.com` and `my-ads.example.com`, never `downloads.example.com` (#42). Rules: `sentinel_api.core.heuristics`.
- **Suspicious TLDs** match the last label exactly (`zip`, `top`, …), stored without the dot.
- **SafeSearch rewrites** match the host exactly (no wildcards). Google domains are seeded explicitly; the full list is <https://www.google.com/supported_domains>.
- **Schedules** list *allowed* windows per weekday (`mon`…`sun`), `HH:MM`–`HH:MM` (end may be `24:00`), in the profile's IANA timezone (default `Asia/Kolkata`). Windows may touch but not overlap. A window that crosses midnight is written as two windows. Outside the windows, `out_of_schedule_action` applies. An empty schedule means always allowed.
- **DNS block response:** `nxdomain`, `null_ip` (0.0.0.0 / ::), or `block_page`, which is the v1 behaviour and the default: answer with the SentinelProxy server IP so browsers get the block page.
- **Upstreams:** only `udp` is accepted now; `doh` and `dot` are reserved in the enum. v1's `loadBalancing` setting is **dropped**. It was dead code (#40); the engine uses priority failover.
- **TLS interception** is off by default (Step 6a; migration 0005 resets a stored `true` that no admin ever chose). Turning it on needs the root CA on every client.
- **Proxy safety defaults:** CONNECT is allowed only to ports 80, 443 and 8443. Destinations that resolve to loopback, private or link-local addresses are refused (#25). Logging is `host_only` unless an admin opts into `full_url` (#26).
- **Client access** (`/system/settings`, edited on the DNS page):
  - `access_mode = lan_open` (default): any client whose address is inside `allowed_client_cidrs` may use DNS and the proxy. The default ranges are 10/8, 172.16/12, 192.168/16, 127/8, ::1 and fc00::/7.
  - `access_mode = allowlist`: only known devices may. A known device has a policy assignment (MAC or IP) or a MAC bound on the Users page; the snapshot carries those MACs in `access.allowed_macs`.
  - The host itself (loopback) is always allowed. Other clients get DNS REFUSED (and 403 at the 6b proxy).
- **Fail mode** (`/system/settings.fail_mode`, used by the 6b host reconciler):
  - `fail_open` (default): the host's previous DNS and proxy settings are restored when the engine stops, so traffic flows unfiltered.
  - `fail_closed`: the host stays pointed at the engine, so nothing resolves until it is back.
- **Kill switch:** `kill_switch_mode` is `off` (the default) or `full`. `full` is v1's behaviour: block **all** outbound traffic on the host (#11). A safer `proxy_only` mode is planned for Step 5.

### Blocklist jobs

Imports (file upload, up to 50 MB) and URL syncs run as background jobs, recorded in the `jobs` table: status, progress, counts, error, timestamps. A partial unique index allows **at most one queued or running job per source** (#46). Rows are upserted in chunks, each in its own transaction and tagged with the job id; at the end, rows that weren't seen are deleted. So a source is never empty mid-sync, and `added`/`removed` are exact.

URL sync is SSRF-guarded:
- http/https only, no credentials in the URL;
- every resolved address must be public, and the connection is pinned to the vetted IP (Host header + SNI);
- each redirect is re-checked (max 3);
- 30 s timeout and a 50 MB cap.

Jobs left running by a previous process are marked failed at startup.

## Legacy import

`sentinel-api import-legacy --data-dir data` reads the v1 files **read-only** and is idempotent and additive: v2 edits are never overwritten. See `services/legacy_import.py` and `services/legacy_config_import.py`. Invalid items are written to `data/import-reports/legacy-import-*.txt` instead of failing the run.

## Event pipeline (Step 4c)

```
engine ──POST /engine/events──▶ validate per item ─▶ dedupe by uuid ─▶ INSERT (one transaction per batch)
                                                                        ├─ stats_hourly / latency_hourly upserts
                                                                        └─ adaptive analysis → adaptive_suggestions
                                after commit ─▶ hub.publish(live.dns | live.proxy | adaptive) ─▶ WS /ws ─▶ UI
```

- **Storage:** append-only tables, each with a unique `event_uuid` (so retries are idempotent), an index on `ts`, and composite `(action|qname|host|client_ip, ts)` indexes. `ts` is the engine's event time (UTC); `received_at` is when the API stored it.
- **Rollups:** `stats_hourly` (counts per hour, kind and action) and `latency_hourly` (a DNS upstream latency histogram) are updated incrementally on ingest. The scheduler rebuilds the last 3 hours from raw rows every hour, so a counter can never drift for long. `/stats/overview` serves 24h/7d/30d series and latency percentiles from the rollups; top lists and block reasons come from raw rows through covering indexes. Benchmark at 200k events: p95 119 ms.
- **Adaptive analysis** runs in O(batch) with in-memory windows. NXDOMAIN bursts are counted per name in a bounded LRU of 50k names. Dismissed suggestions and already-blocklisted domains are skipped.
- **Hub:** an in-process pub/sub. Publishing never blocks. Each subscriber has a bounded queue; when it overflows the subscriber is marked, and the WS layer disconnects that slow client (close code 1013) instead of stalling ingest.
- **WebSocket `/api/v1/ws`:**
  - Requires a session cookie and an `Origin` in `ALLOWED_ORIGINS` (AUDIT #6), otherwise it closes with 1008.
  - Clients send `{"action":"subscribe","channels":[…]}`. The server sends `{"type":"batch","events":[…],"dropped":n}` every 500 ms, with at most 200 events per batch, evenly sampled.
  - The session is re-checked every 30 s; revocation closes the socket with 4401.

## Scheduler

These run in the API process (disable with `SCHEDULER_ENABLED=false`; tests drive the tasks directly):

| Task | Every | What |
|---|---|---|
| version watcher | 1 s | publishes `config_changed` / `blocklist_changed` to SSE and the `config` WS channel. This also covers changes made through the CLI |
| engine offline | 10 s | online → offline transition: audit `engine.offline` and publish on `engine.status` |
| source refresh | 5 min | syncs URL sources whose `refresh_interval_hours` has elapsed (one active job per source) |
| retention | 1 h | deletes events older than `log_retention_days`, then trims each table to `max_log_rows`, in batches of 5000; keeps rollups 400 days |
| rollups | 1 h | rebuilds `stats_hourly` and `latency_hourly` for the last 3 hours |

## Engine (Steps 6a + 6b)

`apps/engine` is TypeScript (Node 24, ESM). Details and the environment variables are in [apps/engine/README.md](../apps/engine/README.md); operations in [runbook.md](runbook.md); the v1 feature-by-feature mapping in [engine-parity.md](engine-parity.md) (the v1 engine was deleted at the end of 6b).

```
API ──config/blocklists (ETag, SSE, 30 s poll fallback)──▶ compile ─▶ swap ─▶ CompiledConfig + DomainMatcher
                                                                                  │
client ─UDP/TCP─▶ dns/server ─▶ decide (access → SafeSearch → blocklist → profile → allow)
                                    ├─ answer locally (block modes, REFUSED, CNAME, dashboard host)
                                    └─ cache (LRU, TTL, RFC 2308) ─▶ resolver (failover, validated replies, TCP)
every answer ─▶ dns_query event ─▶ bounded queue ─▶ gzip batch ─▶ API   (down: disk spool → replay)
```

- **Last good state on disk.** The engine keeps the last good snapshot and blocklists in `DATA_DIR/engine-cache`. When the API is unreachable at startup, it starts from that cache. With no cache, it waits for the API without binding anything.
- **Events never wait for the API.**
  - They are queued in memory, up to 100,000.
  - While the API is down they are spooled to `DATA_DIR/engine-spool/*.ndjson`, capped at 50 MB; the oldest are dropped first and counted.
  - The spool is replayed oldest-first. Event UUIDs make every retry and replay idempotent.
- **Upstream replies are validated.** A reply is accepted only from the upstream's exact address and port, with a matching transaction ID and question (AUDIT #38). The upstream's rcode and every section are passed through unchanged (AUDIT #39). DNS is served on UDP and TCP; a truncated UDP answer is retried over TCP.
- **Shared rules.** Domain normalisation (IDN), tracker tokens, suspicious TLDs, blocklist suffix matching, schedules and NXDOMAIN bursts are implemented twice: Python in the API, TypeScript in the engine. Both are tested against the same [shared/test-vectors/rules.json](../shared/test-vectors/rules.json).

### Proxy, gateway and host control (Step 6b)

```
client ─HTTP/CONNECT─▶ proxy ─▶ decide() on the request host (same pipeline as DNS, AUDIT #41)
                         ├─ guards: allowed ports, resolve once, no private destinations (AUDIT #25)
                         ├─ tunnel, or intercept (tls_interception, not no_intercept_hosts):
                         │     leaf cert ◀ local CA; upstream TLS verified against the OS store (AUDIT #22)
                         ├─ SafeSearch (AUDIT #27), redacted proxy_request events (AUDIT #26)
                         └─ dashboard hostname ─▶ gateway on 127.0.0.1
browser ─HTTPS─▶ gateway ─▶ API (X-Forwarded-For/-Proto/-Host; the API trusts loopback: Secure cookies)
                        └─ other hosts (DNS block_page answers) ─▶ block page
reconciler ─▶ driver (windows: netsh/reg argv | dryrun) ─▶ adapters' DNS, WinINET + WinHTTP, firewall
    journal (exact previous state) ◀── before the first change; restore = exactly that (AUDIT #48)
supervisor ─▶ child engine; crash ─▶ restore (fail_open) ─▶ restart with backoff; 5 crashes/10 min ─▶ stop
```

- **Fail mode:** `fail_open` restores the host whenever the engine stops (gracefully or by crashing,
  through the supervisor); `fail_closed` leaves DNS/proxy/kill switch pointed at the engine.
- **Kill switch:** default outbound Block plus `SentinelProxy-KS-*` allow rules (the engine's node.exe,
  LAN, loopback; `proxy_only` also non-web TCP/UDP and ICMP). Never blocks the engine itself (AUDIT #11).
- **Cookies through the gateway:** `TRUSTED_PROXIES` defaults to loopback; a request from a trusted proxy
  with `X-Forwarded-Proto: https` gets Secure cookies even with `COOKIE_SECURE=false` (so Vite on http
  still works), and `https://<dashboard_hostname>` (any port) is an allowed WebSocket origin.
