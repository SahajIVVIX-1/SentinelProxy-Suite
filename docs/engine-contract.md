# Engine ↔ API contract (v1)

The engine (`apps/engine`) is a data plane. It **pulls** its configuration and blocklists from the API, **pushes** events and heartbeats to it, and listens on an SSE stream so it learns about changes quickly. Everything lives under `/api/v1/engine/*` and is implemented in `apps/api/src/sentinel_api/api/v1/engine_routes.py`. A working reference client is `apps/api/src/sentinel_api/devtools/fake_engine.py` (`uv run sentinel-api fake-engine`).

## Authentication

Every engine route (except `GET /engine/status`, below) needs **both** of these:

1. `Authorization: Bearer <ENGINE_API_TOKEN>`, compared in constant time.
2. A TCP peer IP inside `ENGINE_ALLOWED_IPS` (default `127.0.0.1,::1`; IPs or CIDRs). `X-Forwarded-For` is never consulted here.

| Situation | Response |
|---|---|
| `ENGINE_API_TOKEN` not configured | `503 engine_not_configured` |
| peer IP not allowed (checked first) | `403 engine_ip_forbidden` |
| token missing, wrong, or not `Bearer` | `401 engine_unauthenticated` |

Session cookies are **ignored** on engine routes, and the engine token is **not accepted** on any other route: a call to `/auth/me` with the token gets `401 unauthenticated`.

`GET /api/v1/engine/status` is the one exception. It is for the dashboard, so it uses a normal session (viewer or above) and rejects the engine token.

## Versions

| Version | Bumped when | Read via |
|---|---|---|
| `config_version` | any configuration change (`record_change`), including blocklist changes | `ETag` / `X-Config-Version` on `GET /engine/config` |
| `blocklist_version_dns` | entries or sources affecting the DNS list change: add/remove custom entries, source sync/import with changes, source `enabled`/`applies_to` change, source delete, accepted adaptive suggestion | `X-Blocklist-Version` on the export, `X-Blocklist-Versions` on `/engine/config` |
| `blocklist_version_proxy` | the same, for the proxy list | the same |

Entries with `applies_to = both` bump both lists. Versions only increase.

## a. `GET /engine/config`

Returns the full configuration snapshot (the same model as `GET /config/snapshot`).

```
GET /api/v1/engine/config
Authorization: Bearer …
If-None-Match: "41"

HTTP/1.1 304 Not Modified          ← unchanged
ETag: "41"
```

```
HTTP/1.1 200 OK
ETag: "42"
X-Config-Version: 42
X-Blocklist-Versions: dns=7,proxy=5

{"version": 42, "generated_at": "2026-12-01T10:00:00Z",
 "dns": {...}, "safesearch": {...}, "proxy": {...}, "gateway": {...}, "policies": {...},
 "blocklists": {"sources": [...], "stats": {...}}, "adaptive": {...}, "system": {...}}
```

Blocklist **entries** are not in the snapshot. Fetch them with the export.

Step 6a additions to the snapshot:
- `system.access_mode` (`lan_open` | `allowlist`), `system.allowed_client_cidrs` and `system.fail_mode` (`fail_open` | `fail_closed`);
- `access.allowed_macs`: the distinct MACs on the login device-binding list. With `access_mode = allowlist`, these devices are admitted, together with every device that has a policy assignment. Adding or removing a MAC binding now bumps `config_version`;
- `proxy.tls_interception` defaults to `false`.

Port map additions (migration 0007, every default from `shared/ports.json`):
- `proxy.port` defaults to 5954;
- `gateway`: `{"https_port": 5955, "http_port": 5956, "use_standard_ports": false}`. The engine's
  gateway listens on `https_port`/`http_port` (overridable with `GATEWAY_HTTPS_PORT`/`GATEWAY_HTTP_PORT`)
  and, with `use_standard_ports` (`GATEWAY_STANDARD_PORTS`), also on 443/80. When the ports change the
  gateway is restarted on the new ones. A cached snapshot without `gateway` compiles with the defaults;
- `dns.settings.block_response` defaults to `null_ip`; `block_page` is refused (422) unless
  `gateway.use_standard_ports` is on, and turning that off while `block_page` is set is refused too.
- The "engine started" log line reports the gateway ports including `standard` (bound 443/80, or null).

## b. `GET /engine/blocklist/export?applies_to=dns|proxy`

Streams the effective domain list for one target: custom entries plus entries from **enabled** sources, deduplicated and sorted, one domain per line (newline-delimited text), gzip-compressed.

```
GET /api/v1/engine/blocklist/export?applies_to=dns
If-None-Match: "bl-dns-6"

HTTP/1.1 200 OK
Content-Type: text/plain; charset=utf-8
Content-Encoding: gzip
ETag: "bl-dns-7"
X-Blocklist-Version: 7
X-Blocklist-Target: dns

ads.example
doubleclick.net
tracker.example
```

Matching rule: an entry blocks the domain **and every subdomain** (see [architecture.md](architecture.md)). `applies_to=both` is rejected with 422; ask for each list separately. The version is read before streaming starts, so if a change lands mid-download the engine sees the newer version on its next poll and fetches again.

## c. `GET /engine/stream` (Server-Sent Events)

```
event: hello
data: {"config_version":42,"blocklist_versions":{"dns":7,"proxy":5}}

event: config_changed
data: {"version":43}

event: blocklist_changed
data: {"applies_to":"dns","version":8}

event: keepalive
data: {}
```

- `keepalive` is sent every 15 s (`ENGINE_SSE_KEEPALIVE_SECONDS`).
- The scheduler's version watcher emits the change events about once a second, so changes made through the CLI are picked up too.
- When it gets an event, the engine re-fetches with `If-None-Match`.
- **Fallback:** if the stream cannot be opened, or drops, the engine polls `/engine/config` and both exports every **30 s** (all cheap 304s while nothing changes) and retries the stream with backoff. Also compare the versions in `hello` with your own, because events sent while you were disconnected are not replayed.

## d. `POST /engine/events`

A batch of at most **5000** events. The body may be gzip-compressed (`Content-Encoding: gzip`), and is capped at **5 MB after decompression** (413 if larger). Each event carries an engine-generated `uuid`, which is the idempotency key, and an ISO-8601 `ts` **with a timezone**.

```json
{"events": [
  {"type": "dns_query", "uuid": "7b0c…", "ts": "2026-12-01T10:00:00.123Z",
   "client_ip": "192.168.1.20", "client_mac": "aa:bb:cc:dd:ee:01",
   "qname": "ads.example", "qtype": "A", "action": "blocked", "reason": "blocklist",
   "rule": "ads.example", "upstream": null, "rcode": "NXDOMAIN", "latency_ms": null, "profile": "kids"},
  {"type": "proxy_request", "uuid": "c41e…", "ts": "2026-12-01T10:00:01Z",
   "client_ip": "192.168.1.20", "method": "GET", "host": "example.org", "port": 443,
   "path": "/a?b=c", "status": 200, "bytes_in": 512, "bytes_out": 20480,
   "intercepted": true, "action": "allowed", "latency_ms": 84.2},
  {"type": "cert_issued", "uuid": "0f9d…", "ts": "2026-12-01T10:00:01Z",
   "host": "example.org", "serial": "3a7f…", "not_after": "2027-01-01T00:00:00Z"},
  {"type": "engine_log", "uuid": "e2aa…", "ts": "2026-12-01T10:00:02Z",
   "level": "warn", "component": "dns", "message": "upstream 1.1.1.1 timed out"}
]}
```

| Type | Rules |
|---|---|
| `dns_query` | `action` ∈ `allowed, blocked, rewritten, error`. `qname` is normalised (lower-case, IDN, trailing dot removed); `qtype`/`rcode` are upper-cased. `latency_ms` counts towards upstream stats only when `upstream` is set |
| `proxy_request` | `action` ∈ `allowed, blocked, error`. **`path` is discarded** unless proxy `log_mode = full_url` (AUDIT #26) |
| `cert_issued` | report **only newly generated** leaf certificates. `cache_hit: true` is rejected (AUDIT #43) |
| `engine_log` | `level` ∈ `warn, error` only; debug/info stays local |

Unknown fields and naive timestamps are rejected **per item**. The rest of the batch is still stored, in one transaction.

```json
{"accepted": 3, "duplicate": 1, "rejected": 1,
 "errors": [{"index": 4, "uuid": "9e1…", "errors": [{"loc": ["dns_query", "client_ip"], "msg": "…", "type": "value_error"}]}]}
```

`duplicate` counts UUIDs already stored or repeated within the batch, so **retrying a whole batch after a timeout is always safe**. At most 100 errors are listed. Status codes: 200 (even with rejects); 400 for a bad gzip stream; 413 for over 5 MB or over 5000 events; 422 for a body that is not JSON or not `{"events": [...]}`.

During ingest the API also:
- updates the hourly rollups;
- runs adaptive analysis (suspicious TLDs, tracker keywords on label boundaries, NXDOMAIN bursts), creating or updating suggestions but never for dismissed domains or domains already blocklisted;
- publishes the batch to the UI WebSocket channels `live.dns`, `live.proxy` and `adaptive`.

Recommended engine behaviour: buffer in memory, flush every 1 s or every 2000 events, gzip, retry with backoff, and drop the oldest events if the buffer passes a bound so it never blocks traffic.

The v2 engine (`apps/engine/src/control/event-sink.ts`) does exactly this:
- the queue is bounded at `EVENT_QUEUE_MAX`;
- while the API is down, batches are spooled to `DATA_DIR/engine-spool` and replayed on recovery;
- a 413 splits the batch in two;
- a batch refused as invalid (other 4xx) is dropped and counted, never retried forever.

Engine events also respect privacy: no `dns_query` event is sent for a device whose assignment has `privacy_shield`, or when `dns.settings.query_logging` is false.

## e. `POST /engine/heartbeat`

Send this every 10 s. The engine counts as **online** while the last heartbeat is under 30 s old (`ENGINE_ONLINE_SECONDS`).

```json
{"engine_version": "5.0.0", "applied_config_version": 42,
 "applied_blocklist_versions": {"dns": 7, "proxy": 5}, "uptime_seconds": 3600,
 "components": {"dns_listening": true, "proxy_listening": true, "system_dns_applied": true,
                "system_proxy_applied": true, "kill_switch_active": false},
 "counters": {"dns_queries": 10234, "proxy_requests": 5120}, "last_errors": [],
 "host_drift": [{"field": "system_dns.Wi-Fi", "desired": "127.0.0.1", "actual": "8.8.8.8",
                 "message": "Wi-Fi: IPv4 DNS was changed outside SentinelProxy (8.8.8.8); re-applied"}]}
```

`host_drift` (Step 6b, max 20, optional) is the host reconciler's last result: where this computer differs
from the desired state or why a setting could not be applied (not elevated, DNS listener not on port 53,
self-test failed, WinHTTP output not understood, ...). The v2 engine sets the five `components` from what
is really in place: `system_dns_applied` / `system_proxy_applied` / `kill_switch_active` come from the
reconciler, `proxy_listening` from the proxy. Counters include `proxy_*` and `gateway_*` values.

`host_trial` (Step 6c, optional, null when nothing is pending) lists the host changes applied on trial:
`{"id": "<uuid>", "deadline": "<ISO 8601>", "parts": ["dns" | "proxy" | "killSwitch"]}`. The engine undoes
them at `deadline` unless they are confirmed. The API keeps the last report (`engine_status.host_trial`,
migration 0008) and shows it in `GET /engine/status` as `host_trial` (with `seconds_left` and
`confirm_requested`). `POST /engine/host-trial/confirm {"id"}` (admin session, audited as
`engine.host_trial.confirm`; 409 `no_pending_trial` / `trial_expired`) stores the confirmation, and the next
heartbeat response carries it as `confirm_host_trial: "<id>"` (otherwise null). It is cleared as soon as the
engine reports a different or no trial.

Response: what the API wants the engine to run.

```json
{"received_at": "2026-12-01T10:00:05Z", "desired": {"config_version": 43, "blocklist_versions": {"dns": 8, "proxy": 5}}}
```

If `desired` is newer than what is applied, re-fetch. (The v2 engine does; together with SSE `hello` this means a change is picked up within one heartbeat even when the stream is down.) Coming back online is recorded in the audit log as `engine.online`. The scheduler records `engine.offline` once when heartbeats stop, and publishes both transitions on the WS `engine.status` channel.

## f. `GET /engine/status` (dashboard; session, viewer+)

```json
{"online": true, "last_heartbeat_at": "2026-12-01T10:00:05Z", "seconds_since_heartbeat": 2.1,
 "engine_version": "5.0.0", "uptime_seconds": 3600, "components": {...}, "counters": {...},
 "last_errors": [], "applied_config_version": 42, "applied_blocklist_versions": {"dns": 7, "proxy": 5},
 "desired": {"config_version": 43, "blocklist_versions": {"dns": 8, "proxy": 5}},
 "drift": [{"field": "config_version", "desired": 43, "actual": 42, "message": "engine has not applied the latest configuration"}]}
```

Drift checks:
- applied config and blocklist versions;
- `system_dns_applied` / `system_proxy_applied` against `/system/settings`;
- the DNS / proxy listeners against their `enabled` flags;
- `kill_switch_active` while `kill_switch_mode = off`, and not active while it is `proxy_only` / `full`;
- every `host_drift` item of the last heartbeat, as `host.<field>` (stored in `engine_status.host_drift`,
  migration 0006).

An engine that has never been seen, or is offline, shows a single `engine` drift item.
