# v1 engine API → v2 API migration map

Every route and socket event from [AUDIT.md](AUDIT.md) §2–§3, and where it lives in v2 (`/api/v1/...`, served by `apps/api`). Auth in v2 is a session cookie plus `X-CSRF-Token` on unsafe methods. "Viewer" means any logged-in user; "admin" means role `admin`.

**Summary:** all 55 v1 routes and 2 socket events are accounted for.
- **45** routes map to v2 endpoints (Steps 4a–4c), and both socket events map to the authenticated WebSocket `/ws`;
- **10** routes are **dropped**, each with a reason below. So is the never-implemented `/api/audit/log-direct`.

The engine side of the event pipeline (ingest, heartbeat, config pull) is specified in [engine-contract.md](engine-contract.md).

`{p}` stands for each of the two v1 blocklist prefixes, `/api/proxy/blocklist` and `/api/dns/blocklist`. In v2 these become one blocklist with `applies_to = proxy | dns | both`. Each `{p}` row counts twice.

| # | v1 route | v2 | Notes |
|---|---|---|---|
| 1 | GET `{p}` (×2) | GET `/blocklists/entries?applies_to=…&q=…` | paginated (limit ≤ 500); also filter by `source_id` or `custom` |
| 2 | POST `{p}` (×2) | POST `/blocklists/entries` `{domains[], applies_to}` | returns exact `added / duplicates / invalid` counts |
| 3 | DELETE `{p}` (×2) | POST `/blocklists/entries/remove` `{ids[], domains[]}`, DELETE `/blocklists/entries/{id}` | delete-by-substring was removed: search with `q`, then remove the ids |
| 4 | any `{p}/files` (×2) | GET `/blocklists/sources`, GET `/blocklists/stats` | |
| 5 | DELETE `{p}/files/:source` (×2) | DELETE `/blocklists/sources/{id}` | entries cascade |
| 6 | POST `{p}/import` (×2) | POST `/blocklists/sources/{id}/import` (multipart, ≤ 50 MB) | background job; poll GET `/jobs/{id}`; one active job per source |
| 7 | POST `{p}/reload` (×2) | GET `/engine/config` (ETag), GET `/engine/blocklist/export`, SSE `/engine/stream` | no reload call: the engine pulls when the API pushes `config_changed`/`blocklist_changed`, or after a 30 s poll (engine token) |
| 8 | any `/api/dns/stats` | GET `/stats/overview?range=1h\|24h\|7d\|30d`, GET `/stats/clients/{ip}` | viewer+; computed from ingested events; live counters in GET `/engine/status` |
| 9 | any `/api/dns/toggle` | PATCH `/dns/settings` `{enabled}` | no longer a state-changing GET (#14) |
| 10 | GET `/api/dns/safesearch` | GET `/safesearch` | includes the rewrite table |
| 11 | POST `/api/dns/safesearch` | PATCH `/safesearch` `{enabled}` | the rewrite table is now real (#29); `/safesearch/rewrites` CRUD |
| 12 | GET `/api/dns/config` | GET `/dns/settings`, GET `/dns/upstreams` (or GET `/config/snapshot`) | `loadBalancing` dropped (#40) |
| 13 | any `/api/dns/upstreams` (CSV catalogue) | **dropped** | browsing the 5 000-row public-resolver CSV is replaced by explicit upstream management. The CSV wasn't shipped in the repo, and a curated preset list could come back later as data |
| 14 | POST `/api/dns/upstreams/select` | PATCH `/dns/upstreams/{id}` `{selected}` | |
| 15 | POST `/api/dns/upstreams/add` | POST `/dns/upstreams` | address validated as IPv4/IPv6 (#33) |
| 16 | POST `/api/dns/upstreams/remove` | DELETE `/dns/upstreams/{id}` | |
| 17 | GET `/api/dns/policies` | GET `/policies/profiles`, GET `/policies/assignments` | |
| 18 | POST `/api/dns/policies` | POST/PATCH/DELETE `/policies/profiles[/{id}]` and `/policies/assignments[/{id}]` | validated schedules (#34); per-device `privacy_shield` kept |
| 19 | GET `/api/dns/adaptive/suggestions` | GET `/adaptive/suggestions?status=…`, GET `/adaptive/settings` | |
| 20 | POST `/api/dns/adaptive/accept` | POST `/adaptive/suggestions/{id}/accept` `{applies_to}` | creates a custom blocklist entry |
| 21 | POST `/api/dns/adaptive/dismiss` | POST `/adaptive/suggestions/{id}/dismiss` | ignored list is in the snapshot |
| 22 | any `/api/stats` (proxy) | GET `/stats/overview` (proxy totals, top lists) | viewer+ |
| 23 | any `/api/health` | GET `/health`, GET `/health/ready` (public) | engine health: GET `/engine/status` (viewer+: online, drift) |
| 24 | any `/api/self-audit` | GET `/system/self-audit` | admin; v1 summary plus checks with `id`, `status` (ok/warn/fail), `message`, `fix` |
| 25 | POST `/api/login` | POST `/auth/login` | rate-limited; generic error |
| 26 | POST `/api/logout` | POST `/auth/logout` | needs a session + CSRF; no longer triggers the kill switch (#10) |
| 27 | GET `/api/client-info` | **dropped** | exposed the caller's IP and MAC without auth (#21). Device identity comes from engine events (`client_ip`, `client_mac`) |
| 28 | POST `/api/session/close` | **dropped** | unauthenticated session destruction and kill-switch trigger (#10). Use POST `/auth/logout`; idle sessions expire server-side |
| 29 | POST `/api/session/heartbeat` | **dropped** | API sessions use server-side idle/absolute timeouts. Network allowlisting of the client IP belongs to the engine |
| 30 | GET `/api/mac-allowlist` | GET `/mac-allowlist` | |
| 31 | POST `/api/mac-allowlist/add` | POST `/mac-allowlist` | |
| 32 | POST `/api/mac-allowlist/remove` | DELETE `/mac-allowlist/{id}` | |
| 33 | GET `/api/users` | GET `/users` | |
| 34 | POST `/api/users` | POST `/users` | role is `admin`/`viewer`; 12+ char passwords |
| 35 | DELETE `/api/users/:username` | DELETE `/users/{id}` | self/last-admin protected (#18) |
| 36 | PUT `/api/users/:username` | PATCH `/users/{id}`, POST `/users/{id}/reset-password`, POST `/auth/change-password` | admin reset no longer needs the target's old password |
| 37 | GET `/api/proxy/logs` | GET `/logs/proxy` | viewer+; filters, `(ts,id)` cursor, limit ≤ 500; `path` only with `log_mode=full_url` |
| 38 | DELETE `/api/proxy/logs` | **dropped** | traffic logs are trimmed by retention (`log_retention_days`, `max_log_rows` in `/system/settings`); admins export with GET `/logs/export` |
| 39 | GET `/api/dns/logs` | GET `/logs/dns` | viewer+; filters `from,to,client_ip,domain,action,reason,qtype` |
| 40 | DELETE `/api/dns/logs` | **dropped** | same as #38 |
| 41 | GET `/api/traffic/logs` | GET `/logs/proxy` + GET `/logs/dns`; GET `/logs/engine` for engine warnings/errors | v1 mixed both kinds in one file |
| 42 | DELETE `/api/traffic/logs` | **dropped** | same as #38 |
| 43 | GET `/api/audit/logs` | GET `/audit/events?actor=&action=&from=&to=&result=` | admin only; v1 leaked these without a session (#9) |
| 44 | GET `/api/audit/sessions` | GET `/auth/sessions` (mine), GET `/users/{id}/sessions` (admin) | |
| 45 | DELETE `/api/audit/logs` | **dropped** | an audit trail you can delete isn't an audit trail. Time-based retention will be a setting |
| 46 | POST `/api/audit/page-view` | **dropped** | page views are client-claimed and not security events; it was a spoofable crash vector (#28) |
| 47 | GET `/api/cert/logs` | GET `/logs/certs` | only newly issued certificates (#43) |
| 48 | DELETE `/api/cert/logs` | **dropped** | same as #38 |
| – | POST `/api/audit/log-direct` (called by the v1 Settings page, never implemented) | **dropped** | didn't exist |

Counting each `{p}` row twice: mapped = 14 + 31 = **45**, dropped = **10** (#13, #27, #28, #29, #38, #40, #42, #45, #46, #48). Total **55**.

## Socket events

| v1 event | v2 | Notes |
|---|---|---|
| `logs` (proxy, broadcast to everyone, no auth, CORS `*`) | WS `/ws`, channel `live.proxy` | session cookie + `Origin` in `ALLOWED_ORIGINS` (#6); 500 ms batches of ≤ 200 events (sampled, with a `dropped` count) |
| `dns_query` (same) | WS `/ws`, channel `live.dns` | same. Also `engine.status`, `jobs`, `config`, `adaptive` |

## Non-API v1 handlers

| v1 | v2 |
|---|---|
| Static files and SPA fallback from the engine | the API serves `apps/web/dist` at `/` with an SPA fallback (Step 5a) |
| Forward proxy and CONNECT/MITM | stays in the engine (data plane) |

## New in v2 (no v1 route)

Routes the v2 console needs that have no v1 equivalent (Steps 5a–5b). All are under `/api/v1`.

| Route | Access | Purpose |
|---|---|---|
| GET `/stats/clients?range=` | viewer+ | per-client DNS activity with the device-assignment label (Clients page) |
| GET `/blocklists/check?domain=` | viewer+ | is a domain blocked, and by which entry/source (Blocklists → Check a domain) |
| POST `/adaptive/evaluate` `{domain}` | viewer+ | which heuristic rules match a domain and why (computes only, no change) |
| POST `/dns/upstreams/reorder` `{ids}` | admin | set the failover order in one change (one audit event, one version bump) |
| POST `/dns/upstreams/{id}/test` | admin | one real DNS query to the upstream (dnspython, 2 s timeout, 10 tests/min per admin) |
| GET `/system/ca-certificate?format=json\|pem\|der` | viewer+ | the **public** root CA certificate, fingerprint and validity; `present: false` until generated. The key is never served |
| GET `/system/about` | viewer+ | API, schema and engine versions |
| GET `/audit/events/export?format=csv\|ndjson` | admin | the filtered audit view as a file (max 100,000 events; the export is audited) |

Extended in 5b:
- GET `/logs/export` accepts the same filters as `/logs/dns` and `/logs/proxy` (`client_ip`, `client_mac`, `domain`, `action`, `qtype`/`method`, `reason`);
- GET `/audit/events` adds `target` (`type`, `id` or `type:id`) and prefix actions (`config.*`);
- GET `/users` returns `active_sessions` and `legacy_bcrypt` per user;
- the `config` WebSocket event carries `actor`, `action` and `target_type`.

Changed in 6a:
- `/system/settings` adds `access_mode`, `allowed_client_cidrs` (normalised, max 100) and `fail_mode`. The DNS page edits the access fields; viewers see them read-only.
- `proxy.tls_interception` defaults to `false`. Migration `0005` resets a stored `true` only when no audit event shows an admin choosing it.
- The engine snapshot adds `access.allowed_macs`. MAC allowlist add/delete now bump `config_version`.

Changed in 6b:
- `kill_switch_mode` adds `proxy_only`. Self-audit and drift know all three modes.
- `allowed_client_cidrs` cannot be empty; `access_mode = allowlist` checks the ranges AND a known device.
- `POST /engine/heartbeat` accepts `host_drift` (max 20); `/engine/status` lists it as `host.<field>` drift
  (migration 0006).
- `TRUSTED_PROXIES` defaults to `127.0.0.1,::1`; cookies are Secure when a trusted proxy reports HTTPS;
  the live WebSocket accepts `https://<dashboard_hostname>`.
- Stored proxy paths (`log_mode = full_url`) are redacted again on ingest.
