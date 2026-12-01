# v1 engine API → v2 API migration map

Every route and socket event from [AUDIT.md](AUDIT.md) §2–§3, and where it lives in v2 (`/api/v1/...`, served by `apps/api`). Auth in v2 is a session cookie plus `X-CSRF-Token` on unsafe methods. "Viewer" means any logged-in user; "admin" means role `admin`.

**Summary:** all 55 v1 routes and 2 socket events are accounted for.
- **36** routes map to v2 endpoints that exist now;
- **13** routes and **2** socket events are **planned in 4c**: traffic events, stats and logs need the engine → API event pipeline;
- **6** routes are **dropped**, each with a reason below. So is the never-implemented `/api/audit/log-direct`.

`{p}` stands for each of the two v1 blocklist prefixes, `/api/proxy/blocklist` and `/api/dns/blocklist`. In v2 these become one blocklist with `applies_to = proxy | dns | both`. Each `{p}` row counts twice.

| # | v1 route | v2 | Notes |
|---|---|---|---|
| 1 | GET `{p}` (×2) | GET `/blocklists/entries?applies_to=…&q=…` | paginated (limit ≤ 500); also filter by `source_id` or `custom` |
| 2 | POST `{p}` (×2) | POST `/blocklists/entries` `{domains[], applies_to}` | returns exact `added / duplicates / invalid` counts |
| 3 | DELETE `{p}` (×2) | POST `/blocklists/entries/remove` `{ids[], domains[]}`, DELETE `/blocklists/entries/{id}` | delete-by-substring was removed: search with `q`, then remove the ids |
| 4 | any `{p}/files` (×2) | GET `/blocklists/sources`, GET `/blocklists/stats` | |
| 5 | DELETE `{p}/files/:source` (×2) | DELETE `/blocklists/sources/{id}` | entries cascade |
| 6 | POST `{p}/import` (×2) | POST `/blocklists/sources/{id}/import` (multipart, ≤ 50 MB) | background job; poll GET `/jobs/{id}`; one active job per source |
| 7 | POST `{p}/reload` (×2) | **planned in 4c** | the engine reloads when `config_version` changes |
| 8 | any `/api/dns/stats` | **planned in 4c** | engine-reported counters |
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
| 22 | any `/api/stats` (proxy) | **planned in 4c** | engine-reported counters |
| 23 | any `/api/health` | GET `/health`, GET `/health/ready` (public) | engine health planned in 4c |
| 24 | any `/api/self-audit` | **planned in 4c** | needs traffic events; the audit part is GET `/audit/events` already |
| 25 | POST `/api/login` | POST `/auth/login` | rate-limited; generic error |
| 26 | POST `/api/logout` | POST `/auth/logout` | needs a session + CSRF; no longer triggers the kill switch (#10) |
| 27 | GET `/api/client-info` | **dropped** | exposed the caller's IP and MAC without auth (#21). Device identity belongs to the engine (4c) |
| 28 | POST `/api/session/close` | **dropped** | unauthenticated session destruction and kill-switch trigger (#10). Use POST `/auth/logout`; idle sessions expire server-side |
| 29 | POST `/api/session/heartbeat` | **dropped** | API sessions use server-side idle/absolute timeouts. Network allowlisting of the client IP moves into the engine (4c) |
| 30 | GET `/api/mac-allowlist` | GET `/mac-allowlist` | |
| 31 | POST `/api/mac-allowlist/add` | POST `/mac-allowlist` | |
| 32 | POST `/api/mac-allowlist/remove` | DELETE `/mac-allowlist/{id}` | |
| 33 | GET `/api/users` | GET `/users` | |
| 34 | POST `/api/users` | POST `/users` | role is `admin`/`viewer`; 12+ char passwords |
| 35 | DELETE `/api/users/:username` | DELETE `/users/{id}` | self/last-admin protected (#18) |
| 36 | PUT `/api/users/:username` | PATCH `/users/{id}`, POST `/users/{id}/reset-password`, POST `/auth/change-password` | admin reset no longer needs the target's old password |
| 37 | GET `/api/proxy/logs` | **planned in 4c** | |
| 38 | DELETE `/api/proxy/logs` | **planned in 4c** | retention comes from `/system/settings` |
| 39 | GET `/api/dns/logs` | **planned in 4c** | |
| 40 | DELETE `/api/dns/logs` | **planned in 4c** | |
| 41 | GET `/api/traffic/logs` | **planned in 4c** | |
| 42 | DELETE `/api/traffic/logs` | **planned in 4c** | |
| 43 | GET `/api/audit/logs` | GET `/audit/events?actor=&action=&from=&to=&result=` | admin only; v1 leaked these without a session (#9) |
| 44 | GET `/api/audit/sessions` | GET `/auth/sessions` (mine), GET `/users/{id}/sessions` (admin) | |
| 45 | DELETE `/api/audit/logs` | **dropped** | an audit trail you can delete isn't an audit trail. Time-based retention will be a setting |
| 46 | POST `/api/audit/page-view` | **dropped** | page views are client-claimed and not security events; it was a spoofable crash vector (#28) |
| 47 | GET `/api/cert/logs` | **planned in 4c** | |
| 48 | DELETE `/api/cert/logs` | **planned in 4c** | |
| – | POST `/api/audit/log-direct` (called by the v1 Settings page, never implemented) | **dropped** | didn't exist |

Counting each `{p}` row twice: mapped = 12 + 24 = **36**, planned = 2 + 11 = **13**, dropped = **6** (#13, #27, #28, #29, #45, #46). Total **55**.

## Socket events

| v1 event | v2 | Notes |
|---|---|---|
| `logs` (proxy, broadcast to everyone, no auth, CORS `*`) | **planned in 4c** | engine → API event ingest, then an authenticated stream to viewers (#6) |
| `dns_query` (same) | **planned in 4c** | same pipeline |

## Non-API v1 handlers

| v1 | v2 |
|---|---|
| Static files and SPA fallback from the engine | `apps/web` (served separately; a later step) |
| Forward proxy and CONNECT/MITM | stays in the engine (data plane) |
