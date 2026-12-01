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
        ver[config_version<br/>monotonic]
        audit[(Audit events)]
        events[(Traffic / DNS / cert events<br/>Step 4c)]
    end
    subgraph engine[Data plane: apps/engine · Node]
        dns[DNS server :53]
        proxy[HTTPS proxy :5309]
        host[Host reconciler<br/>system DNS · proxy · firewall]
    end
    web -- HTTPS + cookie + X-CSRF-Token --> auth
    cli --> cfg
    auth --> cfg
    cfg --> ver
    auth --> audit
    engine -- "poll GET /config/version<br/>then GET /config/snapshot (4c)" --> ver
    engine -- "report events (4c)" --> events
    host -. applies desired state from<br/>/system/settings .-> engine
```

ASCII version:

```
  web / CLI ──(session, CSRF, RBAC)──▶  API  ──▶ sentinel.db  (config + config_version + audit + events)
                                         ▲  │
                     report events (4c)  │  │  GET /config/version  ->  if changed: GET /config/snapshot (4c)
                                         │  ▼
                                       ENGINE  (DNS :53, proxy :5309, reconciles host DNS/proxy/firewall)
```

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

### Semantics the engine must follow (Step 4c)

- **Blocklist entries** block the domain **and every subdomain**: `example.com` blocks `example.com`, `a.example.com` and `a.b.example.com`, but not `badexample.com`. Domains are stored lower-case, in IDN/punycode form (`bücher.example` becomes `xn--bcher-kva.example`), and validated strictly (#36). A leading `*.` is accepted and means the same thing. `applies_to` is `dns`, `proxy` or `both`. Custom entries have `source_id = null`.
- **Tracker keywords** match whole tokens: a domain's labels, further split on `-`. `ads` matches `ads.example.com` and `my-ads.example.com`, never `downloads.example.com` (#42). Rules: `sentinel_api.core.heuristics`.
- **Suspicious TLDs** match the last label exactly (`zip`, `top`, …), stored without the dot.
- **SafeSearch rewrites** match the host exactly (no wildcards). Google domains are seeded explicitly; the full list is <https://www.google.com/supported_domains>.
- **Schedules** list *allowed* windows per weekday (`mon`…`sun`), `HH:MM`–`HH:MM` (end may be `24:00`), in the profile's IANA timezone (default `Asia/Kolkata`). Windows may touch but not overlap. A window that crosses midnight is written as two windows. Outside the windows, `out_of_schedule_action` applies. An empty schedule means always allowed.
- **DNS block response:** `nxdomain`, `null_ip` (0.0.0.0 / ::), or `block_page`, which is the v1 behaviour and the default: answer with the SentinelProxy server IP so browsers get the block page.
- **Upstreams:** only `udp` is accepted now; `doh` and `dot` are reserved in the enum. v1's `loadBalancing` setting is **dropped**. It was dead code (#40); the engine uses priority failover.
- **Proxy safety defaults:** CONNECT is allowed only to ports 80, 443 and 8443. Destinations that resolve to loopback, private or link-local addresses are refused (#25). Logging is `host_only` unless an admin opts into `full_url` (#26).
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
