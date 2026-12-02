# SentinelProxy-Suite — v1 Audit / v2 Feature-Parity Contract

- **Audited commit:** `06626a8` (branch `initial`), audit branch `v2-rebuild`
- **Date:** 2026-12-01
- **Scope:** `server.js`, `src/**`, `src/utils/**`, `frontend/src/**`, `Scripts/**`
- **Rule for v2:** everything below marked as a *feature* must exist in v2 (or be dropped on purpose, with a note). Everything in §9 must be fixed, not ported.

> **v2 status of every issue: §10.** The v1 engine (`apps/engine-legacy`) was deleted at the end of Step 6b; feature parity is in [engine-parity.md](engine-parity.md). Read it at commit `06626a8`.
>
> **Paths in this document are the v1 paths at commit `06626a8`.** Step 2 moved files without changing logic, so line numbers still match apart from small path-fix edits at the top of a few files. Current locations:
>
> | v1 path | Now |
> |---|---|
> | `server.js` | merged into `apps/engine/src/index.js` (entry point) |
> | `src/index.js` | `apps/engine/src/index.js` |
> | `src/config.js`, `src/utils/config-store.js` | `apps/engine/src/config/` |
> | `src/dns_server.js`, `src/utils/dns-manager.js`, `src/utils/adaptive-blocklist.js` | `apps/engine/src/dns/dns-server.js`, `dns-manager.js`, `adaptive-blocklist.js` |
> | `src/proxy_server.js`, `src/utils/proxy-manager.js`, `src/utils/privacy-shield.js` | `apps/engine/src/proxy/proxy-server.js`, `proxy-manager.js`, `privacy-shield.js` |
> | `src/blocklist.js` | `apps/engine/src/blocklist/blocklist.js` |
> | `src/utils/policy-manager.js` | `apps/engine/src/policy/policy-manager.js` |
> | `src/certs.js` | `apps/engine/src/certs/certs.js` |
> | `src/security.js`, `src/setup-admin.js` | `apps/engine/src/security/` |
> | `src/utils/firewall-manager.js`, `network.js`, `health-monitor.js` | `apps/engine/src/system/` |
> | `src/database.js` | `apps/engine/src/storage/database.js` |
> | `src/utils/logger.js` | `apps/engine/src/utils/logger.js` |
> | `frontend/` | `apps/web/` |
> | `public/error.html` | `apps/engine/src/proxy/templates/error.html` |
> | `public/` (build output) | `apps/web/dist/` (gitignored) |
> | `Scripts/register-service.ps1` | `apps/engine/scripts/register-service.ps1` (`Scripts/*.js` deleted; see §8b) |
> | `Information.md`, `images/` | `docs/networking.md`, `docs/screenshots/` |

Auth-level legend used throughout:

| Level | Meaning in v1 |
|---|---|
| **public** | No gate at all. Listed in `publicEndpoints` (`src/index.js:48-56`). |
| **ip** | Caller's IP must be on the in-memory allowlist (`security.isAllowlistedIp`). No session check. The IP comes from `X-Forwarded-For`, so a client can spoof it (see §9). |
| **user** | IP gate plus a valid session (`x-session-id` header or `sessionId` cookie). |
| **admin** | IP gate plus a valid session with `role === 'admin'`. |
| **+RO** | Also refused with 503 when the health monitor is in read-only mode. |

---

## 1. Runtime topology

`server.js` loads only `src/index.js`. That one process starts these listeners:

| Listener | Port | File | Purpose |
|---|---|---|---|
| HTTP server | `0.0.0.0:5309` (hard-coded) | `src/index.js:78,1416` | Forward HTTP proxy, CONNECT/MITM proxy, dashboard + API (picked by Host header), socket.io |
| HTTPS dashboard | `0.0.0.0:${DASHBOARD_HTTPS_PORT}` (443) | `src/index.js:140-159` | Dashboard + API over TLS, using a cert signed by the local CA. socket.io is attached here too. |
| Hidden in-process HTTP server | none (fed sockets) | `src/proxy_server.js:243-248` | Serves the dashboard when a client does `CONNECT server.chakhdi.local:443` through the proxy |
| DNS server (dns2, UDP only) | `0.0.0.0:53` | `src/dns_server.js:541-556` | Filtering and forwarding resolver |

How a request on :5309 is routed (`src/index.js:78-127`):
1. `/socket.io/*` → left to socket.io.
2. Not an absolute-URL request, and the Host is in `DASHBOARD_ALLOWED_HOSTS` (or is a private IP when `ALLOW_PRIVATE_IP_DASHBOARD` is set) → `handleLocalRequest` (IP gate, then API, then SPA).
3. Client IP not allowlisted → AUTH error page.
4. Host on the proxy **or** DNS blocklist → BLOCK error page.
5. Anything else → `proxyServer.handleProxyRequest` (http-proxy).

On startup (win32 only) the server repoints system DNS and the WinINet proxy to itself. SIGINT/SIGTERM reverts both (§5).

---

## 2. HTTP API routes (`src/index.js` → `handleApiRoutes`)

**Count: 55 API routes.** That is 41 distinct routes plus 7 blocklist routes registered under two prefixes (`/api/proxy/blocklist` and `/api/dns/blocklist`). There are also 4 non-API handlers (§2.9).

Unless stated otherwise, the response is JSON. "any" means the handler does not check the HTTP method.

### 2.1 Blocklist (×2 prefixes: `{p}` = `/api/proxy/blocklist` → `proxyBlocklist`, `/api/dns/blocklist` → `dnsBlocklist`)

| # | Method | Path | Auth | Request | Response | Calls | Line |
|---|---|---|---|---|---|---|---|
| 1 | GET | `{p}` | ip | query `page`(1), `limit`(100), `search` | `{domains[], page, limit, total, totalPages, files[]}` | `Blocklist.getBlockedDomains`, `getSources` | 243 |
| 2 | POST | `{p}` | admin +RO | `{domains: string[]}` | `{success:true}` | `Blocklist.saveManualDomain` per domain | 258 |
| 3 | DELETE | `{p}` | admin +RO | `{domains[]}` **or** `{search}` **or** `{domain}` | `{success, removed?}` | `removeDomains` / `removeBySearch` / `removeManualDomain` | 274 |
| 4 | any | `{p}/files` | ip | – | `{files:[{name,type:'file'|'manual',count}]}` | `getSources` | 312 |
| 5 | DELETE | `{p}/files/:source` | admin +RO | path param (URL-decoded) | `{success:true}` (always) | `deleteSource('file:'+name)`, then `deleteSource(name)` | 319 |
| 6 | POST | `{p}/import` | admin +RO | `{filename, content}` (whole file inline in JSON) | `{success:true, added}` | `importFile` (hosts, adblock `\|\|`, dnsmasq, plain) | 336 |
| 7 | POST | `{p}/reload` | admin | – | `{success:true}` | `loadBlocklist` | 352 |

### 2.2 DNS

| # | Method | Path | Auth | Request | Response | Calls | Line |
|---|---|---|---|---|---|---|---|
| 8 | any | `/api/dns/stats` | ip | – | `{totalQueries, blockedQueries, allowedQueries, policyBlocked, nxdomainQueries, startTime, recentQueries[≤100], enabled, blockRate, uptime}` | `dnsServer.getStats` | 365 |
| 9 | any (GET works) | `/api/dns/toggle` | admin | – | `{enabled}` | `startDnsServer`/`stopDnsServer` | 370 |
| 10 | GET | `/api/dns/safesearch` | ip | – | `{safeSearch: bool}` | `dnsServer.getConfig` | 384 |
| 11 | POST | `/api/dns/safesearch` | admin +RO | `{safeSearch: bool}` | `{safeSearch}` | `setSafeSearchGlobal` | 391 |
| 12 | GET | `/api/dns/config` | ip | – | `{enabled, selectedUpstreams[], customUpstreams[], loadBalancing, globalSafeSearch, csvLoaded, csvCount, activeUpstreams[], upstreamHealth{ip:{healthy,latencyMs,lastChecked}}}` | `getConfig` | 465 |
| 13 | any | `/api/dns/upstreams` | ip | query `search`, `country`, `page`(1), `limit`(50) | `{items[{ip,name,org,country,dnssec,reliability,health}], total, page, totalPages, countries[], selected[]}` | `getUpstreams` (reads `data/dns/nameservers-all.csv`) | 470 |
| 14 | POST | `/api/dns/upstreams/select` | admin +RO | `{ip, selected: bool}` | `{success:true}` | `toggleUpstream` | 478 |
| 15 | POST | `/api/dns/upstreams/add` | admin +RO | `{ip}` | `{success:true}` | `addCustomUpstream` | 492 |
| 16 | POST | `/api/dns/upstreams/remove` | admin +RO | `{ip}` | `{success:true}` | `removeCustomUpstream` | 505 |
| 17 | GET | `/api/dns/policies` | admin | – | policy config `{enforcement:{outOfSchedule}, defaults:{kids,guest,work}, assignments[{mac,mode,schedule[{days[],start,end}],privacyShield,settings?}]}` | `policyManager.getPolicies` | 519 |
| 18 | POST | `/api/dns/policies` | admin +RO | full policy config (replaces it) | `{success}` / 500 `{success:false,error}` | `policyManager.setPolicies` | 528 |
| 19 | GET | `/api/dns/adaptive/suggestions` | user | – | `{suggestions[{domain,score,reasons[],firstSeen,lastSeen,occurrences,details}], settings}` | `adaptiveBlocklist` | 548 |
| 20 | POST | `/api/dns/adaptive/accept` | admin +RO | `{domain}` | `{success}` / 400 | `dnsBlocklist.saveManualDomain` + `acceptSuggestion` | 559 |
| 21 | POST | `/api/dns/adaptive/dismiss` | admin +RO | `{domain, reason?}` | `{success}` / 400 | `dismissSuggestion` | 581 |

### 2.3 Proxy / health / self-audit

| # | Method | Path | Auth | Request | Response | Calls | Line |
|---|---|---|---|---|---|---|---|
| 22 | any | `/api/stats` | ip | – | `{totalRequests, blockedRequests, getRequests, connectRequests}` | `proxyServer.getStats` | 405 |
| 23 | any | `/api/health` | ip | – | `{enabled, reason, lastCheckedAt}` (read-only state) | `healthMonitor.getState` | 411 |
| 24 | any | `/api/self-audit` | admin | – | `{window:'24h', blocked:{dns,proxy}, topBlocked:{dns[{domain,count}],proxy[{host,count}]}, auditTimeline[≤20], adaptiveSuggestions[≤10], health}` | raw SQL on traffic_logs and audit_logs, plus adaptive and health | 417 |

### 2.4 Auth, session, client info

| # | Method | Path | Auth | Request | Response | Calls | Line |
|---|---|---|---|---|---|---|---|
| 25 | POST | `/api/login` | public (rate-limited: 100 per 15 min per IP) | `{username, password}` | 200 `{success, user:{username,role}, sessionId}` + `Set-Cookie: sessionId=…; HttpOnly; SameSite=Strict`; 400/401/403(MAC)/429/500 `{success:false,error}` | `db.userFindByUsername`, bcrypt / legacy-plaintext migration, `lookupMacForIp`, `macAllowlistCheck`, `createSession`, `allowlistAdd`, **`disableKillSwitch`** | 603 |
| 26 | POST | `/api/logout` | public | `{sessionId?}` or `x-session-id` header | `{success}` + cookie cleared | `destroySession`, `allowlistRemoveBySessionId`, `allowlistRemoveByIp`, **`enableKillSwitch`** | 727 |
| 27 | GET | `/api/client-info` | public | – | `{success, ip, mac\|'unknown'}` | `getClientIp`, `lookupMacForIp` (`arp -a`) | 753 |
| 28 | POST | `/api/session/close` | public | body `{user?, sessionId?, userAgent?}` or `x-user`/`x-session-id` headers (built for `sendBeacon`) | `{success}` | audit `SESSION_CLOSE`, `destroySession`, allowlist removal, **`enableKillSwitch`** | 873 |
| 29 | POST | `/api/session/heartbeat` | public route, but needs a valid session | – | `{success}` / 401 | `refreshAllowlistEntry` or `allowlistAdd` | 919 |

### 2.5 MAC allowlist (login device binding)

| # | Method | Path | Auth | Request | Response | Calls | Line |
|---|---|---|---|---|---|---|---|
| 30 | GET | `/api/mac-allowlist` | admin (403 when unauthenticated) | – | `{success, macs[{id,username,mac_address,description,added_by,created_at}]}` | `macAllowlistGetAll` | 767 |
| 31 | POST | `/api/mac-allowlist/add` | admin | `{username, macAddress: 'aa:bb:cc:dd:ee:ff', description?}` | `{success, message}` / 400 / 404 | `macAllowlistAdd` | 787 |
| 32 | POST | `/api/mac-allowlist/remove` | admin | `{username, macAddress}` | `{success, message}` | `macAllowlistRemove` | 839 |

### 2.6 Users

| # | Method | Path | Auth | Request | Response | Calls | Line |
|---|---|---|---|---|---|---|---|
| 33 | GET | `/api/users` | admin | – | `[{username, role}]` | `usersAll` | 951 |
| 34 | POST | `/api/users` | admin +RO | `{username, password, role?}`. The username must be `ADMIN_INITIAL_USERNAME`, `Chakhdi`, or end in `@Chakhdi.local`. Password must be 4–128 characters. | `{success}` / 400 | `userCreate` | 962 |
| 35 | DELETE | `/api/users/:username` | admin +RO | path param | `{success:true}` | raw `DELETE FROM users` | 998 |
| 36 | PUT | `/api/users/:username` | admin +RO | `{oldPassword (the target user's), newUsername?, newPassword?, newRole?}` | `{success}` / 400 / 403 / 404 / 500 | `verifyPassword`, dynamic `UPDATE users` | 1011 |

### 2.7 Logs

| # | Method | Path | Auth | Request | Response | Calls | Line |
|---|---|---|---|---|---|---|---|
| 37 | GET | `/api/proxy/logs` | ip | query `page`, `limit`(100), `search`, `method` (ignored) | `{logs[], page, limit, total, totalPages}` | `proxyLogGetAll/Count` | 1089 |
| 38 | DELETE | `/api/proxy/logs` | admin +RO | `{logId}` \| `{startTime,endTime}` \| `{}` = all | `{success}` | `proxyLogDelete*` | 1113 |
| 39 | GET | `/api/dns/logs` | ip | query `page`, `limit`(100), `search`, `status` (ignored) | `{logs[], …}` | `dnsLogGetAll/Count` | 1139 |
| 40 | DELETE | `/api/dns/logs` | admin +RO | same shape as #38 | `{success}` | `dnsLogDelete*` | 1163 |
| 41 | GET | `/api/traffic/logs` | admin | query `page`, `limit`(1000), `search`, `type` (`proxy`\|`dns`\|empty) | `{logs[], page, limit, total, totalPages}` | `trafficLogGetAll/Count` | 1189 |
| 42 | DELETE | `/api/traffic/logs` | admin +RO | `{logId}` \| `{startTime,endTime,logType?}` \| `{logType?}` | `{success}` | `trafficLogDelete*` | 1220 |
| 43 | GET | `/api/audit/logs` | ip (session is optional; a non-admin session is filtered to its own user) | query `page`, `limit`(100), `user`, `action`, `session_id` | `{logs[], page, limit, total, totalPages}` | `auditLogGetAll/Count` | 1246 |
| 44 | GET | `/api/audit/sessions` | ip (returns `[]` without a session) | – | `{sessions[{session_id,user,start_time,end_time,log_count}]}` | `auditLogGetSessions` | 1277 |
| 45 | DELETE | `/api/audit/logs` | admin +RO | `{logId}` \| `{sessionId}` \| `{}` = all | `{success}` | `auditLogDelete*` | 1294 |
| 46 | POST | `/api/audit/page-view` | ip | `{page}` | `{success}` | `logAudit('PAGE_VIEW')` | 941 |
| 47 | GET | `/api/cert/logs` | ip | query `page`, `limit`(50), `search` | `{logs[], total, totalPages, currentPage}` | `certLogGetAll/Count` | 1324 |
| 48 | DELETE | `/api/cert/logs` | admin +RO | `{logId}` \| `{}` = all | `{success}` | `certLogDelete*` | 1340 |

(48 rows: rows 1–7 apply to both blocklist prefixes, giving 55 routes.)

### 2.8 Called by the frontend but not implemented
- `POST /api/audit/log-direct` (`frontend/src/pages/Settings.jsx:189`). No handler exists. The request falls through to the SPA fallback and gets 200 HTML back, so the audit entry is lost without any error.

### 2.9 Non-API handlers
| Handler | Auth | Behaviour | Line |
|---|---|---|---|
| Static files (any path with an extension) | ip (`/assets/*` and `/favicon.ico` are public) | serves from `public/` | `index.js:1366-1401` |
| SPA fallback | ip (`/login` is public); anything else redirects to `/login` | serves `public/index.html` | `index.js:1403-1413` |
| `/socket.io/*` | **none** | live log stream (§3) | `index.js:69,87,129` |
| Forward proxy (absolute-URI) and `CONNECT` | allowlisted IP (taken from the socket address) | §6.2 | `proxy_server.js` |

Implemented but **not used by the v1 frontend**: #7 reload, #8–11 dns stats/toggle/safesearch (Dashboard uses #8), #23 health, #26 is used, #28 session/close, **#29 heartbeat**, #37–40 per-type logs.

---

## 3. socket.io events

Server: `new Server(server, { cors: { origin: '*' } })` (`index.js:129`). It is also attached to the HTTPS dashboard (`index.js:149`) and the hidden CONNECT dashboard server (`proxy_server.js:248`). There is no auth middleware, and the client never emits anything.

**Count: 2 events (both server → client broadcast).**

| Event | Payload | Emitted from | Listened by |
|---|---|---|---|
| `logs` | `Array<{method, url, host, clientIp, user, meta: {category,rule,evidence}\|null, timestamp}>` (always one element). `method` is one of `GET\|POST\|…\|CONNECT\|BLOCK\|AUTH\|SAFESEARCH\|DASHBOARD` | `src/proxy_server.js:68` (`logProxyRequest`, after a successful DB insert) | `frontend/src/components/Dashboard.jsx:43`, `frontend/src/pages/Proxy.jsx:53` |
| `dns_query` | `{timestamp, domain, recordType: 'A'\|'AAAA'\|'PTR'\|'OTHER', status: 'LOCAL'\|'SAFESEARCH'\|'POLICY_SCHEDULE'\|'POLICY_BLOCKED'\|'AUTH_REQUIRED'\|'BLOCKED'\|'ALLOWED'\|'NXDOMAIN', clientIp, user}` | `src/dns_server.js:328,347,374,404,435,463,487,508,529` | `frontend/src/pages/Dns.jsx:53` |

---

## 4. SQLite databases (`src/database.js`)

**Count: 5 database files opened by code, 6 tables.** Two more files and one more table exist on disk but no code uses them.

PRAGMA `foreign_keys` is never turned on, so the declared FK and `ON DELETE CASCADE` are not enforced. No WAL mode, no retention or vacuum.

| DB file | Table | Columns | Indexes | Writers | Readers |
|---|---|---|---|---|---|
| `data/users.db` | `users` | `id PK AI, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL (bcrypt, 12 rounds; legacy plaintext is migrated on login), role TEXT DEFAULT 'user', created_at` | `idx_users_username` | `database.init` (bootstrap admin, deletes legacy `admin`), `userCreate`, `userUpdatePassword`, raw `UPDATE`/`DELETE` in `index.js:1004,1073`, `setup-admin.js` (upsert) | login, `/api/users`, PUT user, mac add |
| `data/users.db` | `mac_allowlist` | `id PK AI, username TEXT NOT NULL, mac_address TEXT NOT NULL (lowercase), description, added_by, created_at, UNIQUE(username,mac_address), FK username→users ON DELETE CASCADE (not enforced)` | `idx_mac_username`, `idx_mac_address` | `macAllowlistAdd/Remove` | login (`macAllowlistCheck`, `GetByUsername`), `/api/mac-allowlist` |
| `data/blocklist.db` | `blocklist` | `id PK AI, domain TEXT NOT NULL, type TEXT NOT NULL ('proxy'\|'dns'), source TEXT DEFAULT 'manual' ('manual'\|'file:<name>'), added_at, UNIQUE(domain,type)` | `idx_blocklist_domain`, `_type`, `_source` | `Blocklist.saveManualDomain`, `importFile` (`blocklistBulkInsert`, 5000-row transactions), `removeDomains`, `removeBySearch`, `deleteSource` | `Blocklist.loadBlocklist` (whole table into an in-memory Set), `getSources`, `removeBySearch` |
| `data/traffic_logs.db` | `traffic_logs` | `id PK AI, timestamp DEFAULT CURRENT_TIMESTAMP, log_type TEXT NOT NULL ('proxy'\|'dns'), method, host, url, domain, record_type, status, client_ip, user` (`user` added by migration) | `idx_traffic_timestamp DESC`, `_type`, `_host`, `_domain`, `_user` | `proxyLogger` (`proxy_server.js:67`), `dnsLogger` (`dns_server.js`, 9 sites) via `utils/logger.js` | `/api/{proxy,dns,traffic}/logs`, `/api/self-audit` |
| `data/audit_logs.db` | `audit_logs` | `id PK AI, timestamp, session_id NOT NULL, user NOT NULL, action NOT NULL, details, ip_address, user_agent` | `idx_audit_timestamp DESC`, `_user`, `_action`, `_session` | `auditLogger` via `logAudit` (`index.js:218`) | `/api/audit/logs`, `/api/audit/sessions`, `/api/self-audit` |
| `data/cert_logs.db` | `cert_logs` | `id PK AI, timestamp, hostname NOT NULL, serial_number NOT NULL, validity_start, validity_end, from_cache BOOLEAN, client_ip` | `idx_cert_timestamp DESC`, `_hostname`, `_serial` | `certs.generateCertificate` (every call, **including cache hits**) | `/api/cert/logs` |

Present on disk but not referenced by any code (legacy):
- `data/audit_logs.db` → table `sessions(session_id PK, user, status, created_at, ended_at, blocked_by, blocked_at)`, index `idx_session_status`.
- `data/hfs_logs.db` → table `hfs_logs(id, timestamp, method, url, client_ip, user_agent, response_time)`, indexes `idx_hfs_timestamp`, `idx_hfs_client_ip`.

Row counts at audit time: traffic_logs 41,959 (16 MB), cert_logs 2,020 (20 MB), audit_logs 124, users 1, mac_allowlist 2, blocklist 1.

Non-SQLite persisted state (JSON/text under `data/`):

| File | Owner | Content |
|---|---|---|
| `data/dns/config.json` | `dns_server.js` | `dnsConfig` (upstreams, loadBalancing, globalSafeSearch, enabled) |
| `data/dns/custom-upstreams.txt` | `dns_server.js` | one IP per line |
| `data/dns/policies.json` | `policy-manager.js` | policy config |
| `data/dns/adaptive-suggestions.json` | `adaptive-blocklist.js` | `{settings, suggestions{}, ignored{}}` |
| `data/dns/nameservers-all.csv` | read-only input | public resolver list (up to 5000 rows, reliability ≥ 0.5) |
| `data/health.json` | `config-store.updateHealthState` | read-only state |
| `data/certs/root/ChakhdiCA.{crt,key}` (fallback `Server.Chakhdi.local.{crt,key}`) | `certs.js` | root CA |

In-memory only (lost on restart): sessions, IP allowlist, rate-limit buckets, generated leaf certs, proxy and DNS counters, upstream health, NXDOMAIN buckets, recent policy blocks.

---

## 5. Configuration (`src/config.js`)

| Key | Source | Default | Notes |
|---|---|---|---|
| `PORT` | hard-coded | `5309` | proxy + dashboard HTTP |
| `HOST` | hard-coded | `0.0.0.0` | |
| `DASHBOARD_HOSTNAME` | hard-coded | `server.chakhdi.local` | |
| `REVERSE_DNS_HOSTNAME` | env | `DNS.Chakhdi.local` | PTR answer for 127.0.0.1 and the LAN IP |
| `DASHBOARD_ALLOWED_HOSTS` | env (CSV), appended | `server.chakhdi.local, localhost, 127.0.0.1` | |
| `ALLOW_PRIVATE_IP_DASHBOARD` | env | `false` (only the string `'true'` enables it) | |
| `DNS_PORT` | hard-coded | `53` | |
| `PATHS.*` | derived | under `<root>/data` and `<root>/public` | several are unused (`USERS_FILE`, `PROXY_LOGS_DIR`, `AUDIT_LOGS_DIR`, `BLOCKLIST_*_MANUAL`, `DNS_LOGS_DIR`, `PRIVACY_SHIELD`) but their directories are still created |
| `CA_PASSPHRASE` | env, **required** | none: `process.exit(1)` if empty or the placeholder | a literal passphrase is hard-coded at line 65 (§9) |
| `SESSION_SECRET` | env | `'change-this-secret'` fallback when unset | exits only on the two known placeholders. **Not used anywhere.** |
| `JWT_SECRET` | env, **required** | none: exits on missing/placeholder | **Not used anywhere.** |
| `ADMIN_INITIAL_USERNAME` | env | `''` | if both this and the password are set, the admin is created at boot |
| `ADMIN_INITIAL_PASSWORD` | env | `''` | |
| `DASHBOARD_HTTPS` | hard-coded | `true` | the env var `DASHBOARD_HTTPS` is **ignored** |
| `DASHBOARD_HTTPS_PORT` | env | `443` | |
| `ALLOWLIST_TTL_MS` | env | `120000` | IP allowlist entry lifetime |
| `HEARTBEAT_INTERVAL_MS` | env | `30000` | **unused** |
| `MAX_LOG_ENTRIES` | hard-coded | `1000` | **unused** |

Other env vars: `SERVICE_MODE` (`index.js:1425`, suppresses opening the browser) and `ADMIN_INITIAL_USERNAME` (also read directly at `security.js:205`).

Hard-coded behaviour constants: session lifetime 24 h absolute (`security.js:11`); login rate limit 100 per 15 min (`security.js:13-14`); bcrypt cost 12; DNS default upstreams `185.228.168.10`, `185.228.169.11` (CleanBrowsing); upstream timeout 3 s; health probe every 30 s; adaptive NXDOMAIN window 10 min, threshold 5; policy-block memory 5 min; health monitor check every 10 s.

---

## 6. OS-level commands and system side effects

**Count: 11 `exec` call sites running 10 distinct commands** (#7 and #9 are the same command). All of them run through `child_process.exec`, which uses a shell. None interpolates request input; the only interpolated values are config constants (§9 explains why this is still fragile).

| # | Command | File:line | Trigger | Effect |
|---|---|---|---|---|
| 1 | `powershell -Command "Get-NetAdapter \| ?Up \| Set-DnsClientServerAddress -ServerAddresses ('127.0.0.1')"` | `src/utils/dns-manager.js:14-15` | server listen (win32), `index.js:1421` | points every active adapter's DNS at 127.0.0.1 (needs admin) |
| 2 | `powershell -Command "… Set-DnsClientServerAddress -ResetServerAddresses"` | `src/utils/dns-manager.js:27-28` | SIGINT/SIGTERM, `index.js:1442` | resets adapters to DHCP DNS, **not to their previous values** |
| 3 | `reg add HKCU\…\Internet Settings /v ProxyEnable /d 1` | `src/utils/proxy-manager.js:14-15` | listen (win32), `index.js:1422` | enables the WinINet proxy |
| 4 | `reg add … /v ProxyServer /d "127.0.0.1:5309"` | `src/utils/proxy-manager.js:18-19` | same | |
| 5 | `reg add … /v ProxyOverride /d "localhost;127.0.0.1;<local>"` | `src/utils/proxy-manager.js:26-27` | same | overwrites the user's existing bypass list |
| 6 | `reg add … /v ProxyEnable /d 0` | `src/utils/proxy-manager.js:42-43` | shutdown, `index.js:1443` | does not restore the previous ProxyServer/ProxyOverride |
| 7 | `netsh advfirewall firewall delete rule name="ChakhdiKillSwitch"` | `src/utils/firewall-manager.js:9` | `enableKillSwitch` (logout, session/close) | |
| 8 | `netsh advfirewall firewall add rule name="ChakhdiKillSwitch" dir=out action=block profile=any` | `src/utils/firewall-manager.js:15` | logout (`index.js:741`), session/close (`index.js:910`) | **blocks all outbound traffic on the host** |
| 9 | `netsh advfirewall firewall delete rule name="ChakhdiKillSwitch"` | `src/utils/firewall-manager.js:23` | `disableKillSwitch` on every successful login (`index.js:700`) | |
| 10 | `arp -a` (win32/darwin) or `ip neigh` | `src/security.js:350-355` | every login, `/api/client-info`, `allowlistAdd` | MAC lookup for the client IP |
| 11 | `start ${dashboardUrl}` | `src/index.js:1433` | listen, interactive win32 only | opens the browser |

Other system side effects:
- Listens on UDP 53 and TCP 443/5309 on all interfaces.
- Writes the CA key and cert under `data/certs/root/`. If decryption fails, **it overwrites an existing CA** (§9).
- Manual setup from the README (not done by code): `netsh … add rule "Chakhdi DNS UDP/TCP 53" dir=in` (`Information.md`).
- `Scripts/register-service.ps1` (admin): `New-Service` or `sc.exe create ChakhdiProxyService binPath="node server.js"` (auto start), `sc.exe delete`, `Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\…\Description`.

---

## 7. Feature list per module

### 7.1 DNS server (`src/dns_server.js`)
- UDP DNS on :53 via `dns2`. No TCP.
- Local authoritative answers: `server.chakhdi.local` / `DASHBOARD_HOSTNAME` A record → 127.0.0.1 for loopback clients, otherwise the server's LAN IP. PTR for `1.0.0.127.in-addr.arpa` and the server's own LAN PTR → `REVERSE_DNS_HOSTNAME`.
- **Captive-portal style auth:** a client whose IP is not allowlisted gets every A query sinkholed to the server IP (status `AUTH_REQUIRED`).
- **SafeSearch (global, with per-policy override):** CNAMEs google/bing/duckduckgo/youtube to their safe endpoints. ⚠ Currently a no-op: `SAFESEARCH_HOSTS = {}` (§9).
- **Policy enforcement** (only for allowlisted clients whose allowlist entry has a MAC with a policy assignment): out-of-schedule block (`enforcement.outOfSchedule === 'block'`), suspicious-TLD block, tracker-substring block. Each block is recorded so the proxy can show the reason.
- **Blocklist:** a match on the DNS blocklist (suffix match) sinkholes A records to the server IP, so the proxy then serves the block page. AAAA gets an empty answer.
- **Forwarding:** each question goes to **all** active upstreams in parallel (one UDP socket each); the first parsed reply wins, with a 3 s timeout.
- Upstream management: preset selection from the CSV catalogue (search, country filter, pagination), custom upstream IPs, health probing (`example.com` A every 30 s, records latency and healthy flag).
- NXDOMAIN detection feeds the adaptive blocklist, and every allowed query's indicators are recorded.
- Stats: totals, blocked, allowed, policyBlocked, nxdomain, block rate, uptime, last 100 queries.
- Per-query logging to `traffic_logs` (`log_type='dns'`) plus the socket `dns_query` event. Suppressed for privacy-shielded clients.
- Start/stop at runtime (`/api/dns/toggle`). `config.enabled` controls autostart.

### 7.2 Proxy (`src/proxy_server.js`, routing in `src/index.js:78-127`)
- Forward HTTP proxy (absolute URI) via `http-proxy`, with `changeOrigin` and `secure:false`.
- **HTTPS full MITM:** on CONNECT it replies `200 Connection Established`, terminates TLS with a per-host leaf cert signed by the local CA, opens its own TLS connection to `host:port`, and pipes the two together. The first chunk of decrypted GET/POST request lines is logged.
- Auth gate: a non-allowlisted client gets the AUTH_REQUIRED error page. For HTTPS this is a MITM'd TLS session returning 403 HTML.
- Blocking: proxy blocklist **or** DNS blocklist (index.js plain-HTTP path and CONNECT path) gets the BLOCKED error page. A recent DNS policy block for the same client IP and host also gets the BLOCKED page with category/rule/evidence.
- **SafeSearch** for plain HTTP only: 302 to forcesafesearch.google / strict.bing / safe.duckduckgo / restrict.youtube.
- **Error page:** `public/error.html`, with error JSON injected as `<meta name="error-data">`. Types: AUTH_REQUIRED, BLOCKED, DNS_ERROR, CONNECTION_REFUSED, TIMEOUT, 502, 404, 500, 503.
- Dashboard over the proxy: a CONNECT to `server.chakhdi.local` is TLS-terminated and fed to the in-process dashboard server.
- Stats: totalRequests, blockedRequests, getRequests, connectRequests.
- Logging to `traffic_logs` (`log_type='proxy'`, with `user` resolved from the IP) plus the socket `logs` event. Suppressed for privacy-shielded clients.

### 7.3 Certificates / MITM CA (`src/certs.js`)
- Loads the root CA from `data/certs/root/ChakhdiCA.{crt,key}` (fallback `Server.Chakhdi.local.*`). Supports an encrypted PKCS#8 key, an encrypted PKCS#1 RSA key, or an unencrypted key, decrypted with `CA_PASSPHRASE`.
- If the CA is missing or can't be decrypted, it generates a new 2048-bit RSA CA (10 years, CN `server.chakhdi.local`) and writes it **unencrypted**.
- Leaf certs: 2048-bit RSA, 1-year validity, SAN = hostname, serial = `Date.now()`. Cached in memory per hostname forever.
- Every issue or cache hit is logged to `cert_logs`.
- The dashboard HTTPS listener uses a leaf cert for `server.chakhdi.local`.

### 7.4 Blocklists (`src/blocklist.js`)
- Two independent instances: `proxy` and `dns`. SQLite-backed, with an in-memory `Set` for lookups.
- Matching: exact or any parent domain (suffix walk).
- Accepted line formats: plain domain, hosts (`0.0.0.0` / `127.0.0.1` / `::1`), Adblock `||domain^`, dnsmasq `server=/domain/`. Comments (`#`, `!`, `[`) are skipped.
- Manual add and remove, bulk remove (list), remove by search substring, file import with source tagging (`file:<name>`), delete by source, per-source counts, reload from DB, paginated search.

### 7.5 Adaptive blocklist (`src/utils/adaptive-blocklist.js`)
- Settings: NXDOMAIN window and threshold, suspicious TLD list (`.zip .mov .top .xyz .link .click .quest .gq .tk`), tracker substrings (`ads track pixel analytics telemetry`).
- Signals: an NXDOMAIN spike (≥ threshold within the window), a suspicious TLD, or a tracker pattern produces a suggestion with a score, reasons, firstSeen/lastSeen, occurrences, and details.
- Accept (adds the domain to the DNS blocklist and drops the suggestion) or dismiss (moves it to `ignored`, which suppresses it permanently).
- Persisted to `data/dns/adaptive-suggestions.json`.

### 7.6 Policy manager (`src/utils/policy-manager.js`)
- Profiles `kids` / `guest` / `work`, each with defaults `{safeSearch, blockTrackers, blockSuspiciousTlds}`.
- Assignments keyed by **client MAC**: `{mac, mode, schedule[{days[0-6], start 'HH:MM', end 'HH:MM'}], privacyShield, settings overrides}`. Schedules can wrap midnight. An empty schedule means always active.
- Enforcement `outOfSchedule: 'block'`.
- Short-lived (5 min) memory of DNS policy blocks per IP+domain, so the proxy can explain them.
- Persisted to `data/dns/policies.json`. Edited in the UI with `prompt()`/`confirm()` dialogs.

### 7.7 Privacy shield (`src/utils/privacy-shield.js`)
- For a client IP whose allowlist entry MAC has an assignment with `privacyShield: true`: skip DNS logs, proxy logs, socket events, and **audit logs** for that client.

### 7.8 Health monitor / safe mode (`src/utils/health-monitor.js`, `config-store.js`)
- Every 10 s it checks that `data/` and `data/dns/` are writable. If not, it enters **read-only safe mode**: mutating APIs return 503 and the DB loggers stop writing. It recovers on its own when the directories are writable again.
- A failed config write should also trip read-only mode (broken, §9). State is mirrored to `data/health.json` and exposed at `/api/health` and in self-audit.
- JSON config writes are atomic (tmp + rename) and keep a `.bak` for rollback.

### 7.9 Kill switch (`src/utils/firewall-manager.js`)
- On logout or session close it adds a Windows Firewall outbound block-all rule `ChakhdiKillSwitch`. On any successful login it removes the rule. It is a single global switch, not per client.

### 7.10 Auth, sessions, MAC allowlist (`src/security.js`, `src/index.js`)
- bcrypt password hashing (cost 12). Legacy plaintext passwords are migrated on first login.
- Login rate limit per IP + endpoint (100 per 15 min).
- Sessions: 256-bit random IDs, in memory, 24 h absolute expiry, `lastActivity` updated on every use, cleaned up hourly. Accepted via the `x-session-id` header or the `sessionId` cookie (HttpOnly, SameSite=Strict, not Secure).
- **IP allowlist (network access control):** login adds `{ip, mac, username, sessionId}` with a 120 s TTL, refreshed by `/api/session/heartbeat`. It gates the proxy, DNS, and the dashboard. Clean-up runs every 30 s. Used for IP→user attribution in logs.
- **MAC allowlist (device binding):** a non-admin user with at least one registered MAC can only log in from those MACs (resolved via ARP). Admins are exempt. A user with no MACs is unrestricted.
- RBAC: `admin` vs anything else. Server-side checks happen per route. The frontend hides admin-only nav items and buttons.
- Username policy: `ADMIN_INITIAL_USERNAME`, the literal `Chakhdi`, or `*@Chakhdi.local`. Password 4–128 characters.
- Bootstrap: an env-driven admin at boot (and it deletes a legacy `admin` user), or the interactive CLI `node src/setup-admin.js` (upsert admin).
- Security headers (CSP, XFO DENY, HSTS, …) only on static/SPA responses, not on API responses.

### 7.11 Audit logging (`src/index.js:218`, `utils/logger.js`)
- Actions: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `ALLOWLIST_ADD`, `LOGOUT`, `SESSION_CLOSE`, `PAGE_VIEW`, `BLOCKLIST_ADD`, `BLOCKLIST_DEL`, `BLOCKLIST_DEL_BULK`, `BLOCKLIST_DEL_SEARCH`, `SOURCE_DELETE`, `FILE_IMPORT`, `BLOCKLIST_RELOAD`, `DNS_TOGGLE`, `DNS_SAFESEARCH_TOGGLE`, `DNS_UPSTREAM_TOGGLE`, `DNS_UPSTREAM_ADD`, `DNS_UPSTREAM_REMOVE`, `DNS_POLICY_UPDATE`, `ADAPTIVE_ACCEPT`, `ADAPTIVE_DISMISS`, `MAC_ALLOWLIST_ADD`, `MAC_ALLOWLIST_REMOVE`, `USER_ADD`, `USER_DELETE`, `USER_EDIT`, `USER_EDIT_FAIL`, `LOG_DELETE`, `AUDIT_LOG_DELETE`, `AUDIT_SESSION_DELETE`, `AUDIT_LOG_DELETE_ALL`, `CERT_LOG_DELETE`, `CERT_LOG_DELETE_ALL`.
- Grouped by session ID in the UI (sessions view, per-session timeline, delete session).
- Self-audit report: blocked counts and top blocked in the last 24 h, audit timeline, adaptive suggestions, health.

### 7.12 Misc
- `src/utils/network.js`: first non-internal IPv4 = server LAN IP (used for sinkholing and PTR).
- `package.json` `build`: `pkg` → `dist/chakhdi-proxy.exe` (node18-win-x64). Its assets include `tools/**`, which does not exist.

---

## 8. Frontend (`frontend/src`, React 19 + react-router 7 + socket.io-client, built into `/public`)

Client-side auth state is `sessionStorage.dashboardAuth === 'true'`, plus `currentUser` and `sessionId`. Every page sends `x-user` and `x-session-id` headers. The cookie is also sent automatically.

| Route / component | APIs used | Socket events | Notes |
|---|---|---|---|
| `App.jsx` | – | – | routes: `/login`, then `AuthGuard` > `Layout(Sidebar, TopBar)` > the pages below. `*` → `/dashboard` |
| `components/AuthGuard.jsx` | – | – | checks only the sessionStorage flag |
| `components/Login.jsx` (`/login`) | `GET /api/client-info`, `POST /api/login` | – | shows IP/MAC. Reads `data.message`, but the server sends `error`, so server error text (e.g. MAC denied) is never shown. Plays a 5 s animated "boot" sequence. |
| `components/Sidebar.jsx` | `POST /api/logout` | – | nav (admin-only items: Threat Detection, Team Members, Settings, Self Audit). "Updates" and "Backup" are mock alerts. |
| `components/TopBar.jsx` | – | – | title map. Dark-mode toggle is cosmetic. |
| `components/Dashboard.jsx` (`/dashboard`) | `GET /api/stats`, `GET /api/dns/stats` (polled every 5 s) | `logs` | **mock fallbacks**: hard-coded `INITIAL_EVENTS`, and stat values fall back to fake numbers like `'1,293'`. Reads `stats.blockedCount`, which the server never sends. |
| `pages/Proxy.jsx` (`/proxy`) | `GET /api/stats`, `POST /api/audit/page-view` | `logs` | live table (last 100) plus details drawer |
| `pages/Dns.jsx` (`/dns`) | `GET /api/dns/stats`, `/config`, `/upstreams`, `/policies` (admin), `/adaptive/suggestions` (admin); `POST /api/dns/upstreams/{select,add,remove}`, `/api/dns/policies`, `/api/dns/adaptive/{accept,dismiss}`, `/api/audit/page-view` | `dns_query` | policy editing uses `prompt()`/`confirm()`. Schedules and per-assignment settings can't be edited in the UI. |
| `pages/Blocklist.jsx` (`/blocklist`) | `GET /api/{proxy,dns}/blocklist`, `/files`; `POST /api/{type}/blocklist`, `/import` (FileReader); `DELETE /api/{type}/blocklist`, `/files/:name` | – | |
| `pages/LogsHistory.jsx` (`/logs-history`, admin) | `GET /api/traffic/logs?limit=3000&type=`, `DELETE /api/traffic/logs`, `POST /api/audit/page-view` | – | filtering and pagination happen client-side over 3000 rows |
| `pages/SelfAudit.jsx` (`/self-audit`, admin) | `GET /api/self-audit`, `POST /api/audit/page-view` | – | |
| `pages/AuditHistory.jsx` (`/audit-history`) | `GET /api/audit/sessions`, `GET /api/audit/logs` (`limit=1000` and per session), `DELETE /api/audit/logs`, `POST /api/audit/page-view` | – | |
| `pages/CertLogs.jsx` (`/cert-logs`) | `GET /api/cert/logs?limit=10000`, `DELETE /api/cert/logs`, `POST /api/audit/page-view` | – | filters on `log.issuer`, a field the API never returns |
| `pages/Users.jsx` (`/users`, admin) | `GET/POST /api/users`, `DELETE/PUT /api/users/:u`, `GET /api/mac-allowlist`, `POST /api/mac-allowlist/{add,remove}`, `POST /api/audit/page-view` | – | |
| `pages/Settings.jsx` (`/settings`, admin) | `POST /api/audit/log-direct` (**does not exist**) | – | **Entirely mock**: about 300 generated fake "firewall" parameters saved only to `localStorage`. Nothing reaches the backend. |
| `public/error.html` | – | – | block/error page template (reads `<meta name="error-data">`) |

The frontend **never calls `/api/session/heartbeat`**, so a logged-in client's IP allowlist entry expires 120 s after login (§9).

---

## 8b. `Scripts/` vs `src/`

`Scripts/` contains `index.js`, `dns_server.js`, `register-service.ps1`, and `ReadMe.md` ("Here is the All Backend Scripts"). It is an **older snapshot of `src/index.js` and `src/dns_server.js`**, from before the React SPA migration, plus a service installer that exists nowhere else. Nothing `require`s it. Its `require('./…')` paths (`./config`, `./utils/...`) would not resolve from `Scripts/`, so it cannot run as-is.

Differences that matter (Scripts → src):

| Area | `Scripts/` (older) | `src/` (current) |
|---|---|---|
| DNS SafeSearch | `SAFESEARCH_HOSTS` populated (forcesafesearch.google.com, strict.bing.com, safe.duckduckgo.com, restrict.youtube.com) | **emptied** (`{}`), so DNS SafeSearch silently does nothing. This is a regression. |
| DNS forwarding | `selectUpstream()` (smart = lowest latency healthy, else random), one socket per query | fans out to **all** upstreams in parallel. `selectUpstream` is dead code and `loadBalancing` has no effect. |
| DNS auth | localhost and the server's own IP are always treated as allowlisted | only the IP allowlist (the server host itself gets sinkholed until someone logs in from it) |
| Proxy block page | separates DNS-only blocks (`DNS_BLOCKED`, "DNS Blocklist") from proxy blocks | merged into one BLOCKED page with a `rule` string |
| Dashboard serving | multi-page HTML (`proxy.html`, `users.html`, …) with **server-side admin-page RBAC redirect** for `/users`, `/logs-history`, `/self-audit` | React SPA fallback. The page RBAC check is client-side only (APIs are still enforced server-side). |
| Username error text | "Username must be more than 5 characters" | "Invalid username format (3-50 alphanumeric characters)" (neither matches the actual rule) |
| Everything else | identical apart from whitespace | |

`Scripts/register-service.ps1` is the only service installer. It registers `node server.js` directly as a Windows service. Node does not speak the SCM protocol, so without a wrapper (nssm/WinSW/node-windows) the service fails to start (error 1053).

**Verdict:** `Scripts/` is a stale duplicate. Don't port it. Carry these into v2 on purpose: the working SafeSearch host map, smart upstream selection, the DNS-vs-proxy block distinction, localhost DNS exemption, and a *working* service installer.

---

## 9. Bugs & Security Issues

Severity: **C** = critical, **H** = high, **M** = medium, **L** = low.

### 9.1 Secrets and supply
1. **C — The CA private key is committed unencrypted to a PUBLIC GitHub repo.** `data/certs/root/ChakhdiCA.key` starts with `-----BEGIN RSA PRIVATE KEY-----` and has no `ENCRYPTED` header. It was committed in `8f84ebc`. Any machine that trusts this CA can be fully MITM'd by anyone who has the repo. Untracking (this commit) does **not** remove it from history. **Rotate the CA and remove it from every trust store.** Purge history with `git filter-repo` and force-push.
2. **C — `.env` is committed** (commits `75138bc`, `8f84ebc`) to the public repo, although `.gitignore` lists it. Rotate `CA_PASSPHRASE`, `SESSION_SECRET`, `JWT_SECRET`.
3. **H — `data/users.db` is committed**, including the admin's bcrypt hash and username. With a 4-character minimum password policy, offline cracking is realistic. Rotate the admin password. Runtime traffic, audit, and cert logs (client IPs, visited URLs) are also public.
4. **H — A literal CA passphrase is hard-coded** in `src/config.js:65` as the "default compatibility" value. Treat it as compromised.
5. **L — `SESSION_SECRET` and `JWT_SECRET` are required but never used.** `SESSION_SECRET` silently falls back to `'change-this-secret'` (`config.js:80`). `DASHBOARD_HTTPS` env is ignored (`config.js:92`).

### 9.2 Authentication and authorization
6. **C — Unauthenticated socket.io with `cors: { origin: '*' }`** (`src/index.js:129`; `/socket.io` bypasses all gates at `index.js:69,87`). Anyone who can reach :5309/:443 gets every user's live URLs and DNS queries, and so can any web page a LAN user visits, cross-origin.
7. **C — IP allowlist trusts `X-Forwarded-For` / `X-Real-IP`** (`src/security.js:267-270`, used by the dashboard gate `index.js:45,58` and login `index.js:604`). A client can claim an allowlisted IP and reach every "ip"-level API (logs, stats, DNS config, cert logs, audit logs) with no session. It also defeats the login rate limit (a new XFF per attempt) and poisons `ip_address` in audit logs (`index.js:221`). The proxy and DNS paths use the real socket address, which is inconsistent.
8. **H — Many read APIs need only the IP allowlist, not a session or role:** `/api/proxy/logs`, `/api/dns/logs`, `/api/cert/logs`, `/api/stats`, `/api/dns/*` GETs, `/api/health`, `{p}` blocklist GETs (`index.js:1089,1139,1324,405,365,465,470,243,312`). This is inconsistent with `/api/traffic/logs`, which is admin-only (`index.js:1201`).
9. **H — `/api/audit/logs` leaks all audit logs without a session.** The user filter is only applied when `session && role !== 'admin'` (`index.js:1258`), so a request with no session gets everything.
10. **H — `/api/session/close` and `/api/logout` are public** (`index.js:48-56,727,873`). Anyone can destroy any session whose ID they know, drop allowlist entries, and **trigger the global kill switch** (`index.js:741,910`), which is an unauthenticated network-wide DoS of the host.
11. **H — Kill switch blocks *all* outbound traffic on the host** (`firewall-manager.js:15`: `dir=out action=block profile=any`, no program/port scope). That includes the proxy's own upstream connections and DNS forwarding, so one user logging out cuts every other logged-in user off. Any login re-opens it for everyone (`index.js:700`). It is a single global switch with race-prone semantics.
12. **H — Audit identity comes from client headers.** `logAudit` uses `x-user` and `x-session-id` from the request (`index.js:219-220`), and `/api/session/close` takes `user` from the body (`index.js:884`). Audit entries can be forged or attributed to other users.
13. **H — Allowlist expires 120 s after login because the SPA never calls `/api/session/heartbeat`.** There is no call to `/api/session/heartbeat` in `frontend/src` or the built `public/assets`. Users lose proxy/DNS access and the dashboard redirects to /login (functional regression).
14. **M — No CSRF protection, and state changes over GET.** `/api/dns/toggle` acts on any method including GET (`index.js:370`). The cookie is `SameSite=Strict`, but the dashboard is also reachable as `http://` and by IP, so the cookie posture is weak. The cookie has no `Secure` flag (`index.js:711`).
15. **M — Naive cookie parsing** `cookie.split('sessionId=')[1]` (`index.js:197`, `security.js:439`) also matches `xsessionId=`, `mysessionId=`, and so on.
16. **M — Weak password policy** (min 4 chars, `security.js:225`). Rate limit is 100 attempts per 15 min (`security.js:14`). No lockout, no idle timeout, sessions last 24 h absolute and live only in memory (`security.js:11,18`).
17. **M — Hidden username backdoor or exception:** the literal `'Chakhdi'` is always a valid username (`security.js:205`). `role` on create/update is any string up to 20 chars (`index.js:971,1055`).
18. **M — User management integrity:** an admin can delete itself or the last admin (`index.js:1003`). Delete and rename don't invalidate sessions or allowlist entries and don't update `mac_allowlist` (FK not enforced: no `PRAGMA foreign_keys`, `database.js:71`). PUT requires the *target user's* old password even for admins (`index.js:1030`), so an admin can't reset a forgotten password through the API.
19. **M — MAC device binding is advisory.** It is skipped for admins, skipped whenever ARP has no entry (`index.js:668-669`; always the case for clients behind a router or on a different L2 segment), and MACs are spoofable. Privacy shield and policies are keyed on the same ARP-derived MAC.
20. **M — Client-side-only page RBAC.** The SPA hides admin pages through sessionStorage flags (`AuthGuard.jsx:5`, `Sidebar.jsx:157`). Scripts/ had server-side redirects. APIs still enforce roles, so this is a defence-in-depth loss.
21. **L — `/api/client-info` (public) reveals the client's IP and MAC**, and on each call runs `arp -a` with no rate limit (`index.js:753-764`).

### 9.3 TLS / MITM
22. **H — TLS verification disabled for upstream HTTPS on the HTTP proxy path:** `httpProxy.createProxyServer({ secure: false })` and `proxy.web(..., { secure: false })` (`proxy_server.js:48,226`). (The CONNECT/MITM path uses `tls.connect` with default verification, `proxy_server.js:392`.)
23. **H — CA silently regenerated and overwritten.** If decrypting the existing CA key fails (for example a wrong `CA_PASSPHRASE`), `initCA` writes a brand-new CA over the existing files, **unencrypted** (`certs.js:59-106`, `119-160`). Every client's trust breaks, and the new key sits on disk in plaintext.
24. **M — Synchronous 2048-bit RSA keygen on the event loop** for every new hostname (`certs.js:185`). That stalls DNS, proxy, and API for 100 ms–1 s+ each time. The cert cache is unbounded and never expires (`certs.js:8,213`). Serial numbers are `Date.now()` (`certs.js:188`), not random or unique. The CA serial is `'01'`.
25. **M — Open CONNECT to any host and port**, including `127.0.0.1` and LAN (`proxy_server.js:259-263`). Any allowlisted client can reach internal services, including the dashboard by IP. The MITM path also MITMs non-HTTP TLS (e.g. IMAPS) and breaks pinning.
26. **M — Sensitive data logged:** full URLs with query strings (tokens) from decrypted HTTPS request lines (`proxy_server.js:406-411`) and plain HTTP (`index.js:125`) are stored forever.
27. **L — SafeSearch at the proxy only applies to `http:`** (`proxy_server.js:209`). HTTPS (CONNECT) is never redirected, and DNS SafeSearch is broken (#29), so SafeSearch is effectively off.

### 9.4 Input validation and crash bugs
28. **H — Unhandled `JSON.parse` inside `req.on('end')` callbacks crashes the process** (an uncaught exception in an event handler, outside any try/catch). Affected: `index.js:265,281,343,485,499,512,943,1301,1347`. `/api/audit/page-view` (`index.js:943`) needs only the IP gate, which is spoofable (#7), so a single malformed POST kills the server. Also, `POST {p}` with `domains` not an array throws at `index.js:266`, and `import` with no `filename` or `content` throws at `index.js:344-345`.
29. **H — DNS SafeSearch is a no-op:** `SAFESEARCH_HOSTS = {}` (`dns_server.js:41`), so `getSafeSearchTarget` always returns `undefined`. This regressed from `Scripts/dns_server.js:41-46`. The UI still reports SafeSearch as "enabled".
30. **H — Circular require breaks the read-only failsafe.** `health-monitor.js:3` → `config-store.js:4` → `health-monitor` (still a partial `{}`), so in `config-store.js:48`, `healthMonitor.setReadOnly` is undefined. *Verified:* a failed write throws `TypeError: healthMonitor.setReadOnly is not a function` instead of returning `{ok:false}`. Inside the DNS handler (`adaptive-blocklist.js:64` → `recordSuggestion`) this becomes an unhandled promise rejection, which crashes Node ≥ 15.
31. **M — No request body size limit** (`index.js:202-216`, plus every `body += c`). The blocklist import sends whole files as one JSON string. Memory DoS.
32. **M — No upper bound on `limit`** on paginated endpoints (`index.js:248,1094,1144,1195,1252,1327`, `dns_server.js:600`). The frontend itself requests `limit=10000` (CertLogs) and `limit=3000` (LogsHistory).
33. **M — `/api/dns/upstreams/add` doesn't validate `ip`** (`index.js:499`, `dns_server.js:621-626`). Arbitrary strings (including newlines) are appended to `custom-upstreams.txt` and used immediately as UDP targets. Only the frontend validates.
34. **M — Policy config is saved without schema validation** (`policy-manager.js:94-105`, `index.js:534-535`). A malformed MAC, mode, or schedule is persisted as-is. Posting `"enforcement": null` makes `dns_server.js:381` throw on every DNS query from a client with a policy.
35. **M — Static file serving has no containment check:** `path.join(PATHS.PUBLIC, pathName)` (`index.js:1373`). It relies only on WHATWG URL normalisation, with no `startsWith(PUBLIC)` guard. Security headers are not applied to API responses.
36. **L — Blocklist accepts any string with a dot** (`blocklist.js:33`). Deleting the `manual` source wipes every manual entry. `removeDomains` reports `chunk.length` rather than the rows actually deleted (`blocklist.js:135`). `/files/:name` DELETE always returns success (`index.js:332`).
37. **L — `exec` with a shell is used everywhere** (§6). There is no injection path today (only constants are interpolated: `firewall-manager.js:9-23`, `proxy-manager.js:18`, `index.js:1433`). It is still fragile, and `start ${url}` would break or inject if `DASHBOARD_HOSTNAME` ever became configurable. Use `execFile` / `spawn` with argument arrays.

### 9.5 DNS correctness
38. **M — Upstream responses aren't validated:** the transaction ID and source address aren't checked, so any packet arriving on the ephemeral socket is accepted (`dns_server.js:192-206`). That makes off-path spoofing or poisoning easier. Each query opens one UDP socket per upstream (fan-out), which wastes resources.
39. **M — Upstream rcode and authority sections are dropped.** NXDOMAIN or SERVFAIL are returned as NOERROR with an empty answer, and errors are swallowed (`dns_server.js:516-523`). Only UDP is served, with no TCP fallback, so large responses (DNSSEC, TXT) fail.
40. **L — `dnsConfig.enabled` is not persisted on toggle** (`dns_server.js:546,562` with no `saveDnsConfig`). The DNS server always binds `0.0.0.0` and ignores `HOST`. `selectUpstream` and `loadBalancing` are dead code (`dns_server.js:107`).
41. **L — Proxy policy blocks only work if DNS blocked first.** The proxy enforces policy only when DNS recorded a block for the same IP and host within 5 min (`proxy_server.js:196`, `policy-manager.js:121-130`). Clients using another resolver or DoH bypass policies at the proxy entirely.
42. **L — Tracker heuristic is a raw substring match** (`adaptive-blocklist.js:29`): `ads` matches `downloads.*` and `uploads.*`, `track` matches `soundtrack`, and so on. This produces false policy blocks for "kids"/"guest" profiles and floods suggestions.

### 9.6 Concurrency, races, resource growth
43. **M — Unbounded log growth:** `traffic_logs` (one row per proxied request **and** DNS query) and `cert_logs` (a row on **every** cert cache hit, `certs.js:180`) have no retention, rotation, or vacuum. They are already 16 MB and 20 MB. `MAX_LOG_ENTRIES` is unused.
44. **M — Synchronous file I/O on the DNS hot path:** every allowed query with a tracker or TLD hit calls `writeJsonWithRollback` (`copyFileSync` + `writeFileSync` + `renameSync`, `adaptive-blocklist.js:64`). `suggestions` and `ignored` grow without bound, and so does `nxdomainBuckets` (`adaptive-blocklist.js:16`).
45. **M — Unbounded in-memory maps:** `recentPolicyBlocks` (only evicted on read, `policy-manager.js:29`), `certCache`, `upstreamHealth`, the session map (hourly clean-up only).
46. **M — Blocklist import race:** two concurrent imports share one connection and both run `BEGIN IMMEDIATE` (`database.js:256`). The second gets "cannot start a transaction within a transaction", and the in-memory Set can diverge from the DB. Manual add checks the in-memory Set before the DB insert (`blocklist.js:89`), which is a TOCTOU race.
47. **L — Config writes are not serialised:** concurrent `writeJsonWithRollback` calls to the same file share fixed `.tmp`/`.bak` paths (`config-store.js:24-25`).
48. **L — Shutdown restore is partial:** DNS is reset to DHCP, not to the prior static servers, and the proxy override list is not restored (§6). A crash (#28, #30) leaves the host pointed at a dead proxy and DNS until manual repair.

### 9.7 Frontend correctness
49. **M — Fabricated UI data:** the Dashboard shows hard-coded events and fake numbers when the real ones are zero (`Dashboard.jsx:6-11`, value fallbacks such as `'1,293'`). The Settings page is entirely fake (`Settings.jsx`). Sidebar "Updates" and "Backup" are mock alerts. An admin can't tell real from fake.
50. **L — Mismatched field names:** `Login.jsx` shows `data.message` but the server sends `error`. `Dashboard.jsx` reads `blockedCount` but the server sends `blockedRequests`. `CertLogs.jsx` filters on `issuer`, which is never returned. Settings posts to the nonexistent `/api/audit/log-direct`.

### 9.8 Build / ops
51. **L — Packaging config is stale:** `package.json` `pkg` targets node18 (end of life) and includes a nonexistent `tools/**`. `register-service.ps1` registers plain `node.exe` as a service, which fails to start without an SCM wrapper. Two orphan DBs and one orphan table (§4). `Scripts/` is dead duplicate code.

---

## 10. v2 status of the 51 issues (after Step 6b)

**fixed in v2** = the v2 code no longer has the problem (where: file or step) · **dropped** = the feature
that had the problem no longer exists · **open** = still true in v2 (why).
Totals: **47 fixed, 3 dropped, 1 open** (#19).

| # | Sev | Issue | Status | Where / why |
|---|---|---|---|---|
| 1 | C | CA private key committed unencrypted | fixed in v2 | not in git history any more; v2 CA key is encrypted PKCS#8, created only by `ca-generate`, `data/` gitignored. Removing the old v1 CA from clients' trust stores is a manual step (docs/certificates.md) |
| 2 | C | `.env` committed | fixed in v2 | not in history; `pnpm secrets:generate` creates fresh secrets; `.env` gitignored |
| 3 | H | `data/users.db` committed | fixed in v2 | not in history; v2 DB under `data/` (gitignored); legacy import rehashes/forces resets |
| 4 | H | hard-coded CA passphrase | fixed in v2 | `CA_PASSPHRASE` required (≥ 16), no default (Steps 2/6a) |
| 5 | L | unused/defaulted secrets | fixed in v2 | `SESSION_SECRET` required and used (CSRF/HMAC); weak values refused at startup |
| 6 | C | unauthenticated socket.io, CORS `*` | fixed in v2 | `/api/v1/ws`: origin allowlist + session cookie (`api/v1/ws.py`) |
| 7 | C | X-Forwarded-For trusted from anyone | fixed in v2 | only from `TRUSTED_PROXIES` (`core/net.py`); proxy/DNS use the socket address |
| 8 | H | read APIs behind IP allowlist only | fixed in v2 | every route needs a session; roles server-side |
| 9 | H | audit logs without session | fixed in v2 | `/audit/events` admin/viewer rules (Step 3) |
| 10 | H | public logout/session close → global kill switch | fixed in v2 | logout needs session + CSRF; kill switch is a host setting, not tied to logins |
| 11 | H | kill switch blocks all outbound incl. the engine | fixed in v2 | Step 6b `system/killswitch.ts`: engine, LAN, loopback always allowed; `proxy_only` mode |
| 12 | H | audit identity from client headers | fixed in v2 | actor from the session, IP from `client_ip()` |
| 13 | H | allowlist expired after 120 s (no heartbeat) | dropped | login-based IP allowlisting replaced by `access_mode` (Step 6a/6b) |
| 14 | M | no CSRF, state change over GET | fixed in v2 | double-submit CSRF bound to the session; no state-changing GETs |
| 15 | M | naive cookie parsing | fixed in v2 | framework cookie parsing |
| 16 | M | weak password policy, no lockout/idle timeout | fixed in v2 | 12+ chars, per-user/IP failure limits, idle + absolute expiry |
| 17 | M | hidden `Chakhdi` username, free-form roles | fixed in v2 | no special usernames; roles `admin`/`viewer` |
| 18 | M | user management integrity | fixed in v2 | self/last-admin protected, sessions revoked, FK enforced |
| 19 | M | MAC device binding is advisory | **open** | inherent: MACs come from the ARP table (same L2 segment only) and can be spoofed. v2 documents it; `allowlist` access mode now also requires an allowed address range |
| 20 | M | client-side-only page RBAC | fixed in v2 | every API enforces roles; the console hides/locks admin UI |
| 21 | L | public `/api/client-info` (IP+MAC, unthrottled arp) | dropped | route removed; ARP cached/throttled in the engine |
| 22 | H | upstream TLS not verified (`secure:false`) | fixed in v2 | Step 6b `proxy/mitm.ts`: OS trust store, error page on failure |
| 23 | H | CA regenerated unencrypted on failure | fixed in v2 | Step 6a `certs/ca.ts`: never generated implicitly |
| 24 | M | sync keygen, unbounded cache, `Date.now()` serials | fixed in v2 | Step 6a `certs/leaf.ts`: async, LRU, random serials |
| 25 | M | open CONNECT to any host/port | fixed in v2 | Step 6b `proxy/guards.ts`: allowed ports, private destinations refused, resolve once |
| 26 | M | full URLs with tokens logged | fixed in v2 | `log_mode` host_only default; full_url redacted in engine (`proxy/redact.ts`) and API (`core/redact.py`) |
| 27 | L | SafeSearch only for plain HTTP | fixed in v2 | Step 6b `proxy/safesearch.ts` (plain + intercepted HTTPS) + DNS rewrites |
| 28 | H | `JSON.parse` crashes the process | fixed in v2 | pydantic validation (API); engine handlers guarded |
| 29 | H | DNS SafeSearch no-op | fixed in v2 | rewrite table in the API, applied by `policy/decide.ts` |
| 30 | H | circular require breaks the read-only failsafe | dropped | health monitor / safe mode removed (DB transactions, engine spool) |
| 31 | M | no body size limit | fixed in v2 | `MAX_BODY_BYTES`; uploads streamed with limits |
| 32 | M | unbounded `limit` | fixed in v2 | limit ≤ 500, cursor pagination |
| 33 | M | upstream IP not validated | fixed in v2 | `IPAddressStr` validation |
| 34 | M | policy saved without validation | fixed in v2 | pydantic profiles/assignments/schedules |
| 35 | M | static files without containment, no headers on API | fixed in v2 | `web.py` static mount + `SecurityMiddleware` on every response |
| 36 | L | blocklist accepts any string, wrong counts | fixed in v2 | `normalize_domain`, exact added/duplicate/invalid counts |
| 37 | L | `exec` with a shell | fixed in v2 | `execFile` argument arrays (ARP 6a, host driver 6b) |
| 38 | M | upstream replies not validated | fixed in v2 | Step 6a `dns/resolver.ts` |
| 39 | M | rcode/authority dropped, UDP only | fixed in v2 | Step 6a, UDP + TCP |
| 40 | L | DNS toggle not persisted, dead code | fixed in v2 | `dns.settings.enabled` in the DB; load balancing removed |
| 41 | L | proxy policy only after a DNS block | fixed in v2 | Step 6b: the proxy runs `decide()` on the request host |
| 42 | L | tracker substring matching | fixed in v2 | token matching, shared rule vectors |
| 43 | M | unbounded log growth, cert log on every hit | fixed in v2 | retention + max rows; `cert_issued` only for issuances |
| 44 | M | sync file I/O on the DNS hot path | fixed in v2 | engine hot path is in-memory; analysis in the API |
| 45 | M | unbounded in-memory maps | fixed in v2 | bounded LRU caches/queues everywhere |
| 46 | M | blocklist import race | fixed in v2 | one active job per source, DB transactions |
| 47 | L | config writes not serialised | fixed in v2 | settings in the DB (transactions); engine cache/journal atomic + serialised |
| 48 | L | partial shutdown restore, crash leaves the host broken | fixed in v2 | Step 6b journal + exact restore, supervisor, `restore --emergency`, emergency script |
| 49 | M | fabricated UI data | fixed in v2 | v2 console shows only API data |
| 50 | L | mismatched field names | fixed in v2 | generated OpenAPI types (`check:api`) |
| 51 | L | stale packaging, service script that cannot start | fixed in v2 | `pkg` dropped; scheduled task running `supervise`; `Scripts/` and `apps/engine-legacy` deleted |
