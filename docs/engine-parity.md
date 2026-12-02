# v1 engine → v2 parity checklist

The v1 engine (`apps/engine-legacy`, one Node process with the proxy, DNS, dashboard, API and
SQLite) was compared feature by feature with [AUDIT.md](AUDIT.md) §1 (topology), §6 (system side
effects) and §7 (features per module). Every row is either in v2 (file + test) or dropped with a
reason. Nothing is missing, so `apps/engine-legacy` and `scripts/check-requires.js` were deleted at
the end of Step 6b. v1 HTTP routes are mapped one by one in [api-migration.md](api-migration.md).

Paths: `E` = `apps/engine/src`, `ET` = `apps/engine/test`, `A` = `apps/api/src/sentinel_api`,
`AT` = `apps/api/tests`.

## §1 Runtime topology

| v1 | v2 | Test |
|---|---|---|
| HTTP :5309 = proxy + dashboard + API + socket.io, routed by Host | proxy `E/proxy/server.ts` (port from `proxy.port`, 5954); API + console in `apps/api` (127.0.0.1:5953); live feed = `/api/v1/ws` | `ET/proxy.test.ts`, `AT/test_ws.py` | <!-- check-ports: allow (v1 history) -->
| HTTPS dashboard :443 with a local-CA cert | gateway `E/gateway/gateway.ts` (5955/5956, + 443/80 with `use_standard_ports`; dev 5961/5962), reverse proxy to the API | `ET/gateway.test.ts`, `ET/gateway-real-api.test.ts`, e2e check 8 |
| hidden in-process server for `CONNECT server.chakhdi.local:443` | the proxy routes the dashboard hostname to the gateway on 127.0.0.1 | `ET/proxy.test.ts` "dashboard through the proxy" |
| DNS (dns2, UDP only) :53 | `E/dns/server.ts` UDP + TCP, `DNS_HOST`/port honoured | `ET/dns.test.ts` |
| system DNS + WinINET proxy on start, revert on SIGINT/SIGTERM | host reconciler `E/system/reconciler.ts`, exact journal restore | `ET/system.test.ts` |

## §6 OS commands and side effects

| # | v1 command | v2 | Test |
|---|---|---|---|
| 1 | `Set-DnsClientServerAddress 127.0.0.1` on every Up adapter (shell) | `netsh interface ipv4/ipv6 set dnsservers` with argument arrays, active physical Ethernet/Wi-Fi only, only after a port-53 self-test; IPv6 DNS cleared | `system.test.ts` argv + reconciler |
| 2 | reset adapters to DHCP on exit (not the previous values, #48) | journal restore of the exact previous static list or DHCP | `system.test.ts` "journal + restore exactness" |
| 3–5 | `reg add` ProxyEnable/ProxyServer/ProxyOverride (bypass list overwritten) | WinINET via `reg add/delete` argv; previous values journaled and restored; plus WinHTTP (`netsh winhttp`) | `system.test.ts` |
| 6 | `ProxyEnable 0` on exit | journal restore (all four values) | `system.test.ts` |
| 7–9 | `ChakhdiKillSwitch` block-all rule (#11) | kill switch `off / proxy_only / full`: default outbound Block + `SentinelProxy-KS-*` allow rules (engine, LAN, loopback); restore also removes `Chakhdi*` rules | `system.test.ts` kill switch + emergency |
| 10 | `arp -a` via shell | `E/devices/arp.ts` `execFile`, cached and throttled | `ET/units.test.ts` |
| 11 | `start <dashboardUrl>` | **dropped**: a service must not open browsers; the URL is logged | — |
| — | listens on 0.0.0.0 53/443/5309 | `DNS_HOST`, `PROXY_HOST`, `GATEWAY_HOST`; ports from `shared/ports.json` (53 / 5954 / 5955) | `ET/engine.test.ts` | <!-- check-ports: allow (v1 history) -->
| — | overwrote an undecryptable CA with a new **unencrypted** one (#23) | `E/certs/ca.ts` never generates implicitly; `sentinel-engine ca-generate` (encrypted key) | `ET/certs.test.ts`, `engine.test.ts` "missing CA" |
| — | `register-service.ps1` (`sc.exe create` for node.exe, #51) | `apps/engine/scripts/register-service.ps1`: scheduled task at startup as SYSTEM running `supervise` | parse-checked only (not run) |
| — | manual "Chakhdi DNS 53" inbound rules | not created by v2; removed by `restore` / emergency reset | `system.test.ts` |

## §7 Features per module

### 7.1 DNS server

| v1 feature | v2 | Test |
|---|---|---|
| UDP DNS | UDP + TCP, TC → TCP retry | `dns.test.ts` |
| dashboard hostname A → 127.0.0.1 for loopback, LAN IP otherwise | `E/dns/service.ts` | `dns.test.ts` |
| PTR for 127.0.0.1 and the LAN IP → `REVERSE_DNS_HOSTNAME` | PTR → the dashboard hostname | `dns.test.ts` PTR |
| captive-portal sinkhole for non-allowlisted IPs | **replaced**: `access_mode` lan_open / allowlist (ranges AND known device) → REFUSED (DNS) / 403 (proxy). Login-based IP allowlisting was spoofable (#7) and expired after 120 s (#13) | `units.test.ts` access |
| SafeSearch CNAME (broken in v1, #29) | DNS rewrite table + proxy SafeSearch | `units.test.ts`, `proxy.test.ts` |
| policy: schedule, suspicious TLD, tracker | `E/policy/decide.ts` (+ profile domains); tracker match on label tokens (#42) | `rule-vectors.test.ts`, `units.test.ts` |
| blocklist suffix match → sinkhole A, empty AAAA | `block_response` nxdomain / null_ip / block_page | `dns.test.ts` |
| forward to all upstreams in parallel | priority failover, one socket per upstream, validated replies (#38), rcode/sections kept (#39), circuit breaker | `dns.test.ts` |
| upstream presets from CSV, health probing | presets **dropped** (api-migration #13); health = circuit breaker + latency events | `dns.test.ts` |
| NXDOMAIN → adaptive suggestions | events → API analyzer `A/services/adaptive_analyzer.py` | `AT/test_adaptive_snapshot.py` |
| stats, last 100 queries | API stats from events, live feed | `AT/test_events_stats.py` |
| `traffic_logs` + socket `dns_query`, suppressed for privacy shield | `dns_query` events, not produced for shielded devices | `dns.test.ts` |
| start/stop at runtime | `dns.settings.enabled` | `engine.test.ts` |

### 7.2 Proxy

| v1 feature | v2 | Test |
|---|---|---|
| forward HTTP proxy (`secure:false`, #22) | `E/proxy/server.ts`, hop-by-hop stripped, limits | `proxy.test.ts` |
| HTTPS MITM for every CONNECT | only with `tls_interception` and outside `no_intercept_hosts`; upstream verified against the OS store, error page on failure (#22) | `proxy.test.ts` interception |
| AUTH_REQUIRED page | refusal page (access control) | `proxy.test.ts` |
| block on proxy **or** DNS list; recent DNS policy blocks (#41) | proxy blocklist + profile policy decided on the request host itself | `proxy.test.ts` "independent of DNS" |
| SafeSearch redirect for http only (#27) | plain + intercepted HTTPS; YouTube-Restrict header | `proxy.test.ts` |
| `public/error.html` with injected JSON | `E/proxy/pages.ts`, escaped, no external resources, CSP | `proxy.test.ts` pages |
| open CONNECT to any host/port (#25) | allowed ports; private destinations refused; resolve once (rebinding) | `proxy.test.ts` guards |
| full URLs logged (#26) | `log_mode`, redaction in engine and API | `proxy.test.ts`, `AT/test_gateway_support.py` |
| stats | proxy counters in the heartbeat, API stats | `engine.test.ts` |
| logs suppressed for privacy shield | no `proxy_request` events for shielded devices | `proxy.test.ts` privacy shield |

### 7.3 Certificates

| v1 | v2 | Test |
|---|---|---|
| load CA (several key formats) | encrypted PKCS#8 only, clear errors | `certs.test.ts` |
| regenerate unencrypted CA on failure (#23) | **never**; explicit `ca-generate` | `certs.test.ts` |
| sync RSA keygen, unbounded cache, `Date.now()` serials (#24) | async keygen, LRU, random serials, shared in-flight issuance | `certs.test.ts` |
| cert log on every cache hit (#43) | `cert_issued` only for real issuances | `proxy.test.ts` |
| dashboard leaf for `server.chakhdi.local` | gateway leaf for the hostname + LAN IP | `gateway.test.ts` |

### 7.4–7.6 Blocklists, adaptive, policy manager

All management moved to the API (Steps 3–5, [api-migration.md](api-migration.md) rows 1–21). The
engine pulls the snapshot + blocklist exports (`E/control/*`) and matches with `E/blocklist/matcher.ts`.
`recentPolicyBlocks` (5-minute memory so the proxy could explain DNS blocks) is **dropped**: the proxy
now decides on its own and shows the reason directly.

### 7.7 Privacy shield

v1: for a client whose allowlist MAC has an assignment with `privacyShield: true`, skip DNS logs, proxy
logs, socket events **and audit logs** for that client IP; filtering and counters still apply.
v2: per device assignment (MAC or IP), the engine produces no `dns_query` and no `proxy_request` events
(so nothing is stored or shown live); filtering and aggregate counters still apply. Audit records of
console actions from that IP are **not** suppressed: the audit trail is a security record and the IP
was spoofable in v1 (#7, #12). Tests: `dns.test.ts`, `proxy.test.ts`.

### 7.8 Health monitor / safe mode

**Replaced**: SQLite transactions in the API, `GET /health`, `/health/ready`, `/engine/status`; the
engine keeps its last good config on disk and spools events while the API is down
(`E/control/local-cache.ts`, `event-sink.ts`; e2e check 4). The read-only "safe mode" (and its broken
circular require, #30) is dropped.

### 7.9 Kill switch

v1: global outbound block on logout/session close, removed on login (#10, #11). v2: a host setting
(`kill_switch_mode`), not tied to logins; `proxy_only` and `full` keep the engine, loopback and the LAN
working. `E/system/killswitch.ts`, `reconciler.ts`; tests in `system.test.ts`.

### 7.10–7.11 Auth, sessions, MAC allowlist, audit

In the API since Step 3 (`A/services/auth_service.py`, `mac_service.py`, `audit_service.py`).
The MAC allowlist also feeds `access.allowed_macs` for the allowlist access mode.

### 7.12 Misc

| v1 | v2 |
|---|---|
| `network.js` first LAN IPv4 | `E/dns/responder.ts` `detectLanIps()`, `ENGINE_LAN_IP` |
| `pkg` build for node18 (#51) | **dropped**; `pnpm build:engine` (Node 24); installer later |
| `scripts/generate-ca.js` | `sentinel-engine ca-generate` |
| `setup-admin.js` | `sentinel-api create-admin` |

## New in v2 (no v1 equivalent)

Supervisor with crash restore (`E/system/supervisor.ts`), `sentinel-engine restore [--emergency]
[--dry-run]`, `scripts/emergency-restore.ps1`, fail_open / fail_closed, dry-run host driver, drift in
`/engine/status`, ETag/SSE config sync, event spool.
