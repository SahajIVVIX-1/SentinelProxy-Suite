# SentinelProxy runbook

How to start, stop and undo SentinelProxy on a Windows host, and what to do when "the internet is
gone". The engine is `apps/engine` (`sentinel-engine`); the API and console are `apps/api` + `apps/web`.

## Ports

Every port SentinelProxy opens by default comes from **`shared/ports.json`** (5953 and up). DNS is the
only exception: clients can only use port 53, so production DNS stays on 53. Environment variables or
the API settings can override each one; `pnpm check:ports` (part of the lint) fails on any old port.

| Port | Name in ports.json | What | Bound to | Override |
|---|---|---|---|---|
| 53 UDP/TCP | `dns_production` | DNS server (production) | `DNS_HOST` (0.0.0.0) | DNS settings `listen_port`, `DNS_PORT` |
| 5953 | `api` | Control-plane API (`sentinel-api serve`, `pnpm dev:api`) | 127.0.0.1 only | `API_PORT` / `API_HOST` |
| 5954 | `proxy` | HTTP/HTTPS proxy | `PROXY_HOST` (0.0.0.0) | Proxy settings `port`, `PROXY_PORT` |
| 5955 | `gateway_https` | HTTPS dashboard gateway → `https://<dashboard_hostname>:5955/` | `GATEWAY_HOST` (0.0.0.0) | System → Dashboard gateway, `GATEWAY_HTTPS_PORT` |
| 5956 | `gateway_http` | Gateway HTTP (redirect to HTTPS, block page) | `GATEWAY_HOST` | same, `GATEWAY_HTTP_PORT` |
| 443 / 80 | (standard) | Gateway also listens here **only** with *use standard ports* on (needed for the DNS block page; dashboard URL without a port) | `GATEWAY_HOST` | `GATEWAY_STANDARD_PORTS` |
| 5957 | `web_dev` | Vite dev server (`pnpm dev:web`, `pnpm demo`) | 127.0.0.1 | `SENTINEL_WEB_PORT` |
| 5958 / 5964 | `web_e2e` / `api_e2e` | Playwright's throwaway stack (`pnpm e2e:web`) | 127.0.0.1 | — |
| 5959 | `dev_dns` | DNS in `pnpm dev:engine` / `pnpm e2e:engine` | 127.0.0.1 in e2e | `DNS_PORT` |
| 5960 | `dev_proxy` | Proxy in development / e2e | | `PROXY_PORT` |
| 5961 / 5962 | `dev_gateway_https` / `dev_gateway_http` | Gateway in development / e2e (never 443/80) | | `GATEWAY_HTTPS_PORT` / `GATEWAY_HTTP_PORT` |
| 5963 | `ollama` | Reserved for the local model server (Step 7): `OLLAMA_HOST=127.0.0.1:5963` | 127.0.0.1 | `OLLAMA_HOST` |

The DNS **block page** answer (`block_response = block_page`) sends browsers to this computer, and browsers
only connect to 80/443, so it needs *use standard ports*: the API refuses `block_page` otherwise, and new
installs default to `null_ip`.

## What touches the computer

Only the engine's **host driver** changes system settings, and only when it is the real one:

| Setting | Driver `dryrun` (default for `pnpm dev:engine` / `start:engine`) | Driver `windows` (`ENGINE_ENV=production`, the scheduled task) |
|---|---|---|
| System DNS of active physical Ethernet/Wi-Fi adapters → 127.0.0.1 | logged only | `netsh interface ipv4/ipv6 set dnsservers` |
| WinINET (per-user) + WinHTTP (machine) proxy → 127.0.0.1:<proxy port> (5954) | logged only | `reg add/delete`, `netsh winhttp` |
| Kill switch firewall rules (`SentinelProxy-KS-*`) + default outbound Block | logged only | `netsh advfirewall` |

Before the first change of anything, the exact previous value is saved in
`DATA_DIR/host-state/journal.json` (the dry run uses `host-state-dryrun/`, so a real restore can never
apply simulated values). Restoring puts back exactly that and deletes the journal.

System DNS is pointed at the engine only when the DNS listener is on port 53 **and** a self-test query
(the dashboard name locally, `example.com` through an upstream) works. If the self-test fails later, the
previous DNS is put back (fail_open).

## Start

Development (never touches the host; high ports):

```bash
pnpm dev:api           # API on 127.0.0.1:5953 (sentinel-api serve --reload)
pnpm dev:engine        # run --dev: DNS 5959, proxy 5960, gateway https 5961 / http 5962, dry-run host
pnpm dev:web           # console on http://localhost:5957
```

Production (elevated PowerShell; configured ports: DNS `dns.listen_port` 53, proxy `proxy.port` 5954,
gateway 5955/5956, plus 443/80 only with *use standard ports*):

```powershell
pnpm build:engine
pnpm ca:generate                                     # once; then trust data\certs\root\sentinel-root-ca.crt on clients
.\apps\engine\scripts\register-service.ps1           # scheduled task "SentinelProxy Engine" (SYSTEM, at startup)
Start-ScheduledTask -TaskName 'SentinelProxy Engine'
```

The task runs `node apps\engine\dist\cli.js supervise --production --env-file .env`. Without the task:
`node apps\engine\dist\cli.js supervise --production` in an elevated terminal (Ctrl+C stops it).

The dashboard is then `https://<dashboard_hostname>:5955/` (default `https://sentinel.local:5955/`;
without `:5955` when *use standard ports* is on), served by the engine's gateway with a certificate
from the local CA. The API itself listens on 127.0.0.1:5953 only (`pnpm start:api`).

## Stop

```powershell
node apps\engine\dist\cli.js stop --env-file .env   # or Ctrl+C in the supervise/run terminal
```

`stop` asks the running supervisor (DATA_DIR/run/supervisor.json) to stop and waits until it has.
Do not use `Stop-ScheduledTask` or `Stop-Process` alone: Windows terminates the process hard, so nothing
is restored (run `sentinel-engine restore` afterwards if that happened).

A graceful stop restores the host first (fail_open) while DNS and the proxy still answer, then closes
the listeners. With fail_closed the settings stay (see below). Remove the task with
`.\apps\engine\scripts\register-service.ps1 -Uninstall` (it also runs `restore`).

## Trial mode (new host changes must be confirmed)

Every new host change (system DNS, system proxy, kill switch) is applied **on trial** for
`HOST_TRIAL_SECONDS` (default 180; 0 turns trial mode off). Within that time, check that the internet
still works, then keep the change with either:

- the System page banner → **Keep these changes** (admin; reaches the engine with its next heartbeat), or
- `sentinel-engine confirm` (elevated terminal, `--env-file .env`).

If nobody confirms, the engine undoes that part (restore from the journal) and keeps it undone; the System
page shows `host.trial.<part>` drift. To retry, turn the setting off and on again. Parts are separate:
confirmed DNS stays when a later proxy trial expires. A confirmed part is applied without a new trial
until its settings change (e.g. a new proxy port). `sentinel-engine status` shows the journal, the trial
(seconds left), what is confirmed or undone, and the live DNS/proxy values (read-only).

Watchdog: under `supervise`, a trial still pending 30 s after its deadline means the engine is stuck; the
supervisor kills it and restores the host from the journal, also with fail_closed. A restart during a
pending trial keeps the same deadline; a restart after it keeps the change undone.

## Fail mode (System page → "If the engine stops")

| | Engine stops gracefully | Engine crashes (supervisor) | Supervisor gives up (5 crashes / 10 min) |
|---|---|---|---|
| **fail_open** (default) | host restored → internet works, **unfiltered** | host restored immediately, engine restarted with backoff (1 s … 60 s) | host stays restored; logged |
| **fail_closed** | settings and kill switch stay → nothing resolves until the engine is back | not restored; restarted with backoff | stays pointed at the dead engine (no internet) until `restore` |

## Kill switch (System page)

| Mode | Firewall | Effect |
|---|---|---|
| off (default) | no rules | programs that ignore the proxy go straight out |
| proxy_only | default outbound **Block** + allow: the engine's `node.exe`, LAN/loopback/link-local/multicast/broadcast, TCP except 80/443, UDP except 443 (QUIC), ICMP | web traffic can only leave through the proxy |
| full | default outbound **Block** + allow: the engine, LAN/loopback | nothing leaves except through the engine (DNS goes to the engine) |

Windows Firewall gives block rules priority over allow rules, so the switch works by changing the default
outbound action (journaled) and adding allow rules. Allow rules other programs already have keep working.
`full` needs the typed confirmation in the console.

## Restore

```powershell
node apps\engine\dist\cli.js restore --dry-run      # show what would change (reads only)
node apps\engine\dist\cli.js restore                # put back the journaled state (Administrator)
node apps\engine\dist\cli.js restore --emergency    # no journal: DHCP DNS on every adapter, proxy off,
                                                    # SentinelProxy-*/Chakhdi* rules removed, outbound reopened
```

It prints every change it made. `--dry-run` executes only fixed read-only queries
(`net session`, `reg query`, `netsh winhttp show proxy`, three constant PowerShell reads) and lists the
commands it would run.

### Emergency restore without Node

```powershell
.\scripts\emergency-restore.ps1 -WhatIf     # preview
.\scripts\emergency-restore.ps1             # elevated PowerShell
```

Same blunt reset as `--emergency` (adapters you had on fixed DNS on purpose go back to DHCP too).

## Troubleshooting "no internet"

1. **Is the engine running?** Console → System → Engine status, or `Get-ScheduledTask 'SentinelProxy Engine'`.
   If it is stopped and fail_mode is fail_closed, that is expected: start it or run `restore`.
2. **DNS:** `nslookup example.com 127.0.0.1`. No answer → the engine or its upstreams are down:
   `restore` (or the emergency script), then check Console → DNS → upstreams.
3. **Proxy:** `curl -x http://127.0.0.1:5954 http://example.com/`. 403 with a SentinelProxy page = a
   block, not an outage (the page names the rule). Connection refused → engine down → `restore`.
4. **Kill switch:** `Get-NetFirewallProfile | ft Name,DefaultOutboundAction` shows `Block` and
   `Get-NetFirewallRule -DisplayName 'SentinelProxy-*'` lists the rules → `restore` (or set the mode to off).
5. **HTTPS errors in browsers** with interception on: the root CA is not trusted on that device
   ([certificates.md](certificates.md)), or the site is pinned → add it to `no_intercept_hosts`. A
   SentinelProxy page "certificate could not be verified" means the *site's* certificate failed
   verification; that is deliberate, never bypassed.
6. Still stuck: `scripts\emergency-restore.ps1`, then `ipconfig /flushdns`.

## Known limits

- WinINET is per user. Under the SYSTEM scheduled task it changes SYSTEM's profile; browsers of the
  logged-in user follow the machine WinHTTP proxy only where they use it. Configure the proxy per user
  (or by policy/PAC) when that matters. Changes reach running browsers on their next connection.
- WinHTTP output is parsed in English; on other display languages it is reported as drift and never
  changed.
- The kill switch exempts the `node.exe` that runs the engine: any script run by that same `node.exe`
  is exempt too.
