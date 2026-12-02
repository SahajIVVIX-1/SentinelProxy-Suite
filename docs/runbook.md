# SentinelProxy runbook

How to start, stop and undo SentinelProxy on a Windows host, and what to do when "the internet is
gone". The engine is `apps/engine` (`sentinel-engine`); the API and console are `apps/api` + `apps/web`.

## What touches the computer

Only the engine's **host driver** changes system settings, and only when it is the real one:

| Setting | Driver `dryrun` (default for `pnpm dev:engine` / `start:engine`) | Driver `windows` (`ENGINE_ENV=production`, the scheduled task) |
|---|---|---|
| System DNS of active physical Ethernet/Wi-Fi adapters → 127.0.0.1 | logged only | `netsh interface ipv4/ipv6 set dnsservers` |
| WinINET (per-user) + WinHTTP (machine) proxy → 127.0.0.1:<proxy port> | logged only | `reg add/delete`, `netsh winhttp` |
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
pnpm dev:api           # API on 127.0.0.1:8000
pnpm dev:engine        # run --dev: DNS 15353, proxy 18080, gateway https 18443 / http 18081, dry-run host
pnpm dev:web           # console on http://localhost:5173
```

Production (elevated PowerShell; configured ports: DNS `dns.listen_port` 53, proxy `proxy.port` 5309,
gateway 443/80):

```powershell
pnpm build:engine
pnpm ca:generate                                     # once; then trust data\certs\root\sentinel-root-ca.crt on clients
.\apps\engine\scripts\register-service.ps1           # scheduled task "SentinelProxy Engine" (SYSTEM, at startup)
Start-ScheduledTask -TaskName 'SentinelProxy Engine'
```

The task runs `node apps\engine\dist\cli.js supervise --production --env-file .env`. Without the task:
`node apps\engine\dist\cli.js supervise --production` in an elevated terminal (Ctrl+C stops it).

The dashboard is then `https://<dashboard_hostname>/` (default `https://sentinel.local/`), served by the
engine's gateway with a certificate from the local CA.

## Stop

```powershell
Stop-ScheduledTask -TaskName 'SentinelProxy Engine'   # or Ctrl+C in the supervise/run terminal
```

A graceful stop restores the host first (fail_open) while DNS and the proxy still answer, then closes
the listeners. With fail_closed the settings stay (see below). Remove the task with
`.\apps\engine\scripts\register-service.ps1 -Uninstall` (it also runs `restore`).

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
3. **Proxy:** `curl -x http://127.0.0.1:5309 http://example.com/`. 403 with a SentinelProxy page = a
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
