# Project status (v2 rebuild)

Last updated: 2026-12-02. Branch `v2-rebuild` (default branch `main`). Version `2.0.0-dev`.

Work paused after Step 6c Stage A. The development PC was restored to its pre-6c state: Wi-Fi DNS from
DHCP (IPv4 and IPv6), WinINET proxy off, WinHTTP direct, no SentinelProxy firewall rules, no journal, no
scheduled task. During 6c the engine only ever ran with the dry-run host driver.

## Done

| Step | What |
|---|---|
| 1–3 | Monorepo (pnpm workspaces + uv); control-plane API (FastAPI, SQLAlchemy, alembic): auth (argon2id, sessions, CSRF), users, audit, config documents, blocklists, policies, legacy v1 import; secret hygiene. |
| 4a–4c | Settings, blocklists, policies, adaptive rules; the engine contract (`docs/engine-contract.md`): config + ETag, SSE, blocklist export, event ingest, heartbeat, status/drift. |
| 5a–5b | Web console (React, Vite, TanStack Query): every page, live WebSocket updates, viewer mode, Playwright + axe e2e, screenshots. |
| 6a | Engine (Node 24, TypeScript): DNS server (UDP+TCP, upstreams, cache, blocking, SafeSearch), HTTP/CONNECT proxy, HTTPS gateway for the dashboard, local root CA, event delivery with spool. |
| 6b | Host control: Windows driver (DNS per adapter, WinINET, WinHTTP, firewall kill switch), dry-run driver, journal with exact restore, reconciler with drift reporting, supervisor (crash restore + backoff), `restore` / `restore --emergency`, scheduled-task script. |
| 6c-pre | Port map: every default port from `shared/ports.json` (API 5953, proxy 5954, gateway 5955/5956, dev 5957–5964, DNS 53); `pnpm check:ports` in every lint; gateway port settings; `block_page` needs `use_standard_ports`; migration 0007. |
| 6c Stage 0 | Gates, backup, read-only host snapshot. **Trial mode:** each new host change (system DNS / system proxy / kill switch, tracked per part) is undone after `HOST_TRIAL_SECONDS` (default 180) unless kept with `sentinel-engine confirm` or the System page's "Keep these changes"; supervisor watchdog; `sentinel-engine status`; migration 0008. |
| 6c Stage A | Real ports on 127.0.0.1 with the dry-run driver: DNS UDP/TCP, blocking (`0.0.0.0` / `::`), NXDOMAIN, proxy HTTP + CONNECT, gateway with the real CA, events, heartbeat, dry-run trial expiry: all passed. Found and fixed: `sentinel-engine stop` (graceful stop of `supervise` from another process; `Stop-ScheduledTask` alone kills it without restoring). |

Test status at the last run: API 772 passed (95% coverage), engine 462 passed (~94.7% lines), web 93
passed, Playwright 19 passed, `pnpm lint` clean.

## Next

1. **Step 6c Stage B** (system DNS on the real Wi-Fi, trial mode, 300 s window):
   - Make the engine also listen on `[::1]:53` and set the Wi-Fi IPv6 DNS to `::1` (instead of clearing
     it), so IPv6-only lookups also go through SentinelProxy. Add tests for both.
   - Before starting: in the dashboard, turn "Set system proxy on start" off (Stage B is DNS only) and add
     a test domain to the proxy blocklist (the proxy block check of Stage A is still open).
   - Then Stage C (system proxy, WinINET + WinHTTP, TLS interception off; report whether proxy-blocked
     sites show the block page for plain HTTP or a refused CONNECT for HTTPS) and Stage D (graceful stop
     vs. snapshot; hard kill of the engine child → supervisor restore → restart). See `docs/runbook.md`.
2. **Step 7: AI Analyst** (local model on `ollama` port 5963; reserved in `shared/ports.json`).
3. **Step 8: Windows installer, CI, and the v2.0.0 release.**

Known issues:
- curl on Windows (Schannel) needs `--ssl-revoke-best-effort` against the gateway: the local CA has no
  revocation list. Browsers are not affected.
- A Vitest file occasionally does not run in the engine suite (seen twice; passes on rerun).

## Set up again from a fresh clone

Prerequisites: Windows 10/11, Node.js ≥ 24 (`corepack enable` for pnpm), Python 3.12 via
[uv](https://docs.astral.sh/uv/), Git. Run in the repo root:

```powershell
git clone <repo-url> SentinelProxy-Suite
cd SentinelProxy-Suite
git checkout v2-rebuild
pnpm install
uv --directory apps/api sync

pnpm secrets:generate                                   # .env with random secrets (never commit it)
pnpm ca:generate                                        # data/certs/root/sentinel-root-ca.crt + encrypted key
uv --directory apps/api run sentinel-api db upgrade     # data/sentinel.db at the latest revision
uv --directory apps/api run sentinel-api create-admin   # interactive

pnpm demo        # safe: isolated data/demo, simulated engine, API :5953, console http://127.0.0.1:5957
```

`pnpm demo` never touches network settings. Real use (engine on port 53, host changes, the root CA in the
Windows trust store) is described in `docs/runbook.md` and `docs/certificates.md`. Port table:
`docs/runbook.md#ports`.
