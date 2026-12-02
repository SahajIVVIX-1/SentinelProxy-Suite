<div align="center">
  <h1>🛡️ SentinelProxy</h1>
  <p><strong>Local HTTPS Proxy & Filtering DNS Server with a Live Web Dashboard</strong></p>

  <p>
    <a href="#"><img src="https://img.shields.io/badge/build-passing-brightgreen" alt="Build Status"></a>
    <a href="#"><img src="https://img.shields.io/badge/version-1.0.0-blue" alt="Version"></a>
    <a href="#"><img src="https://img.shields.io/badge/license-MIT-green" alt="License"></a>
    <a href="#"><img src="https://img.shields.io/badge/node-%3E%3D20-success" alt="Node"></a>
  </p>
</div>

**SentinelProxy** is a highly advanced, locally hosted network management system designed for robust traffic control, privacy, and intelligent threat mitigation.

Built with a high-performance architecture, it features dynamic ad-blocking, malicious domain filtering (powered by indexed SQLite3 database blocklists), automatic system proxy mapping, and a sleek live metrics dashboard over HTTPS—giving you real-time visual analytics natively coupled with smart threat intelligence.

---

## ✨ Key Features

- **Filtering DNS server** (port `53`): blocklists, SafeSearch rewrites, per-device policy profiles with weekly schedules, adaptive suggestions from live traffic.
- **HTTPS forward proxy** (port `5309`): host filtering for tunnels, optional TLS inspection with a local root CA, never-intercept list for banking and health sites, private-destination guard.
- **Control-plane API** (`apps/api`, FastAPI): the single source of truth for configuration, with an audit trail of every change, users and roles, session security, event storage, statistics and a security self-audit.
- **v2 console** (`apps/web`, React + TypeScript): live DNS/proxy streams, shareable log views, per-client statistics, blocklist and policy management, DNS/proxy/system settings, users and audit, viewer read-only mode; dark and light themes, keyboard and screen-reader friendly.
- **Blocklists:** URL sources synced on a schedule (SSRF-guarded) or imported files (hosts, domain lists, adblock), custom entries, "check a domain" explains exactly which entry blocks it.
- **Host reconciliation:** the engine applies the desired system DNS/proxy settings and reports drift; an optional kill switch blocks all outbound traffic when protection stops.
- **Safe to try:** `pnpm demo` runs everything with a simulated engine and isolated demo data; it never touches your network settings.

---

## 🛡️ Heuristics & Threat Mitigation Engine

This project implements smart heuristics and robust local filtering to keep your local network clean and secure:
- **Heuristic Pattern Blocklists:** Inspects incoming DNS queries for suspicious top-level domains (such as `.zip`, `.mov`, `.top`, `.xyz`) and common tracker substrings (`ads`, `track`, `pixel`, `analytics`) before they are resolved.
- **SQLite3-Indexed Blocklists:** Compiles and indices large hosts blocklists into SQLite3 tables for high-performance, low-latency lookups during active proxying.
- **Real-Time Telemetry & Log Export:** Uses WebSocket-based streaming (`socket.io`) to forward outbound query logs directly to the live dashboard. This structured query format can easily be integrated into SIEM systems, custom log forwarders, or external analytics engines.

---

## 🖥️ The v2 console

The new TypeScript console (`apps/web`) runs on the v2 control-plane API (`apps/api`): live DNS and proxy streams over an authenticated WebSocket, shareable log views, per-client statistics and engine health with drift detection. It is dark-first, with a light theme. Design notes: [apps/web/DESIGN.md](apps/web/DESIGN.md).

<div align="center">
  <img src="docs/screenshots/v2/overview-dark-1440.png" alt="Overview: queries over time, top domains and clients (dark)" width="48%" />
  <img src="docs/screenshots/v2/live-dark-1440.png" alt="Live DNS stream (dark)" width="48%" />
  <br/>
  <img src="docs/screenshots/v2/policies-dark-1440.png" alt="Policy profile with a weekly schedule (dark)" width="48%" />
  <img src="docs/screenshots/v2/blocklists-light-1440.png" alt="Blocklists: sources, check a domain (light)" width="48%" />
  <br/>
  <img src="docs/screenshots/v2/proxy-light-1440.png" alt="Proxy settings and the root CA card (light)" width="48%" />
  <img src="docs/screenshots/v2/system-dark-1440.png" alt="System: engine health, kill switch and security self-audit (dark)" width="48%" />
</div>

More in [docs/screenshots/v2](docs/screenshots/v2) (every page in dark and light, plus phone layouts).

**Try it without touching your network:**

```bash
pnpm demo   # isolated data/demo, simulated engine at 15 events/s, API on :8000, console on http://127.0.0.1:5173
```

The first run creates `demo-admin` / `demo-viewer` and prints their generated passwords once; they are also saved in `data/demo/credentials.txt` (gitignored). The simulator refuses to write to a non-demo data directory.

---

## 🛠️ Tech Stack & Architecture

- **[Node.js](https://nodejs.org/) 24 + TypeScript** (`apps/engine`): the v2 data plane, with a UDP+TCP DNS server ([dns-packet](https://github.com/mafintosh/dns-packet)), pino logs, zod-validated settings and [node-forge](https://github.com/digitalbazaar/forge) certificates. It pulls its configuration from the API (ETag + SSE) and reports events and heartbeats back.
- **[FastAPI](https://fastapi.tiangolo.com/) + SQLAlchemy** (`apps/api`): the v2 control plane, which is the source of truth for configuration and the store for events.
- **[React](https://react.dev/) 19 + TypeScript + [Vite](https://vite.dev/)** (`apps/web`): the v2 console, built with Tailwind v4, shadcn/ui, TanStack Query/Table/Virtual and Recharts.

---

## 📁 Project Structure

A [pnpm workspace](https://pnpm.io/workspaces) monorepo:

```text
SentinelProxy-Suite/
├── apps/
│   ├── engine/                 @sentinel/engine (TypeScript): DNS data plane + control-plane sync; see apps/engine/README.md
│   │   └── src/                control/ (API client, config/blocklist sync, events, heartbeat), dns/, policy/,
│   │                           blocklist/, devices/ (ARP), certs/, telemetry/
│   ├── engine-legacy/          the v1 engine, kept read-only for reference until Step 6b (not built or tested)
│   ├── web/                    @sentinel/web: React + Vite dashboard (builds to apps/web/dist)
│   ├── api/                    sentinel-api: FastAPI control plane (auth, users, MAC allowlist, audit); see apps/api/README.md
│   └── analyst/                placeholder: LangGraph AI analyst (later step)
├── data/                       runtime data only (SQLite DBs, CA, DNS state); gitignored
├── docs/                       AUDIT.md, networking.md, screenshots/
├── infra/                      deployment/infrastructure (empty for now)
├── scripts/                    demo.mjs (pnpm demo), e2e-engine-dns.mjs (pnpm e2e:engine), dev helpers
├── shared/test-vectors/        rule vectors both the API and the engine are tested against
├── .env.example                every supported environment variable
├── package.json                workspace root scripts
└── pnpm-workspace.yaml
```

Runtime data goes to `data/`; set `DATA_DIR` to use a different folder. The API serves the console from `apps/web/dist`; the engine keeps its last good configuration in `DATA_DIR/engine-cache` and spools undelivered events to `DATA_DIR/engine-spool`.

---

## ⚙️ Deployment & Quick Start

### 1. Prerequisites
- **Node.js** `v20` or higher (Vite 8 needs `^20.19` or `>=22.12`).
- **pnpm** via Corepack: `corepack enable` (run it as Administrator if Node is installed under `Program Files`), or `corepack pnpm <command>` without enabling.
- **Windows OS**: Recommended due to its dependency on `netsh` Firewall commands for the Kill Switch mechanism.

### 2. Install
Clone the repository and install every workspace package from the repo root:
```bash
git clone https://github.com/YourUsername/SentinelProxy-Suite.git
cd SentinelProxy-Suite

pnpm install
```

Create `.env` in the **repo root** with random secrets, then the local root CA. The engine refuses to start if a secret is missing, shorter than 32 characters or a placeholder, or if the CA is missing or can't be decrypted.
```bash
pnpm secrets:generate   # .env from .env.example, with random CA_PASSPHRASE / SESSION_SECRET / JWT_SECRET
pnpm ca:generate        # data/certs/root/sentinel-root-ca.crt + encrypted .key
```
Install `sentinel-root-ca.crt` on every client. See **[docs/certificates.md](docs/certificates.md)** for Windows, Firefox, Android and iOS, and for rotation.

Create or reset an admin account (interactive):
```bash
uv --directory apps/api run sentinel-api create-admin
```

Engine scripts (none of them change a host setting; tests and e2e use 127.0.0.1 and high ports):
```bash
pnpm build:engine       # tsc → apps/engine/dist
pnpm test:engine        # Vitest + coverage
pnpm lint:engine        # oxlint, tsc, prettier, stale-API-types check
pnpm e2e:engine         # real API + engine on 127.0.0.1:15353 + a local fake upstream
pnpm bench:engine       # DNS qps/latency, 1M-domain matcher, event overhead
```

### 3. Build the console
```bash
pnpm build:web          # outputs apps/web/dist, which the API serves at / (with an SPA fallback)
```
Web scripts: `pnpm dev:web` (Vite, proxies `/api` and the WebSocket to the API on :8000), `pnpm test:web` (Vitest), `pnpm e2e:web` (Playwright + axe against a throwaway demo stack), `pnpm lint:web` (oxlint, tsc, prettier, stale-API-types check).

### 4. Run

The v2 engine (Step 6a) answers DNS and talks to the API. It does **not** change system DNS, the system proxy or the firewall yet: that is the 6b host reconciler. Port 53 needs an elevated terminal on some systems. Set `DNS_PORT` to a high port to try it without one.

```bash
pnpm build:engine
ENGINE_API_TOKEN=… DNS_HOST=127.0.0.1 DNS_PORT=15353 pnpm start:engine   # node apps/engine/dist/cli.js run
node apps/engine/dist/cli.js check                                       # env + API + cache check, binds nothing
```
For active development:
```bash
pnpm dev:engine                      # tsx watch (set DNS_PORT)
pnpm dev:api                         # v2 API on 127.0.0.1:8000
pnpm dev:web                         # v2 console; Vite proxies /api (and the WebSocket) to the API
```

### 5. Accessing the Control Panel
Once the engine is running, open the dashboard over the local HTTPS portal:
➡️ **`https://sentinel.local`** (set `DASHBOARD_HOSTNAME` to change it)

---

## 📦 Building a Standalone Executable

The v1 single-file `pkg` build was dropped with the v1 engine (`pkg` targeted Node 18, which is end of life; AUDIT #51). Packaging for the v2 engine and API comes with the installer work after Step 6b. Until then, `pnpm build:engine` produces `apps/engine/dist/`, which runs with Node 24.

---

## 🛡️ External Firewall Configuration

See also [docs/networking.md](docs/networking.md).

### For the Hosting Server:
To allow other client PCs on your network to use this system as a DNS Resolver, you must manually open Port 53:
*(Open Administrative Prompt)*
```powershell
netsh advfirewall firewall add rule name="SentinelProxy DNS UDP 53" dir=in action=allow protocol=UDP localport=53
netsh advfirewall firewall add rule name="SentinelProxy DNS TCP 53" dir=in action=allow protocol=TCP localport=53
netsh advfirewall firewall delete rule name="SentinelProxy DNS UDP 53"
netsh advfirewall firewall delete rule name="SentinelProxy DNS TCP 53"
```

### For Connected Client PCs:
If routing Client Proxy Traffic to this system, bypass internal and LAN subnets to prevent routing loops. In your PC's Proxy Settings (Proxy Exceptions / Exclusions), insert the following array:
```text
sentinel.local;*.local;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*
```

---

## 🐛 Troubleshooting

**"Kill switch enable failed" / "Command failed: netsh advfirewall"**
- The network proxy is attempting to set an outbound Windows Firewall safety rule, but access is denied. Please right-click and **"Run as Administrator"** on your command prompt!

**"DNS Error: Address in Use"**
- Another application is likely using Port `53`. Ensure no other DNS processes or localized IIS servers are overlapping the binding connection.

**"Vite frontend build assets are not compiled"**
- The dashboard hasn't been built. Run `pnpm build:web` from the repo root.

---

## 📝 License
This project is licensed under the **[MIT License](LICENSE)**.
