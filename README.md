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

- **Advanced HTTPS Proxy:** Intercepts, routes, and bumps traffic accurately on port `5309`.
- **Integrated DNS Server:** Listens on port `53` to resolve DNS queries and discard connections to known malicious domains before a connection is even negotiated.
- **Dynamic Blocklists:** Loads millions of domains directly into a fast, in-memory SQLite3 database for zero-latency blocking.
- **Live Monitoring Dashboard:** Real-time Web UI served over HTTPS, using WebSockets (`socket.io`), to let you monitor inbound and outbound queries visually.
- **Auto-Configuring System Hooks:** Modifies the OS network adapters on-the-fly to set the DNS and Proxy to `127.0.0.1` and manages Windows Firewall block rules. Restores configuration automatically on shut down.
- **Certificate Authority Engine:** Uses `node-forge` for automatic Certificate generation, SSL interception, decryption, and secure key loading.
- **Network Kill Switch:** Instantly enforces Windows Firewall configurations to drop all outgoing internet traffic if the proxy goes offline or is illegally bypassed.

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
  <img src="docs/screenshots/v2/overview-dark-1440.png" alt="Overview (dark)" width="48%" />
  <img src="docs/screenshots/v2/live-dark-1440.png" alt="Live stream (dark)" width="48%" />
  <br/>
  <img src="docs/screenshots/v2/logs-dns-light-1440.png" alt="DNS logs (light)" width="48%" />
  <img src="docs/screenshots/v2/client-detail-light-1440.png" alt="Client detail (light)" width="48%" />
</div>

**Try it without touching your network:**

```bash
pnpm demo   # isolated data/demo, simulated engine at 15 events/s, API on :8000, console on http://127.0.0.1:5173
```

The first run creates `demo-admin` / `demo-viewer` and prints their generated passwords once; they are also saved in `data/demo/credentials.txt` (gitignored). The simulator refuses to write to a non-demo data directory.

## 📸 v1 Dashboard Previews

The original v1 dashboard (kept in git history):

<div align="center">
  <img src="docs/screenshots/dashboard-01.png" alt="Dashboard View 1" width="48%" />
  <img src="docs/screenshots/dashboard-02.png" alt="Dashboard View 2" width="48%" />
  <br/>
  <img src="docs/screenshots/dashboard-03.png" alt="Dashboard View 3" width="48%" />
  <img src="docs/screenshots/dashboard-04.png" alt="Dashboard View 4" width="48%" />
  <br/>
  <img src="docs/screenshots/dashboard-05.png" alt="Dashboard View 5" width="48%" />
  <img src="docs/screenshots/dashboard-06.png" alt="Dashboard View 6" width="48%" />
  <br/>
  <img src="docs/screenshots/dashboard-07.png" alt="Dashboard View 7" width="48%" />
  <img src="docs/screenshots/dashboard-08.png" alt="Dashboard View 8" width="48%" />
  <br/>
  <img src="docs/screenshots/dashboard-09.png" alt="Dashboard View 9" width="48%" />
  <img src="docs/screenshots/dashboard-10.png" alt="Dashboard View 10" width="48%" />
  <br/>
  <img src="docs/screenshots/dashboard-11.png" alt="Dashboard View 11" width="48%" />
  <img src="docs/screenshots/dashboard-12.png" alt="Dashboard View 12" width="48%" />
</div>

---

## 🛠️ Tech Stack & Architecture

- **[Node.js](https://nodejs.org/)**: Powers the backend networking and async non-blocking proxying.
- **[dns2](https://github.com/song940/node-dns)**: Core DNS protocol parsing, query management, and customized resolution.
- **[http-proxy](https://github.com/http-party/node-http-proxy)**: Extremely performant HTTP & HTTPS proxy relay.
- **[socket.io](https://socket.io/)**: Real-time bidirectional event-based communication for pushing live metrics directly to the Web Interface.
- **[SQLite3](https://www.sqlite.org/index.html)**: Lightning-fast, unbloated data indexing for instant DNS filtering.
- **[node-forge](https://github.com/digitalbazaar/forge)**: Certificate and cryptography management toolkit for establishing secure local channels natively.
- **[FastAPI](https://fastapi.tiangolo.com/) + SQLAlchemy** (`apps/api`): the v2 control plane, which is the source of truth for configuration and the store for events.
- **[React](https://react.dev/) 19 + TypeScript + [Vite](https://vite.dev/)** (`apps/web`): the v2 console, built with Tailwind v4, shadcn/ui, TanStack Query/Table/Virtual and Recharts.

---

## 📁 Project Structure

A [pnpm workspace](https://pnpm.io/workspaces) monorepo:

```text
SentinelProxy-Suite/
├── apps/
│   ├── engine/                 @sentinel/engine: proxy + DNS server + dashboard API (Node.js)
│   │   ├── scripts/            register-service.ps1 (Windows service registration)
│   │   └── src/
│   │       ├── index.js        entry point: HTTP/HTTPS servers, API routes, socket.io
│   │       ├── blocklist/      SQLite-backed domain blocklists
│   │       ├── certs/          local CA + per-host certificate generation (MITM)
│   │       ├── config/         config.js (env + paths), config-store.js (atomic JSON writes)
│   │       ├── dns/            dns-server.js, dns-manager.js (system DNS), adaptive-blocklist.js
│   │       ├── policy/         policy-manager.js (per-MAC profiles and schedules)
│   │       ├── proxy/          proxy-server.js, proxy-manager.js (system proxy), privacy-shield.js,
│   │       │                   templates/error.html (block / error page)
│   │       ├── security/       security.js (sessions, allowlists), setup-admin.js (CLI)
│   │       ├── storage/        database.js (SQLite)
│   │       ├── system/         firewall-manager.js (kill switch), network.js, health-monitor.js
│   │       └── utils/          logger.js
│   ├── web/                    @sentinel/web: React + Vite dashboard (builds to apps/web/dist)
│   ├── api/                    sentinel-api: FastAPI control plane (auth, users, MAC allowlist, audit); see apps/api/README.md
│   └── analyst/                placeholder: LangGraph AI analyst (later step)
├── data/                       runtime data only (SQLite DBs, CA, DNS state); gitignored
├── docs/                       AUDIT.md, networking.md, screenshots/
├── infra/                      deployment/infrastructure (empty for now)
├── scripts/                    dev helpers (check-requires.js)
├── .env.example                every supported environment variable
├── package.json                workspace root scripts
└── pnpm-workspace.yaml
```

All runtime paths resolve from the repo root, whatever directory you start the engine from. Runtime data goes to `data/`; set `DATA_DIR` to use a different folder. The engine serves the dashboard from `apps/web/dist`.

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
node apps/engine/src/security/setup-admin.js
```

Run the engine's tests (they don't start the engine):
```bash
pnpm test:engine
```

### 3. Build the console
```bash
pnpm build:web          # outputs apps/web/dist, which the API serves at / (with an SPA fallback)
```
Web scripts: `pnpm dev:web` (Vite, proxies `/api` and the WebSocket to the API on :8000), `pnpm test:web` (Vitest), `pnpm e2e:web` (Playwright + axe against a throwaway demo stack), `pnpm lint:web` (oxlint, tsc, prettier, stale-API-types check).

### 4. Run

> **⚠️ IMPORTANT:** The engine changes system DNS, the WinINet proxy and Windows Firewall rules on start (and reverts them on Ctrl+C). Run your terminal as **Administrator**, and only on a machine where that's intended.

```bash
pnpm start:engine       # node apps/engine/src/index.js
```
For active development:
```bash
pnpm --filter @sentinel/engine dev   # engine with nodemon
pnpm dev:api                         # v2 API on 127.0.0.1:8000
pnpm dev:web                         # v2 console; Vite proxies /api (and the WebSocket) to the API
```
Static checks (these don't start the engine):
```bash
pnpm check:requires     # every relative require() in apps/engine resolves
```

### 5. Accessing the Control Panel
Once the engine is running, open the dashboard over the local HTTPS portal:
➡️ **`https://sentinel.local`** (set `DASHBOARD_HOSTNAME` to change it)

---

## 📦 Building a Standalone Executable

Do you need to deploy this to a separate Windows system that lacks an explicit Node.js runtime? Use the `pkg` script in the engine package to generate a single portable executable.

```bash
pnpm build:web
pnpm --filter @sentinel/engine build
```
The binary is written to `apps/engine/dist/sentinelproxy.exe`.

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
