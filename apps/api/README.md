# sentinel-api: SentinelProxy control plane

FastAPI control plane: the **single source of truth for configuration** (DNS, SafeSearch, proxy, policies, blocklists, adaptive blocking, system settings) plus authentication, users, the MAC allowlist and the audit trail. See [docs/architecture.md](../../docs/architecture.md) for the control-plane/data-plane rule, and [docs/api-migration.md](../../docs/api-migration.md) for the v1 → v2 route map. It's separate from the engine (`apps/engine`). It never touches system DNS, proxy or firewall settings, so it's always safe to run.

- Python 3.12, managed with [uv](https://docs.astral.sh/uv/)
- FastAPI + SQLAlchemy 2 (async) + aiosqlite, Alembic migrations
- Argon2id passwords (pwdlib); legacy bcrypt hashes from v1 are re-hashed on the next login
- All routes under `/api/v1`; OpenAPI schema committed as [`openapi.json`](openapi.json)

## Setup

```powershell
uv python install 3.12        # once
cd apps/api
uv sync                       # creates .venv with runtime + dev dependencies
```

Secrets come from the repo-root `.env` (see `/.env.example`). From the repo root:

```powershell
pnpm secrets:generate         # fills any missing secrets (SESSION_SECRET, ENGINE_API_TOKEN, ...), never rotates
```

## Run

```powershell
uv run sentinel-api db upgrade              # create/upgrade data/sentinel.db
uv run sentinel-api create-admin            # interactive; hidden password with confirmation
pnpm dev:api                                # from the repo root: uvicorn --reload on http://127.0.0.1:8000
```

Interactive docs: <http://127.0.0.1:8000/api/docs> (disable with `DOCS_ENABLED=false`).

## CLI (`uv run sentinel-api ...`)

| Command | What it does |
|---|---|
| `db upgrade` | `alembic upgrade head` on the configured database |
| `create-admin [--username U] [--update]` | Create an admin (policy enforced). `--update` resets an existing user's password, makes it an admin and revokes its sessions |
| `import-legacy --data-dir <path>` | Import from the v1 engine, opening every old file **read-only**. Idempotent and additive: v2 edits are never overwritten. **Users and MACs** from `users.db`: bcrypt hashes kept (re-hashed to Argon2id on login); plaintext passwords become "must reset"; roles `admin`→`admin`, anything else→`viewer`. **DNS** from `dns/config.json` and `custom-upstreams.txt` (v1's default upstreams if missing). **Policies** from `dns/policies.json` (schedules converted). **Adaptive** settings and suggestions from `dns/adaptive-suggestions.json`. **Blocklist** entries from `blocklist.db`, streamed in chunks. Invalid items are listed in `data/import-reports/legacy-import-*.txt`. The whole import bumps `config_version` once. Hashes are never printed |
| `export-openapi [--output F]` | Write the OpenAPI schema (default `apps/api/openapi.json`, which the web client will be generated from) |

## Endpoints (`/api/v1`)

| Method | Path | Access |
|---|---|---|
| GET | `/health` | public |
| GET | `/health/ready` | public (DB check; status only) |
| POST | `/auth/login` | public (rate-limited) |
| GET | `/auth/csrf` | public (token is `null` without a session) |
| POST | `/auth/logout` · GET `/auth/me` · GET `/auth/sessions` · DELETE `/auth/sessions/{id}` · POST `/auth/change-password` | session |
| GET/POST | `/users` · GET/PATCH/DELETE `/users/{id}` · POST `/users/{id}/reset-password` · GET/DELETE `/users/{id}/sessions` | admin |
| GET/POST | `/mac-allowlist` · DELETE `/mac-allowlist/{id}` | admin |
| GET | `/audit/events?actor=&action=&from=&to=&result=` | admin |
| GET | `/config/version` · `/config/snapshot` | session (viewer+) |
| GET / PATCH | `/dns/settings` · `/proxy/settings` · `/adaptive/settings` · `/system/settings` · `/safesearch` | GET: viewer+, PATCH: admin |
| GET / POST / PATCH / DELETE | `/dns/upstreams` · `/safesearch/rewrites` · `/policies/profiles` · `/policies/assignments` · `/blocklists/sources` | GET: viewer+, writes: admin |
| POST | `/blocklists/sources/{id}/sync` · `/blocklists/sources/{id}/import` (multipart ≤ 50 MB) | admin, returns a job (202) |
| GET / POST | `/blocklists/entries` · POST `/blocklists/entries/remove` · DELETE `/blocklists/entries/{id}` · GET `/blocklists/stats` | GET: viewer+, writes: admin |
| GET | `/jobs` · `/jobs/{id}` | viewer+ |
| GET / POST | `/adaptive/suggestions` · POST `/adaptive/suggestions/{id}/accept` and `/dismiss` | GET: viewer+, POST: admin |

List endpoints take `limit` (default 50, silently capped at 500) and `offset`, and return `{items, total, limit, offset}`.
Every error has the shape `{"error": {"code": str, "message": str, "details": any}}`.

## Environment variables

Read from the process environment and the repo-root `.env`.

| Variable | Default | Notes |
|---|---|---|
| `SESSION_SECRET` | **required** | ≥ 32 chars, not a placeholder. Keys the CSRF HMAC; rotating it invalidates CSRF tokens |
| `ENGINE_API_TOKEN` | optional | ≥ 32 chars if set; for engine↔API calls (later step) |
| `DATA_DIR` | `data` (repo root) | relative paths resolve against the repo root |
| `DATABASE_URL` | `sqlite+aiosqlite:///<DATA_DIR>/sentinel.db` | |
| `COOKIE_SECURE` | `false` | set `true` whenever served over HTTPS (also enables HSTS) |
| `TRUSTED_PROXIES` | empty | comma-separated IPs/CIDRs whose `X-Forwarded-For` is honoured |
| `SESSION_IDLE_MINUTES` / `SESSION_ABSOLUTE_HOURS` | `30` / `12` | |
| `LOGIN_WINDOW_MINUTES`, `LOGIN_MAX_FAILURES_PER_USER_IP`, `LOGIN_MAX_FAILURES_PER_IP` | `15`, `5`, `20` | |
| `MAX_BODY_BYTES` | `1048576` | larger request bodies get 413 |
| `AUTO_MIGRATE` | `false` | run `alembic upgrade head` on startup |
| `DOCS_ENABLED`, `LOG_LEVEL`, `LOG_JSON`, `ENVIRONMENT` | `true`, `INFO`, `false`, `development` | |

## Security model

- **Sessions:** a 32-byte random token goes in cookie `sp_session` (HttpOnly, SameSite=Strict, Path=/, Secure when `COOKIE_SECURE=true`). Only its SHA-256 hash is stored. Sessions expire after 30 min idle or 12 h absolute. The token is rotated on every login, and a session cookie presented at login is revoked.
- **CSRF:** login also sets the readable cookie `sp_csrf`. Every POST/PUT/PATCH/DELETE (except login) must send header `X-CSRF-Token` equal to that cookie **and** to `HMAC(SESSION_SECRET, session hash)`, so the token is bound to the session. No GET changes state. The only write a GET makes is session `last_seen` bookkeeping, at most once a minute.
- **Login:** at most 5 failures per (IP, username) and 20 per IP per 15 minutes, then 429 with `Retry-After`. Unknown user, wrong password and disabled account all return the same `401 invalid_credentials`, with an equal-cost hash check. Attempts are stored in the DB, so limits survive restarts.
- **Passwords:** 12–128 characters, not equal to the username. Argon2id. Changing or resetting a password revokes the user's other sessions.
- **Usernames:** 3–32 characters from `[A-Za-z0-9_.-]`, case-insensitive unique. No special-case names. Roles are `admin` or `viewer`.
- **Authorization:** every route except `/health`, `/auth/login` and `/auth/csrf` needs a session, and admin routes are checked on the server. Admins can't demote, disable or delete themselves, and the last active admin can never be removed. Role and disable changes revoke the target's sessions.
- **Client IP:** the TCP peer (`request.client.host`). `X-Forwarded-For` is used only when the peer is in `TRUSTED_PROXIES`, walked right-to-left past trusted hops.
- **Audit:** every security-relevant action writes an event server-side: actor (from the session, never from headers), action, target, IP, user agent, request id, result, timestamp and JSON details. Denied admin access is recorded too.
- **HTTP hardening:** security headers (CSP `default-src 'none'`, `nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `Cache-Control: no-store`, HSTS when Secure), a 1 MB body limit (declared and streamed), an `X-Request-ID` on every response, and a structured access log (path only, no query strings or bodies). Validation errors never echo request values, so passwords can't leak back.
- **Database:** SQLite in WAL mode with `foreign_keys=ON` and `busy_timeout=5000`; sessions and MAC entries cascade when a user is deleted.
- **Configuration changes:** every change is validated by a strict pydantic model (unknown fields rejected), writes an audit event (actor from the session), and bumps the global `config_version` exactly once in the same transaction. No-op changes do neither. Viewers can read all configuration; only admins can change it.
- **Blocklist URL sync (SSRF guard):** http/https only, every resolved IP must be public, the connection is pinned to the vetted IP, redirects are re-checked (max 3), 30 s timeout and a 50 MB cap. Imports and syncs run as background jobs, at most one active per source.

## Development

```powershell
pnpm test:api     # pytest + coverage
pnpm lint:api     # ruff check, ruff format --check, mypy (strict on core/ and services/)
```

Tests use a temporary SQLite file per test and never read your real `.env`. A controllable clock (`sentinel_api.core.clock`) drives the session-expiry and rate-limit tests.
