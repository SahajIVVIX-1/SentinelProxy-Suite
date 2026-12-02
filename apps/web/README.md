# @sentinel/web: SentinelProxy console

The web UI for the v2 control plane (`apps/api`). It is TypeScript, talks only to `/api/v1` and the
`/api/v1/ws` WebSocket, and never to the engine directly. Design system: [DESIGN.md](DESIGN.md).

**Stack:** React 19, TypeScript (strict), Vite, Tailwind CSS v4, shadcn/ui (Radix), lucide-react,
React Router 7 (lazy routes), TanStack Query / Table / Virtual, Recharts, react-hook-form + zod,
cmdk, sonner and date-fns.

## Run

```powershell
pnpm demo          # from the repo root: API + fake engine + this UI, isolated demo data (recommended)
pnpm dev:web       # only the UI; on :5957, proxies /api (and the WebSocket) to 127.0.0.1:5953
pnpm build:web     # type-check + production build into dist/ (the API serves it at / when present)
```

In development, Vite proxies `/api` to the API (`SENTINEL_API_URL`, default `http://127.0.0.1:5953` from `shared/ports.json`),
so cookies, CSRF and the WebSocket Origin check all work same-origin, with no CORS. In production,
FastAPI serves `dist/` with an SPA fallback: hashed assets are cached for a year, `index.html` is
always revalidated, and a strict CSP applies (no inline scripts).

## API client

- `pnpm --filter @sentinel/web gen:api` regenerates `src/lib/api/schema.d.ts` from `apps/api/openapi.json` (openapi-typescript). `check:api` fails when the committed types are stale (run in `pnpm lint:web`).
- `src/lib/api/client.ts` (openapi-fetch):
    - sends cookies;
    - adds `X-CSRF-Token` from the `sp_csrf` cookie on POST/PUT/PATCH/DELETE;
    - maps `{error: {code, message, details}}` to a typed `ApiError` (`NetworkError` when the API is unreachable);
    - on 401, clears the query cache and redirects to `/login?next=…`;
    - toasts other errors once, unless the call opts out with `silent()`.
- `src/lib/query-client.ts` never retries 4xx. Query keys come from `src/lib/api/keys.ts`.
- `useLiveChannel(channels)` (`src/hooks/use-live-channel.ts`) runs over one shared socket (`src/lib/live-socket.ts`):
    - reference-counted subscriptions;
    - exponential backoff with jitter, and re-subscribing after a reconnect;
    - stops reconnecting on 1008/4401 (not authorized);
    - a bounded ring buffer (2000 events), with pause/resume and dropped-event counters.

## Pages

| Route                      | Page                                                                                                                                                                                     |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/login`                   | Sign in (generic error, 429 countdown from `Retry-After`, `?next=` same-app only)                                                                                                        |
| `/`                        | Overview: KPIs, queries over time, top domains / blocked / clients, block reasons, latency p50/p95, adaptive count                                                                       |
| `/live`                    | DNS / Proxy streams (virtualized), pause, client/action/text filters, dropped indicator, detail panel                                                                                    |
| `/logs/:kind`              | DNS / Proxy / Certificates / Engine; all filters in the URL; cursor paging; CSV/NDJSON export (admin)                                                                                    |
| `/clients`, `/clients/:ip` | Clients by activity, with assignment labels; per-client charts, top lists and recent queries                                                                                             |
| `/account`                 | Profile, change password (policy hints), sessions with revoke                                                                                                                            |
| `/blocklists`              | Stats, check a domain, sources (add/edit/delete, enable, sync, drag-and-drop import with live job progress), entries (search/filters, bulk add with parsed preview, multi-select remove) |
| `/adaptive`                | Suggestions (filters, bulk accept/dismiss, live "new" highlight), detection settings (tag inputs), test a domain                                                                         |
| `/policies`                | Profiles with a weekly schedule editor (grid drag or list), assignments with a recent-clients picker and privacy shield                                                                  |
| `/dns`                     | Server settings, upstreams (drag or arrow reordering, enable, live test), SafeSearch rewrites by provider                                                                                |
| `/proxy`                   | Settings (TLS interception with typed confirmation, never-intercept hosts with suggestions, logging mode), root CA card with install steps                                               |
| `/users` (admin)           | Create, role/disable, reset password, sessions, typed-confirmation delete, legacy-hash warning, login device binding                                                                     |
| `/audit` (admin)           | Filters in the URL, details panel, CSV/NDJSON export of the filtered view                                                                                                                |
| `/system` (admin)          | Engine status and drift, host settings (kill switch with typed confirmation), self-audit with re-run, config version + snapshot, versions                                                |

Management pages are read-only for viewers (a banner, disabled inputs, no mutation buttons); admin pages show "Admins only". Changes made elsewhere (another admin, the CLI, a job) refresh the page live, with a short "updated by" toast.

## Quality

```powershell
pnpm test:web      # Vitest + RTL + MSW, coverage gate 80 % on src/lib and src/hooks
pnpm e2e:web       # Playwright against a throwaway demo stack (ports 5964/5958) + axe on every page
pnpm lint:web      # oxlint, tsc --noEmit, prettier --check, stale API types check
pnpm --filter @sentinel/web screenshots   # docs/screenshots/v2 (dark + light, 1440 px; Overview/Live at 390 px)
```

Set `E2E_REUSE=1` to run Playwright against an already running `pnpm demo` instead.
