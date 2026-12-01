# SentinelProxy console: design system

A focused security-operations console. **Dark-first**, with a polished light theme. Dense but
readable, monospace for machine identifiers, a clear hierarchy, and only subtle motion.

## Principles

1. **Data first.** Pages open with the numbers (KPI cards), then the trend (chart), then the detail (lists, tables). Chrome stays quiet: neutral slate surfaces, one accent (emerald, `--primary`).
2. **One meaning, one color.** A status color always means the same thing: in badges, chart series, bars and table accents. Never use a status color for decoration.
3. **Machine identifiers are monospace.** Domains, IPs, MACs, serials, query types, rcodes and timestamps use `font-mono` (JetBrains Mono / Cascadia Mono fallback) at 13 px, so columns align and characters like `0`/`O` and `l`/`1` stay distinct.
4. **Every state is designed.** Every data view has a skeleton (loading), an `EmptyState` (with what to do next) and an `ErrorState` (with _Try again_). There are no blank panels.
5. **Calm motion.** 150–200 ms colour, opacity and width transitions only. Online status gets a soft ping. `prefers-reduced-motion` disables it all (see `index.css`).
6. **Accessible by construction.** WCAG 2.1 AA contrast in both themes, visible focus rings (`ring-ring/50`), real semantics (native tables, radios, links with `aria-current`). axe runs on every page in E2E and must report 0 serious/critical violations.

## Tokens (`src/index.css`)

Colors are OKLCH CSS variables defined on `:root` (light) and `.dark`, and exposed to Tailwind v4 through `@theme inline`.

| Token                                                  | Use                                                      |
| ------------------------------------------------------ | -------------------------------------------------------- |
| `background` / `card` / `popover` / `muted` / `accent` | Surfaces, from back to front                             |
| `foreground` / `muted-foreground`                      | Primary / secondary text (both pass AA on every surface) |
| `primary`                                              | The one accent: active nav icon, primary buttons, links  |
| `border`, `input`, `ring`                              | Lines, field borders, focus ring                         |
| `sidebar*`                                             | Sidebar surface and states                               |

### Semantic status tokens

| Token                                                            | Meaning                                                | Where                                     |
| ---------------------------------------------------------------- | ------------------------------------------------------ | ----------------------------------------- |
| `allowed`                                                        | Query/request was allowed                              | `ActionBadge`, chart series, bars         |
| `blocked`                                                        | Blocked by blocklist/policy                            | Badges, "Blocked %" KPI, top-blocked bars |
| `rewritten`                                                      | Answer rewritten (SafeSearch)                          | Badges, chart series                      |
| `error`                                                          | Engine/HTTP error, error log level                     | Badges, `ErrorState`                      |
| `warn`                                                           | Warning level, dropped live events, rate limits        | Badges, banners                           |
| `info`                                                           | Informational, admin role                              | Badges                                    |
| `online` / `offline` / `drift`                                   | Engine health                                          | Topbar pill, Engine KPI                   |
| `chart-allowed`, `chart-blocked`, `chart-rewritten`, `chart-1…5` | Chart fills (slightly more saturated than text tokens) | Recharts series, `BarList` bars           |

The text-strength tokens (`text-blocked` etc.) are tuned for ≥ 4.5:1 on `card` and `background`. Tinted backgrounds use `bg-<tone>/12` with a `border-<tone>/30` outline (`src/lib/status.ts` → `TONE_CLASSES`). Map values to tones only through `actionTone`, `levelTone`, `httpStatusTone` and `engineHealth`, never ad hoc.

### Type and spacing

- Sans: Inter / Segoe UI Variable / system. Mono: JetBrains Mono / Cascadia Mono / Consolas (system fonts only, nothing downloaded).
- Scale: page title `text-xl font-semibold`, card title `text-base`, body `text-sm`, meta `text-xs`, KPI values `text-2xl font-semibold tabular-nums`.
- Numbers in tables and KPIs use `.tabular` (tabular figures).
- Radius `0.5rem` (cards `rounded-xl`). Page gutter `px-4 sm:px-6`, section gap `space-y-6`, card padding 24 px, dense tables at 40 px rows.

## Components

| Component                                     | File                              | Notes                                                                                                                                                                |
| --------------------------------------------- | --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PageHeader`                                  | `components/data/page-header.tsx` | Title, description, right-aligned actions; wraps on mobile                                                                                                           |
| `StatCard`                                    | `stat-card.tsx`                   | KPI with optional icon, tone, hint and `delta` (`goodWhen` colours ↑/↓; the delta label is read by screen readers)                                                   |
| `TimeRangePicker`                             | `time-range-picker.tsx`           | Native radio group (1h/24h/7d/30d); arrow keys work                                                                                                                  |
| `DataTable`                                   | `data-table.tsx`                  | Server-side (TanStack Table): filters bar slot, column visibility, cursor pagination (Newest / Newer / Older), loading/empty/error states, keyboard-activatable rows |
| `VirtualTable`                                | `virtual-table.tsx`               | Native `<table>` virtualised with TanStack Virtual (spacer rows) for thousands of live rows                                                                          |
| `DomainCell`                                  | `cells.tsx`                       | Mono, truncates with a tooltip holding the full value, copy button on hover/focus                                                                                    |
| `ClientCell`                                  | `cells.tsx`                       | IP (links to the client page), MAC below, optional label                                                                                                             |
| `ActionBadge` / `ToneBadge`                   | `cells.tsx`                       | Dot + label pill in a semantic tone                                                                                                                                  |
| `BarList`                                     | `bar-list.tsx`                    | Ranked list with proportional bars: lighter and more accessible than a chart for top-N                                                                               |
| `TrafficChart`                                | `traffic-chart.tsx`               | Stacked allowed/rewritten/blocked area chart (Recharts via the shadcn chart wrapper), lazy-loaded                                                                    |
| `JsonViewer`                                  | `json-viewer.tsx`                 | Tinted read-only JSON, rendered as text nodes (no HTML injection), copy button                                                                                       |
| `DetailSheet`                                 | `detail-sheet.tsx`                | Right-side panel: key fields plus the raw event                                                                                                                      |
| `ConfirmDialog`                               | `confirm-dialog.tsx`              | Destructive confirmation; `confirmText` requires typing an exact value                                                                                               |
| `EmptyState` / `ErrorState` / `TableSkeleton` | `states.tsx`                      | The three non-data states                                                                                                                                            |
| `SegmentedLinks` / `SegmentedButtons`         | `segmented.tsx`                   | Tab-styled switchers that are honest about semantics (links vs toggle buttons)                                                                                       |

Primitives (`components/ui/*`) are shadcn/ui (Radix) in the new-york style, with `cn` from `@/lib/utils`.

### Management components (Step 5b)

| Component                                  | File                                     | Notes                                                                                                                                                                                                                     |
| ------------------------------------------ | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `FormField`                                | `components/data/form.tsx`               | Label, control, description and error wired with ids (`aria-describedby`, `aria-invalid`); a render prop receives the ids                                                                                                 |
| `SwitchRow`                                | `form.tsx`                               | A labelled switch with an explanation and an optional warning line                                                                                                                                                        |
| `SectionCard`                              | `form.tsx`                               | A card with title, description and right-aligned actions; every settings block uses it                                                                                                                                    |
| `SaveBar`                                  | `form.tsx`                               | Sticky "unsaved changes" bar with Discard / Save; shows the form's root (server) error                                                                                                                                    |
| `ReadOnlyBanner`                           | `form.tsx`                               | "Read-only — viewer" note on management pages; inputs are disabled via `<fieldset disabled>` and mutation buttons are hidden                                                                                              |
| `UnsavedChangesDialog` + `useUnsavedGuard` | `form.tsx`, `hooks/use-unsaved-guard.ts` | Router blocker for dirty forms plus the browser's beforeunload prompt                                                                                                                                                     |
| `InfoTip`                                  | `form.tsx`                               | Explains why a control is unavailable: a real, focusable button with a tooltip (never `tabIndex` on a span)                                                                                                               |
| `TagInput`                                 | `tag-input.tsx`                          | Editable token list (TLDs, keywords, hosts, ports): Enter/comma/paste to add, Backspace to remove, per-item validation                                                                                                    |
| `ScheduleEditor`                           | `schedule-editor.tsx`                    | Weekly allowed-time editor: a 7 × 48 grid with click-drag painting (pointer events; touch works) **and** an equivalent list/keyboard view; overlap and format problems are listed under it. Phones start in the list view |
| `SortableList`                             | `sortable-list.tsx`                      | Drag-and-drop reordering with up/down buttons as the keyboard alternative                                                                                                                                                 |
| `FileDrop`                                 | `file-drop.tsx`                          | Drag-and-drop file picker built on a real file input, with a size limit                                                                                                                                                   |
| `JobsIndicator`                            | `components/app/jobs-indicator.tsx`      | Topbar popover of running and recent blocklist jobs with progress (polls only while a job runs)                                                                                                                           |
| `MacAllowlistSection`                      | `components/app/mac-allowlist.tsx`       | Login device binding (v1 MAC allowlist) on the Users page                                                                                                                                                                 |

Form conventions:

- Every form uses react-hook-form with a zod schema that mirrors the API constraints.
- API 422 details are mapped onto fields with `applyApiErrors` (`lib/form-errors.ts`); anything unmatched goes to the form's root error.
- Submit buttons are disabled while pending. Success shows a toast; errors stay next to the field.
- Settings forms follow live changes (`values` + `keepDirtyValues`), so an edit made elsewhere updates untouched fields without overwriting the user's own edits.

Dangerous actions use `ConfirmDialog`. The riskiest ones require typing a word: `INTERCEPT` for TLS interception, `FULL` for the kill switch, the username to delete a user, and the source name to delete a source that has entries.

## Layout

- **Shell:** a collapsible sidebar (240 px, or 64 px icons-only with tooltips; the preference is remembered). Groups are Monitor / Protect / Network / Admin, then AI Analyst (disabled, "Soon") and Account. Below `md`, the sidebar becomes a sheet opened from the topbar.
- **Topbar:** the search / command palette trigger (Ctrl+K), the engine status pill (live, with a details popover), the theme toggle and the user menu (role, logout).
- **Responsive:** works from 360 px. Grids are `grid-cols-1` at the base so long identifiers can never widen a track. Low-priority table columns hide below `sm`/`md`/`lg`. E2E asserts there is no horizontal scroll at 390 px.
- **Admin-only** nav items are hidden for viewers. The server still enforces every permission.
