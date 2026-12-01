import { zodResolver } from "@hookform/resolvers/zod";
import type { ColumnDef } from "@tanstack/react-table";
import { Check, CircleHelp, Loader2, Sparkles, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { useSearchParams } from "react-router";
import { toast } from "sonner";
import { z } from "zod";
import { DomainCell, Mono, ToneBadge } from "@/components/data/cells";
import { DataTable } from "@/components/data/data-table";
import { SelectFilter } from "@/components/data/filter-controls";
import {
    FormField,
    ReadOnlyBanner,
    SaveBar,
    SectionCard,
    UnsavedChangesDialog,
} from "@/components/data/form";
import { PageHeader } from "@/components/data/page-header";
import { ErrorState, TableSkeleton } from "@/components/data/states";
import { TagInput } from "@/components/data/tag-input";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useLiveChannel } from "@/hooks/use-live-channel";
import { useUnsavedGuard } from "@/hooks/use-unsaved-guard";
import { errorMessage } from "@/lib/api/errors";
import type { Suggestion } from "@/lib/api/types";
import { applyApiErrors } from "@/lib/form-errors";
import { formatDateTime, formatNumber, formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useIsAdmin } from "@/queries/auth";
import {
    type AdaptiveSettings,
    type AppliesTo,
    type EvaluateResult,
    useAdaptiveMutations,
    useAdaptiveSettings,
    useSuggestions,
} from "@/queries/manage";

const REASON_LABEL: Record<string, string> = {
    nxdomainSpike: "NXDOMAIN burst",
    suspiciousTld: "Suspicious TLD",
    trackerPattern: "Tracker keyword",
};
const PAGE = 50;

export default function AdaptivePage() {
    const canEdit = useIsAdmin();
    useEffect(() => {
        document.title = "Adaptive · SentinelProxy";
    }, []);
    return (
        <div className="space-y-6">
            <PageHeader
                title="Adaptive blocking"
                description="Domains the analyzer flags from live DNS traffic. Nothing is blocked until an admin accepts a suggestion."
            />
            {canEdit ? null : <ReadOnlyBanner />}
            <SuggestionsSection canEdit={canEdit} />
            <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
                <SettingsSection canEdit={canEdit} />
                <EvaluateSection />
            </div>
        </div>
    );
}

function SuggestionsSection({ canEdit }: { canEdit: boolean }) {
    const [params, setParams] = useSearchParams();
    const status = (params.get("status") ?? "pending") as "pending" | "accepted" | "dismissed" | "all";
    const offset = Number(params.get("offset") ?? 0) || 0;
    const suggestions = useSuggestions({
        status: status === "all" ? undefined : status,
        limit: PAGE,
        offset,
    });
    const m = useAdaptiveMutations();
    const [selected, setSelected] = useState<Set<number>>(new Set());
    const [appliesTo, setAppliesTo] = useState<AppliesTo>("both");
    const [busy, setBusy] = useState(false);
    // Domains announced on the `adaptive` channel get a short highlight.
    const live = useLiveChannel<{ new_suggestions?: string[] }>(["adaptive"], { capacity: 50 });
    // Everything announced since this page opened counts as new.
    const fresh = useMemo(
        () => new Set(live.events.flatMap((e) => e.data.new_suggestions ?? [])),
        [live.events],
    );

    const items = suggestions.data?.items;
    const total = suggestions.data?.total ?? 0;
    const pending = (items ?? []).filter((s) => s.status === "pending");
    const setParam = (patch: Record<string, string | null>) => {
        setSelected(new Set());
        setParams((p) => {
            const n = new URLSearchParams(p);
            for (const [k, v] of Object.entries(patch)) {
                if (v) n.set(k, v);
                else n.delete(k);
            }
            if (!("offset" in patch)) n.delete("offset");
            return n;
        });
    };

    const bulk = async (action: "accept" | "dismiss") => {
        setBusy(true);
        let ok = 0;
        let failed = 0;
        for (const id of selected) {
            try {
                if (action === "accept") await m.accept.mutateAsync({ id, applies_to: appliesTo });
                else await m.dismiss.mutateAsync(id);
                ok += 1;
            } catch {
                failed += 1;
            }
        }
        setBusy(false);
        setSelected(new Set());
        const verb = action === "accept" ? "accepted (added to the blocklist)" : "dismissed";
        if (failed) toast.warning(`${ok} ${verb}, ${failed} failed`);
        else toast.success(`${ok} suggestion${ok === 1 ? "" : "s"} ${verb}`);
    };

    const columns: ColumnDef<Suggestion, unknown>[] = [
        ...(canEdit
            ? [
                  {
                      id: "select",
                      enableHiding: false,
                      header: () => (
                          <Checkbox
                              aria-label="Select all pending suggestions on this page"
                              checked={pending.length > 0 && pending.every((s) => selected.has(s.id))}
                              onCheckedChange={(v) =>
                                  setSelected(v ? new Set(pending.map((s) => s.id)) : new Set())
                              }
                          />
                      ),
                      cell: ({ row }: { row: { original: Suggestion } }) =>
                          row.original.status === "pending" ? (
                              <Checkbox
                                  aria-label={`Select ${row.original.domain}`}
                                  checked={selected.has(row.original.id)}
                                  onCheckedChange={(v) =>
                                      setSelected((s) => {
                                          const n = new Set(s);
                                          if (v) n.add(row.original.id);
                                          else n.delete(row.original.id);
                                          return n;
                                      })
                                  }
                              />
                          ) : null,
                  } satisfies ColumnDef<Suggestion, unknown>,
              ]
            : []),
        {
            id: "domain",
            header: "Domain",
            enableHiding: false,
            cell: ({ row }) => (
                <span className="inline-flex items-center gap-2">
                    <DomainCell domain={row.original.domain} />
                    {fresh.has(row.original.domain) ? <ToneBadge tone="info" label="new" /> : null}
                </span>
            ),
        },
        {
            id: "reasons",
            header: "Reasons",
            cell: ({ row }) => (
                <span className="flex flex-wrap gap-1">
                    {row.original.reasons.map((r) => (
                        <ToneBadge
                            key={r}
                            tone={
                                r === "nxdomainSpike" ? "error" : r === "suspiciousTld" ? "warn" : "rewritten"
                            }
                            label={REASON_LABEL[r] ?? r}
                        />
                    ))}
                </span>
            ),
        },
        {
            id: "score",
            header: "Score",
            cell: ({ row }) => <span className="tabular font-medium">{row.original.score}</span>,
        },
        {
            id: "count",
            header: "Hits",
            cell: ({ row }) => <span className="tabular">{formatNumber(row.original.count)}</span>,
        },
        {
            id: "seen",
            header: "First / last seen",
            cell: ({ row }) => (
                <span
                    className="text-xs whitespace-nowrap text-muted-foreground"
                    title={`${formatDateTime(row.original.first_seen)} → ${formatDateTime(row.original.last_seen)}`}
                >
                    {formatRelative(row.original.first_seen)} · {formatRelative(row.original.last_seen)}
                </span>
            ),
        },
        {
            id: "status",
            header: "Status",
            cell: ({ row }) => (
                <ToneBadge
                    tone={
                        row.original.status === "accepted"
                            ? "blocked"
                            : row.original.status === "dismissed"
                              ? "neutral"
                              : "info"
                    }
                    label={row.original.status}
                />
            ),
        },
    ];

    return (
        <section aria-labelledby="suggestions-heading" className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 id="suggestions-heading" className="flex items-center gap-2 text-base font-semibold">
                    <Sparkles className="size-4 text-primary" aria-hidden /> Suggestions
                </h2>
                {canEdit && selected.size ? (
                    <fieldset className="flex flex-wrap items-center gap-2">
                        <legend className="sr-only">Bulk actions</legend>
                        <span className="text-sm text-muted-foreground">{selected.size} selected</span>
                        <Select value={appliesTo} onValueChange={(v) => setAppliesTo(v as AppliesTo)}>
                            <SelectTrigger size="sm" className="w-36" aria-label="Block for">
                                <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                                <SelectItem value="both">DNS + proxy</SelectItem>
                                <SelectItem value="dns">DNS only</SelectItem>
                                <SelectItem value="proxy">Proxy only</SelectItem>
                            </SelectContent>
                        </Select>
                        <Button size="sm" disabled={busy} onClick={() => void bulk("accept")}>
                            {busy ? <Loader2 className="animate-spin" aria-hidden /> : <Check aria-hidden />}{" "}
                            Accept
                        </Button>
                        <Button
                            size="sm"
                            variant="outline"
                            disabled={busy}
                            onClick={() => void bulk("dismiss")}
                        >
                            <X aria-hidden /> Dismiss
                        </Button>
                    </fieldset>
                ) : null}
            </div>
            <DataTable
                label="Adaptive suggestions"
                columns={columns}
                data={items}
                getRowId={(r) => String(r.id)}
                loading={suggestions.isPending}
                fetching={suggestions.isFetching && !suggestions.isPending}
                error={suggestions.error}
                onRetry={() => void suggestions.refetch()}
                empty={{
                    title: status === "pending" ? "No pending suggestions" : "Nothing here",
                    description:
                        status === "pending"
                            ? "The analyzer flags tracker keywords, suspicious TLDs and NXDOMAIN bursts as queries arrive."
                            : undefined,
                }}
                filters={
                    <SelectFilter
                        label="Status"
                        allLabel="Pending"
                        value={status === "pending" ? undefined : status}
                        onChange={(v) => setParam({ status: v || null })}
                        options={[
                            { value: "accepted", label: "Accepted" },
                            { value: "dismissed", label: "Dismissed" },
                            { value: "all", label: "All" },
                        ]}
                    />
                }
                toolbar={
                    <span className="tabular text-xs text-muted-foreground">{formatNumber(total)} total</span>
                }
                pagination={{
                    page: Math.floor(offset / PAGE) + 1,
                    hasPrev: offset > 0,
                    hasNext: offset + PAGE < total,
                    onNext: () => setParam({ offset: String(offset + PAGE) }),
                    onPrev: () => setParam({ offset: offset - PAGE > 0 ? String(offset - PAGE) : null }),
                    onFirst: () => setParam({ offset: null }),
                }}
            />
        </section>
    );
}

const TLD = /^[a-z0-9-]{2,63}$/;
const KEYWORD = /^[a-z0-9]{2,32}$/;
const settingsSchema = z.object({
    nxdomain_window_minutes: z.coerce
        .number()
        .int()
        .min(1, "At least 1 minute")
        .max(1440, "At most 1440 minutes (a day)"),
    nxdomain_threshold: z.coerce.number().int().min(1, "At least 1").max(10000, "At most 10,000"),
    suspicious_tlds: z.array(z.string().regex(TLD)).max(500),
    tracker_keywords: z.array(z.string().regex(KEYWORD)).max(500),
});
type SettingsForm = z.infer<typeof settingsSchema>;
const FIELDS = [
    "nxdomain_window_minutes",
    "nxdomain_threshold",
    "suspicious_tlds",
    "tracker_keywords",
] as const;

function SettingsSection({ canEdit }: { canEdit: boolean }) {
    const settings = useAdaptiveSettings();
    if (settings.isPending) return <TableSkeleton rows={5} columns={2} />;
    if (settings.isError)
        return <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />;
    return <SettingsFormCard initial={settings.data} canEdit={canEdit} />;
}

function SettingsFormCard({ initial, canEdit }: { initial: AdaptiveSettings; canEdit: boolean }) {
    const m = useAdaptiveMutations();
    const defaults: SettingsForm = useMemo(
        () => ({
            nxdomain_window_minutes: initial.nxdomain_window_minutes ?? 10,
            nxdomain_threshold: initial.nxdomain_threshold ?? 20,
            suspicious_tlds: initial.suspicious_tlds ?? [],
            tracker_keywords: initial.tracker_keywords ?? [],
        }),
        [initial],
    );
    const form = useForm<SettingsForm, unknown, SettingsForm>({
        resolver: zodResolver(settingsSchema) as never,
        values: defaults,
        resetOptions: { keepDirtyValues: true },
    });
    const dirty = form.formState.isDirty;
    const blocker = useUnsavedGuard(dirty);
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.settings.mutate(v, {
            onSuccess: (saved) => {
                form.reset({ ...defaults, ...saved } as SettingsForm);
                toast.success("Adaptive settings saved");
            },
            onError: (err) => applyApiErrors(err, form.setError, FIELDS),
        }),
    );
    return (
        <SectionCard title="Detection settings" description="Applied to new traffic immediately.">
            <form onSubmit={submit} noValidate className="grid gap-5">
                <fieldset disabled={!canEdit} className="grid min-w-0 grid-cols-1 gap-5 disabled:opacity-90">
                    <div className="grid gap-4 sm:grid-cols-2">
                        <FormField
                            label="NXDOMAIN window (minutes)"
                            error={e.nxdomain_window_minutes?.message}
                        >
                            {(p) => (
                                <Input
                                    id={p.id}
                                    inputMode="numeric"
                                    aria-invalid={p.invalid}
                                    aria-describedby={p.describedBy}
                                    {...form.register("nxdomain_window_minutes")}
                                />
                            )}
                        </FormField>
                        <FormField
                            label="NXDOMAIN threshold"
                            error={e.nxdomain_threshold?.message}
                            description="Answers within the window that trigger a suggestion."
                        >
                            {(p) => (
                                <Input
                                    id={p.id}
                                    inputMode="numeric"
                                    aria-invalid={p.invalid}
                                    aria-describedby={p.describedBy}
                                    {...form.register("nxdomain_threshold")}
                                />
                            )}
                        </FormField>
                    </div>
                    <FormField
                        label="Suspicious TLDs"
                        error={e.suspicious_tlds?.message}
                        description="Matched against the last label only (e.g. zip matches evil.zip, never zip.example.com)."
                    >
                        {(p) => (
                            <Controller
                                control={form.control}
                                name="suspicious_tlds"
                                render={({ field }) => (
                                    <TagInput
                                        id={p.id}
                                        describedBy={p.describedBy}
                                        label="Suspicious TLDs"
                                        value={field.value}
                                        onChange={field.onChange}
                                        disabled={!canEdit}
                                        placeholder="zip, top, xyz"
                                        normalize={(v) => v.trim().toLowerCase().replace(/^\./, "")}
                                        validate={(v) => (TLD.test(v) ? null : "letters, digits or hyphens")}
                                    />
                                )}
                            />
                        )}
                    </FormField>
                    <FormField
                        label="Tracker keywords"
                        error={e.tracker_keywords?.message}
                        description="Whole label tokens: 'ads' matches my-ads.example, never downloads.example."
                    >
                        {(p) => (
                            <Controller
                                control={form.control}
                                name="tracker_keywords"
                                render={({ field }) => (
                                    <TagInput
                                        id={p.id}
                                        describedBy={p.describedBy}
                                        label="Tracker keywords"
                                        value={field.value}
                                        onChange={field.onChange}
                                        disabled={!canEdit}
                                        placeholder="ads, track, pixel"
                                        validate={(v) => (KEYWORD.test(v) ? null : "2–32 letters or digits")}
                                    />
                                )}
                            />
                        )}
                    </FormField>
                </fieldset>
                {canEdit ? (
                    <SaveBar
                        dirty={dirty}
                        pending={m.settings.isPending}
                        onReset={() => form.reset()}
                        error={e.root?.message}
                    />
                ) : null}
            </form>
            <UnsavedChangesDialog blocker={blocker} />
        </SectionCard>
    );
}

function EvaluateSection() {
    const m = useAdaptiveMutations();
    const [domain, setDomain] = useState("");
    const result: EvaluateResult | undefined = m.evaluate.data;
    return (
        <SectionCard title="Test a domain" description="See which heuristics would flag it, and why.">
            <form
                className="flex flex-wrap gap-2"
                onSubmit={(event) => {
                    event.preventDefault();
                    if (domain.trim()) m.evaluate.mutate(domain.trim());
                }}
            >
                <Input
                    aria-label="Domain to test"
                    placeholder="ads.example.xyz"
                    className="max-w-xs font-mono"
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                />
                <Button type="submit" variant="outline" disabled={!domain.trim() || m.evaluate.isPending}>
                    {m.evaluate.isPending ? (
                        <Loader2 className="animate-spin" aria-hidden />
                    ) : (
                        <CircleHelp aria-hidden />
                    )}{" "}
                    Test
                </Button>
            </form>
            {m.evaluate.isError ? (
                <p role="alert" className="mt-3 text-sm text-blocked">
                    {errorMessage(m.evaluate.error)}
                </p>
            ) : null}
            {result ? (
                <div className="mt-4 space-y-3" aria-live="polite" data-testid="evaluate-result">
                    <p className="flex flex-wrap items-center gap-2 text-sm">
                        <Mono className="font-medium">{result.domain}</Mono>
                        {result.already_blocked ? (
                            <ToneBadge tone="blocked" label="already blocklisted" />
                        ) : result.would_suggest ? (
                            <ToneBadge tone="warn" label="would be suggested" />
                        ) : (
                            <ToneBadge tone="allowed" label="no static rule matches" />
                        )}
                        {result.suggestion_status ? (
                            <ToneBadge tone="info" label={`suggestion ${result.suggestion_status}`} />
                        ) : null}
                    </p>
                    <ul className="space-y-2">
                        {result.rules.map((r) => (
                            <li key={r.rule} className="flex gap-2 text-sm">
                                <span
                                    className={cn(
                                        "mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full",
                                        r.matched === true
                                            ? "bg-warn/15 text-warn"
                                            : r.matched === false
                                              ? "bg-muted text-muted-foreground"
                                              : "bg-info/15 text-info",
                                    )}
                                    aria-hidden
                                >
                                    {r.matched === true ? (
                                        <Check className="size-3" />
                                    ) : r.matched === false ? (
                                        <X className="size-3" />
                                    ) : (
                                        "~"
                                    )}
                                </span>
                                <span>
                                    <span className="font-medium">{REASON_LABEL[r.rule] ?? r.rule}</span>
                                    <span className="sr-only">
                                        {r.matched === true
                                            ? " matches"
                                            : r.matched === false
                                              ? " does not match"
                                              : " depends on live traffic"}
                                    </span>
                                    <span className="block text-xs text-muted-foreground">{r.detail}</span>
                                </span>
                            </li>
                        ))}
                    </ul>
                </div>
            ) : null}
        </SectionCard>
    );
}
