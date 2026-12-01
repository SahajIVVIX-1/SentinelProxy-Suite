import { zodResolver } from "@hookform/resolvers/zod";
import type { ColumnDef } from "@tanstack/react-table";
import {
    CheckCircle2,
    Database,
    FileUp,
    Globe,
    ListPlus,
    Loader2,
    MoreHorizontal,
    Pencil,
    Plus,
    RefreshCw,
    Search,
    ShieldBan,
    Trash2,
    XCircle,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { useSearchParams } from "react-router";
import { toast } from "sonner";
import { z } from "zod";
import { DomainCell, Mono, ToneBadge } from "@/components/data/cells";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import { DataTable } from "@/components/data/data-table";
import { FileDrop } from "@/components/data/file-drop";
import { SelectFilter, TextFilter } from "@/components/data/filter-controls";
import { FormField, ReadOnlyBanner, SectionCard } from "@/components/data/form";
import { PageHeader } from "@/components/data/page-header";
import { SegmentedLinks } from "@/components/data/segmented";
import { StatCard } from "@/components/data/stat-card";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/data/states";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from "@/components/ui/dialog";
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { errorMessage } from "@/lib/api/errors";
import { parseBulkDomains } from "@/lib/domain-parse";
import { applyApiErrors } from "@/lib/form-errors";
import { formatDateTime, formatNumber, formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useIsAdmin } from "@/queries/auth";
import {
    type AppliesTo,
    type Entry,
    type Source,
    useBlocklistStats,
    useCheckDomain,
    useEntries,
    useEntryMutations,
    useJobs,
    useSourceMutations,
    useSources,
} from "@/queries/manage";

const APPLIES: { value: AppliesTo; label: string }[] = [
    { value: "both", label: "DNS + proxy" },
    { value: "dns", label: "DNS only" },
    { value: "proxy", label: "Proxy only" },
];
const appliesLabel = (a: string) => APPLIES.find((x) => x.value === a)?.label ?? a;
const PAGE = 50;

export default function BlocklistsPage() {
    const [params] = useSearchParams();
    const tab = params.get("tab") === "entries" ? "entries" : "sources";
    const canEdit = useIsAdmin();
    useEffect(() => {
        document.title = "Blocklists · SentinelProxy";
    }, []);

    return (
        <div className="space-y-6">
            <PageHeader
                title="Blocklists"
                description="Domains blocked for DNS, the proxy, or both. An entry blocks the domain and every subdomain."
            />
            {canEdit ? null : <ReadOnlyBanner />}
            <StatsRow />
            <CheckDomainCard />
            <SegmentedLinks
                label="Blocklist view"
                active={tab}
                items={[
                    { value: "sources", label: "Sources", to: "/blocklists" },
                    { value: "entries", label: "Entries", to: "/blocklists?tab=entries" },
                ]}
            />
            {tab === "sources" ? <SourcesTab canEdit={canEdit} /> : <EntriesTab canEdit={canEdit} />}
        </div>
    );
}

function StatsRow() {
    const stats = useBlocklistStats();
    const sources = useSources();
    const s = stats.data;
    return (
        <section aria-label="Blocklist totals" className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
            <StatCard
                label="Entries"
                icon={<ShieldBan aria-hidden />}
                loading={stats.isPending}
                value={formatNumber(s?.total)}
                hint={s ? `${formatNumber(s.custom)} custom` : undefined}
            />
            <StatCard
                label="DNS + proxy"
                icon={<Globe aria-hidden />}
                loading={stats.isPending}
                value={formatNumber(s?.by_applies_to.both)}
                hint="apply to both"
            />
            <StatCard
                label="DNS / proxy only"
                icon={<Database aria-hidden />}
                loading={stats.isPending}
                value={
                    s
                        ? `${formatNumber(s.by_applies_to.dns ?? 0)} / ${formatNumber(s.by_applies_to.proxy ?? 0)}`
                        : "—"
                }
            />
            <StatCard
                label="Sources"
                icon={<ListPlus aria-hidden />}
                loading={sources.isPending}
                value={formatNumber(sources.data?.length)}
                hint={sources.data ? `${sources.data.filter((x) => x.enabled).length} enabled` : undefined}
            />
        </section>
    );
}

function CheckDomainCard() {
    const [draft, setDraft] = useState("");
    const [domain, setDomain] = useState("");
    const check = useCheckDomain(domain);
    const r = check.data;
    return (
        <SectionCard title="Check a domain" description="Is it blocked, and by which entry or source?">
            <form
                className="flex flex-wrap gap-2"
                onSubmit={(event) => {
                    event.preventDefault();
                    setDomain(draft.trim());
                }}
            >
                <Input
                    aria-label="Domain to check"
                    placeholder="ads.example.com"
                    className="max-w-sm font-mono"
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                />
                <Button type="submit" variant="outline" disabled={!draft.trim() || check.isFetching}>
                    {check.isFetching ? (
                        <Loader2 className="animate-spin" aria-hidden />
                    ) : (
                        <Search aria-hidden />
                    )}{" "}
                    Check
                </Button>
            </form>
            {check.isError ? (
                <p className="mt-3 text-sm text-blocked" role="alert">
                    {errorMessage(check.error)}
                </p>
            ) : null}
            {r ? (
                <div className="mt-4 space-y-3" data-testid="check-result" aria-live="polite">
                    <p className="flex flex-wrap items-center gap-2 text-sm">
                        <Mono className="font-medium">{r.domain}</Mono>
                        <ToneBadge
                            tone={r.blocked_dns ? "blocked" : "allowed"}
                            label={`DNS ${r.blocked_dns ? "blocked" : "allowed"}`}
                        />
                        <ToneBadge
                            tone={r.blocked_proxy ? "blocked" : "allowed"}
                            label={`Proxy ${r.blocked_proxy ? "blocked" : "allowed"}`}
                        />
                    </p>
                    {r.matches.length ? (
                        <ul className="space-y-1 text-sm">
                            {r.matches.map((m) => (
                                <li key={m.entry_id} className="flex flex-wrap items-center gap-2">
                                    {m.effective ? (
                                        <CheckCircle2 className="size-4 text-blocked" aria-hidden />
                                    ) : (
                                        <XCircle className="size-4 text-muted-foreground" aria-hidden />
                                    )}
                                    <Mono>{m.domain}</Mono>
                                    <span className="text-muted-foreground">
                                        {m.source_name ? `from source “${m.source_name}”` : "custom entry"} ·{" "}
                                        {appliesLabel(m.applies_to)}
                                        {m.effective ? "" : " · source disabled, not applied"}
                                    </span>
                                </li>
                            ))}
                        </ul>
                    ) : (
                        <p className="text-sm text-muted-foreground">
                            No blocklist entry covers this domain.
                        </p>
                    )}
                </div>
            ) : null}
        </SectionCard>
    );
}

// ------------------------------------------------------------------ sources

function SourcesTab({ canEdit }: { canEdit: boolean }) {
    const sources = useSources();
    const jobs = useJobs();
    const m = useSourceMutations();
    const [editing, setEditing] = useState<Source | "new" | null>(null);
    const [importing, setImporting] = useState<Source | null>(null);
    const [deleting, setDeleting] = useState<Source | null>(null);
    const activeJob = (id: number) =>
        jobs.data?.items.find((j) => j.source_id === id && (j.status === "queued" || j.status === "running"));

    if (sources.isPending) return <TableSkeleton rows={4} />;
    if (sources.isError) return <ErrorState error={sources.error} onRetry={() => void sources.refetch()} />;
    const items = sources.data;

    return (
        <section aria-label="Sources" className="space-y-3">
            {canEdit ? (
                <div className="flex justify-end">
                    <Button onClick={() => setEditing("new")}>
                        <Plus aria-hidden /> Add source
                    </Button>
                </div>
            ) : null}
            {items.length === 0 ? (
                <EmptyState
                    title="No sources yet"
                    description="A source is a list you sync from a URL (e.g. a public hosts file) or import from a file."
                    action={
                        canEdit ? <Button onClick={() => setEditing("new")}>Add a source</Button> : undefined
                    }
                />
            ) : (
                <div className="overflow-hidden rounded-lg border bg-card">
                    <Table aria-label="Blocklist sources">
                        <TableHeader className="bg-muted/40">
                            <TableRow className="hover:bg-transparent">
                                {["Source", "Applies to", "Entries", "Last sync", "Enabled", ""].map((h) => (
                                    <TableHead
                                        key={h || "actions"}
                                        className={cn(
                                            "h-9 text-xs font-medium tracking-wide text-muted-foreground uppercase",
                                            (h === "Applies to" || h === "Last sync") &&
                                                "hidden sm:table-cell",
                                        )}
                                    >
                                        {h || <span className="sr-only">Actions</span>}
                                    </TableHead>
                                ))}
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {items.map((s) => {
                                const job = activeJob(s.id);
                                return (
                                    <TableRow key={s.id}>
                                        <TableCell className="max-w-[11rem] py-2.5 sm:max-w-80">
                                            <p className="font-medium">{s.name}</p>
                                            <p
                                                className="truncate font-mono text-xs text-muted-foreground"
                                                title={s.url ?? undefined}
                                            >
                                                {s.url ?? "Imported file"}
                                                {s.refresh_interval_hours
                                                    ? ` · every ${s.refresh_interval_hours} h`
                                                    : ""}
                                            </p>
                                        </TableCell>
                                        <TableCell className="hidden sm:table-cell">
                                            {appliesLabel(s.applies_to)}
                                        </TableCell>
                                        <TableCell className="tabular">
                                            {formatNumber(s.entry_count)}
                                        </TableCell>
                                        <TableCell className="hidden text-sm sm:table-cell">
                                            {job ? (
                                                <span className="flex min-w-32 flex-col gap-1">
                                                    <span className="flex items-center gap-1.5 text-primary">
                                                        <Loader2
                                                            className="size-3.5 animate-spin"
                                                            aria-hidden
                                                        />{" "}
                                                        {job.status}…
                                                    </span>
                                                    <Progress
                                                        value={Math.round(job.progress * 100)}
                                                        aria-label={`${s.name} progress`}
                                                    />
                                                </span>
                                            ) : s.last_status === "failed" ? (
                                                <span
                                                    className="text-blocked"
                                                    title={s.last_error ?? undefined}
                                                >
                                                    Failed · {formatRelative(s.last_synced_at)}
                                                </span>
                                            ) : s.last_synced_at ? (
                                                <span title={formatDateTime(s.last_synced_at)}>
                                                    {formatRelative(s.last_synced_at)}
                                                </span>
                                            ) : (
                                                <span className="text-muted-foreground">Never</span>
                                            )}
                                        </TableCell>
                                        <TableCell>
                                            <Switch
                                                checked={s.enabled}
                                                disabled={!canEdit || m.update.isPending}
                                                aria-label={`${s.enabled ? "Disable" : "Enable"} ${s.name}`}
                                                onCheckedChange={(enabled) =>
                                                    m.update.mutate(
                                                        { id: s.id, body: { enabled } },
                                                        {
                                                            onSuccess: () =>
                                                                toast.success(
                                                                    `${s.name} ${enabled ? "enabled" : "disabled"}`,
                                                                ),
                                                            onError: (e) => toast.error(errorMessage(e)),
                                                        },
                                                    )
                                                }
                                            />
                                        </TableCell>
                                        <TableCell className="text-right">
                                            {canEdit ? (
                                                <DropdownMenu>
                                                    <DropdownMenuTrigger asChild>
                                                        <Button
                                                            variant="ghost"
                                                            size="icon"
                                                            aria-label={`Actions for ${s.name}`}
                                                        >
                                                            <MoreHorizontal aria-hidden />
                                                        </Button>
                                                    </DropdownMenuTrigger>
                                                    <DropdownMenuContent align="end">
                                                        {s.url ? (
                                                            <DropdownMenuItem
                                                                disabled={!!job}
                                                                onSelect={() =>
                                                                    m.sync.mutate(s.id, {
                                                                        onSuccess: () =>
                                                                            toast.success(
                                                                                `Sync of ${s.name} started`,
                                                                            ),
                                                                        onError: (e) =>
                                                                            toast.error(errorMessage(e)),
                                                                    })
                                                                }
                                                            >
                                                                <RefreshCw aria-hidden /> Sync now
                                                            </DropdownMenuItem>
                                                        ) : null}
                                                        <DropdownMenuItem
                                                            disabled={!!job}
                                                            onSelect={() => setImporting(s)}
                                                        >
                                                            <FileUp aria-hidden /> Import file
                                                        </DropdownMenuItem>
                                                        <DropdownMenuItem onSelect={() => setEditing(s)}>
                                                            <Pencil aria-hidden /> Edit
                                                        </DropdownMenuItem>
                                                        <DropdownMenuSeparator />
                                                        <DropdownMenuItem
                                                            variant="destructive"
                                                            onSelect={() => setDeleting(s)}
                                                        >
                                                            <Trash2 aria-hidden /> Delete
                                                        </DropdownMenuItem>
                                                    </DropdownMenuContent>
                                                </DropdownMenu>
                                            ) : null}
                                        </TableCell>
                                    </TableRow>
                                );
                            })}
                        </TableBody>
                    </Table>
                </div>
            )}
            {editing ? (
                <SourceDialog source={editing === "new" ? null : editing} onClose={() => setEditing(null)} />
            ) : null}
            {importing ? <ImportDialog source={importing} onClose={() => setImporting(null)} /> : null}
            <ConfirmDialog
                open={!!deleting}
                onOpenChange={(open) => !open && setDeleting(null)}
                title={`Delete ${deleting?.name ?? "source"}?`}
                description={
                    deleting?.entry_count
                        ? `Its ${formatNumber(deleting.entry_count)} entries are removed too. This cannot be undone.`
                        : "The source is removed. This cannot be undone."
                }
                confirmText={deleting?.entry_count ? deleting.name : undefined}
                confirmLabel="Delete source"
                pending={m.remove.isPending}
                onConfirm={() =>
                    deleting &&
                    m.remove.mutate(deleting.id, {
                        onSuccess: () => {
                            toast.success(`${deleting.name} deleted`);
                            setDeleting(null);
                        },
                    })
                }
            />
        </section>
    );
}

const sourceSchema = z.object({
    name: z.string().trim().min(1, "Enter a name").max(64),
    url: z
        .string()
        .trim()
        .max(2048)
        .refine(
            (v) => !v || /^https?:\/\/\S+$/i.test(v),
            "Use an http(s) URL, or leave empty for file imports",
        ),
    applies_to: z.enum(["dns", "proxy", "both"]),
    format: z.enum(["hosts", "domains", "adblock"]),
    refresh: z
        .string()
        .refine((v) => !v || (/^\d+$/.test(v) && +v >= 1 && +v <= 720), "1–720 hours, or empty for manual"),
});
type SourceForm = z.infer<typeof sourceSchema>;

function SourceDialog({ source, onClose }: { source: Source | null; onClose: () => void }) {
    const m = useSourceMutations();
    const form = useForm<SourceForm>({
        resolver: zodResolver(sourceSchema),
        defaultValues: {
            name: source?.name ?? "",
            url: source?.url ?? "",
            applies_to: (source?.applies_to as AppliesTo) ?? "both",
            format: (source?.format as SourceForm["format"]) ?? "hosts",
            refresh: source?.refresh_interval_hours ? String(source.refresh_interval_hours) : "",
        },
    });
    const pending = m.create.isPending || m.update.isPending;
    const submit = form.handleSubmit((v) => {
        const body = {
            name: v.name,
            url: v.url || null,
            applies_to: v.applies_to,
            format: v.format,
            refresh_interval_hours: v.refresh ? Number(v.refresh) : null,
            enabled: source?.enabled ?? true,
        };
        const handlers = {
            onSuccess: () => {
                toast.success(source ? "Source updated" : "Source added");
                onClose();
            },
            onError: (e: unknown) =>
                applyApiErrors(e, form.setError, ["name", "url", "applies_to", "format", "refresh"], {
                    refresh_interval_hours: "refresh",
                }),
        };
        if (source) m.update.mutate({ id: source.id, body }, handlers);
        else m.create.mutate(body, handlers);
    });
    const e = form.formState.errors;
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>{source ? `Edit ${source.name}` : "Add a source"}</DialogTitle>
                    <DialogDescription>
                        Sync a list from a URL on a schedule, or leave the URL empty and import a file.
                    </DialogDescription>
                </DialogHeader>
                <form onSubmit={submit} noValidate className="grid gap-4" id="source-form">
                    {e.root ? (
                        <p role="alert" className="text-sm text-blocked">
                            {e.root.message}
                        </p>
                    ) : null}
                    <FormField label="Name" error={e.name?.message}>
                        {(p) => (
                            <Input
                                id={p.id}
                                aria-invalid={p.invalid}
                                aria-describedby={p.describedBy}
                                {...form.register("name")}
                            />
                        )}
                    </FormField>
                    <FormField
                        label="List URL"
                        optional
                        error={e.url?.message}
                        description="Downloads are checked against private addresses (SSRF guard)."
                    >
                        {(p) => (
                            <Input
                                id={p.id}
                                className="font-mono"
                                placeholder="https://…/hosts"
                                aria-invalid={p.invalid}
                                aria-describedby={p.describedBy}
                                {...form.register("url")}
                            />
                        )}
                    </FormField>
                    <div className="grid gap-4 sm:grid-cols-3">
                        <FormField label="Applies to" error={e.applies_to?.message}>
                            {(p) => (
                                <Controller
                                    control={form.control}
                                    name="applies_to"
                                    render={({ field }) => (
                                        <Select value={field.value} onValueChange={field.onChange}>
                                            <SelectTrigger id={p.id} className="w-full">
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                {APPLIES.map((a) => (
                                                    <SelectItem key={a.value} value={a.value}>
                                                        {a.label}
                                                    </SelectItem>
                                                ))}
                                            </SelectContent>
                                        </Select>
                                    )}
                                />
                            )}
                        </FormField>
                        <FormField label="Format" error={e.format?.message}>
                            {(p) => (
                                <Controller
                                    control={form.control}
                                    name="format"
                                    render={({ field }) => (
                                        <Select value={field.value} onValueChange={field.onChange}>
                                            <SelectTrigger id={p.id} className="w-full">
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                {[
                                                    ["hosts", "Hosts file"],
                                                    ["domains", "Domain list"],
                                                    ["adblock", "Adblock"],
                                                ].map(([f, label]) => (
                                                    <SelectItem key={f} value={f!}>
                                                        {label}
                                                    </SelectItem>
                                                ))}
                                            </SelectContent>
                                        </Select>
                                    )}
                                />
                            )}
                        </FormField>
                        <FormField label="Refresh (hours)" optional error={e.refresh?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    inputMode="numeric"
                                    placeholder="manual"
                                    aria-invalid={p.invalid}
                                    {...form.register("refresh")}
                                />
                            )}
                        </FormField>
                    </div>
                </form>
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        Cancel
                    </Button>
                    <Button type="submit" form="source-form" disabled={pending}>
                        {pending ? <Loader2 className="animate-spin" aria-hidden /> : null}
                        {source ? "Save" : "Add source"}
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}

function ImportDialog({ source, onClose }: { source: Source; onClose: () => void }) {
    const m = useSourceMutations();
    const jobs = useJobs();
    const [file, setFile] = useState<File | null>(null);
    const [jobId, setJobId] = useState<string | null>(null);
    const job = jobs.data?.items.find((j) => j.id === jobId) ?? (jobId ? m.importFile.data : undefined);
    const finished = job && (job.status === "succeeded" || job.status === "failed");
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>Import into {source.name}</DialogTitle>
                    <DialogDescription>
                        The file replaces this source's entries; imports run in the background.
                    </DialogDescription>
                </DialogHeader>
                {jobId && job ? (
                    <div className="space-y-3" aria-live="polite" data-testid="import-progress">
                        <p className="flex items-center gap-2 text-sm font-medium">
                            {job.status === "succeeded" ? (
                                <CheckCircle2 className="size-4 text-allowed" aria-hidden />
                            ) : job.status === "failed" ? (
                                <XCircle className="size-4 text-blocked" aria-hidden />
                            ) : (
                                <Loader2 className="size-4 animate-spin text-primary" aria-hidden />
                            )}
                            {job.status === "succeeded"
                                ? "Import finished"
                                : job.status === "failed"
                                  ? "Import failed"
                                  : `Importing (${job.status})…`}
                        </p>
                        <Progress
                            value={finished ? 100 : Math.round(job.progress * 100)}
                            aria-label="Import progress"
                        />
                        {job.status === "succeeded" ? (
                            <p className="text-sm text-muted-foreground">
                                {formatNumber(Number(job.counts.added ?? 0))} added ·{" "}
                                {formatNumber(Number(job.counts.removed ?? 0))} removed ·{" "}
                                {formatNumber(Number(job.counts.invalid ?? 0))} invalid lines skipped
                            </p>
                        ) : null}
                        {job.error ? <p className="text-sm text-blocked">{job.error}</p> : null}
                    </div>
                ) : (
                    <FileDrop file={file} onFile={setFile} disabled={m.importFile.isPending} />
                )}
                {m.importFile.isError ? (
                    <p role="alert" className="text-sm text-blocked">
                        {errorMessage(m.importFile.error)}
                    </p>
                ) : null}
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        {jobId ? "Close" : "Cancel"}
                    </Button>
                    {jobId ? null : (
                        <Button
                            disabled={!file || m.importFile.isPending}
                            onClick={() =>
                                file &&
                                m.importFile.mutate(
                                    { id: source.id, file },
                                    {
                                        onSuccess: (j) => setJobId(j.id),
                                        onError: (e) => toast.error(errorMessage(e)),
                                    },
                                )
                            }
                        >
                            {m.importFile.isPending ? (
                                <Loader2 className="animate-spin" aria-hidden />
                            ) : (
                                <FileUp aria-hidden />
                            )}
                            Import
                        </Button>
                    )}
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}

// ------------------------------------------------------------------ entries

function EntriesTab({ canEdit }: { canEdit: boolean }) {
    const [params, setParams] = useSearchParams();
    const q = params.get("q") ?? "";
    const applies = (params.get("applies_to") as AppliesTo | null) ?? undefined;
    const origin = params.get("origin") ?? "";
    const offset = Number(params.get("offset") ?? 0) || 0;
    const sources = useSources();
    const query = useMemo(
        () => ({
            q: q || undefined,
            applies_to: applies,
            custom: origin === "custom" ? true : undefined,
            source_id: origin && origin !== "custom" ? Number(origin) : undefined,
            limit: PAGE,
            offset,
        }),
        [q, applies, origin, offset],
    );
    const entries = useEntries(query);
    const m = useEntryMutations();
    const [selected, setSelected] = useState<Set<number>>(new Set());
    const [adding, setAdding] = useState(false);
    const [confirmRemove, setConfirmRemove] = useState(false);
    const names = new Map((sources.data ?? []).map((s) => [s.id, s.name]));
    const items = entries.data?.items;
    const total = entries.data?.total ?? 0;

    const set = (patch: Record<string, string | null>) => {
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

    const selectable = (items ?? []).filter((e) => e.source_id === null);
    const allSelected = selectable.length > 0 && selectable.every((e) => selected.has(e.id));
    const columns: ColumnDef<Entry, unknown>[] = [
        ...(canEdit
            ? [
                  {
                      id: "select",
                      enableHiding: false,
                      size: 36,
                      header: () => (
                          <Checkbox
                              aria-label="Select all custom entries on this page"
                              checked={allSelected}
                              onCheckedChange={(v) =>
                                  setSelected(v ? new Set(selectable.map((e) => e.id)) : new Set())
                              }
                          />
                      ),
                      cell: ({ row }: { row: { original: Entry } }) =>
                          row.original.source_id === null ? (
                              <Checkbox
                                  aria-label={`Select ${row.original.domain}`}
                                  checked={selected.has(row.original.id)}
                                  onClick={(e) => e.stopPropagation()}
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
                  } satisfies ColumnDef<Entry, unknown>,
              ]
            : []),
        {
            id: "domain",
            header: "Domain",
            enableHiding: false,
            cell: ({ row }) => <DomainCell domain={row.original.domain} />,
        },
        { id: "applies", header: "Applies to", cell: ({ row }) => appliesLabel(row.original.applies_to) },
        {
            id: "origin",
            header: "Origin",
            cell: ({ row }) =>
                row.original.source_id === null ? (
                    <ToneBadge tone="info" label="custom" />
                ) : (
                    <span className="text-muted-foreground">
                        {names.get(row.original.source_id) ?? `source ${row.original.source_id}`}
                    </span>
                ),
        },
        {
            id: "comment",
            header: "Comment",
            cell: ({ row }) => <span className="text-muted-foreground">{row.original.comment || "—"}</span>,
        },
        {
            id: "added",
            header: "Added",
            cell: ({ row }) => (
                <span className="whitespace-nowrap text-muted-foreground">
                    {formatRelative(row.original.created_at)}
                </span>
            ),
        },
    ];

    return (
        <section aria-label="Entries" className="space-y-3">
            {canEdit ? (
                <div className="flex flex-wrap items-center justify-end gap-2">
                    {selected.size ? (
                        <Button variant="destructive" onClick={() => setConfirmRemove(true)}>
                            <Trash2 aria-hidden /> Remove {selected.size} selected
                        </Button>
                    ) : null}
                    <Button onClick={() => setAdding(true)}>
                        <ListPlus aria-hidden /> Add entries
                    </Button>
                </div>
            ) : null}
            <DataTable
                label="Blocklist entries"
                columns={columns}
                data={items}
                getRowId={(r) => String(r.id)}
                loading={entries.isPending}
                fetching={entries.isFetching && !entries.isPending}
                error={entries.error}
                onRetry={() => void entries.refetch()}
                empty={{
                    title: q || applies || origin ? "No entries match" : "No entries yet",
                    description:
                        q || applies || origin
                            ? "Try another search or filter."
                            : "Add domains by hand, or add a source.",
                }}
                filters={
                    <>
                        <TextFilter
                            label="Search domains"
                            placeholder="Search domains"
                            value={q}
                            onCommit={(v) => set({ q: v })}
                            mono
                            className="w-full min-[480px]:w-56"
                        />
                        <SelectFilter
                            label="Applies to"
                            allLabel="DNS and proxy"
                            value={applies}
                            onChange={(v) => set({ applies_to: v })}
                            options={APPLIES}
                        />
                        <SelectFilter
                            label="Origin"
                            allLabel="All origins"
                            value={origin || undefined}
                            onChange={(v) => set({ origin: v })}
                            options={[
                                { value: "custom", label: "Custom entries" },
                                ...(sources.data ?? []).map((s) => ({ value: String(s.id), label: s.name })),
                            ]}
                            className="w-44"
                        />
                    </>
                }
                toolbar={
                    <span className="tabular text-xs text-muted-foreground">
                        {formatNumber(total)} entries
                    </span>
                }
                pagination={{
                    page: Math.floor(offset / PAGE) + 1,
                    hasPrev: offset > 0,
                    hasNext: offset + PAGE < total,
                    onNext: () => set({ offset: String(offset + PAGE) }),
                    onPrev: () => set({ offset: offset - PAGE > 0 ? String(offset - PAGE) : null }),
                    onFirst: () => set({ offset: null }),
                }}
            />
            {adding ? <BulkAddDialog onClose={() => setAdding(false)} /> : null}
            <ConfirmDialog
                open={confirmRemove}
                onOpenChange={setConfirmRemove}
                title={`Remove ${selected.size} entr${selected.size === 1 ? "y" : "ies"}?`}
                description="Only custom entries can be removed here; source entries come and go with their source."
                confirmLabel="Remove"
                pending={m.remove.isPending}
                onConfirm={() =>
                    m.remove.mutate(
                        { ids: [...selected] },
                        {
                            onSuccess: (r) => {
                                toast.success(
                                    `${formatNumber(r.removed)} removed${r.not_found ? ` · ${r.not_found} not found` : ""}`,
                                );
                                setSelected(new Set());
                                setConfirmRemove(false);
                            },
                            onError: (e) => toast.error(errorMessage(e)),
                        },
                    )
                }
            />
        </section>
    );
}

function BulkAddDialog({ onClose }: { onClose: () => void }) {
    const m = useEntryMutations();
    const [text, setText] = useState("");
    const [applies, setApplies] = useState<AppliesTo>("both");
    const [comment, setComment] = useState("");
    const parsed = useMemo(() => parseBulkDomains(text), [text]);
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent className="sm:max-w-2xl">
                <DialogHeader>
                    <DialogTitle>Add entries</DialogTitle>
                    <DialogDescription>
                        Paste domains, hosts-file lines (<Mono>0.0.0.0 ads.example</Mono>) or adblock rules (
                        <Mono>||ads.example^</Mono>). Comments are ignored.
                    </DialogDescription>
                </DialogHeader>
                <Textarea
                    aria-label="Domains to add"
                    className="min-h-40 font-mono text-xs"
                    placeholder={"ads.example.com\n0.0.0.0 tracker.example\n||pixel.example^"}
                    value={text}
                    onChange={(e) => setText(e.target.value)}
                />
                <div className="grid gap-3 sm:grid-cols-[12rem_1fr]">
                    <Select value={applies} onValueChange={(v) => setApplies(v as AppliesTo)}>
                        <SelectTrigger aria-label="Applies to" className="w-full">
                            <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                            {APPLIES.map((a) => (
                                <SelectItem key={a.value} value={a.value}>
                                    {a.label}
                                </SelectItem>
                            ))}
                        </SelectContent>
                    </Select>
                    <Input
                        aria-label="Comment"
                        placeholder="Comment (optional)"
                        maxLength={200}
                        value={comment}
                        onChange={(e) => setComment(e.target.value)}
                    />
                </div>
                {text.trim() ? (
                    <div
                        className="space-y-2 rounded-md border bg-muted/30 p-3 text-sm"
                        data-testid="bulk-preview"
                        aria-live="polite"
                    >
                        <p>
                            <span className="font-medium text-allowed">
                                {formatNumber(parsed.domains.length)} valid
                            </span>
                            {parsed.duplicates ? ` · ${parsed.duplicates} duplicate lines` : ""}
                            {parsed.ignored ? ` · ${parsed.ignored} comments/ignored` : ""}
                            {parsed.invalid.length ? (
                                <span className="text-blocked"> · {parsed.invalid.length} invalid</span>
                            ) : null}
                        </p>
                        {parsed.domains.length ? (
                            <p className="line-clamp-2 font-mono text-xs text-muted-foreground">
                                {parsed.domains.slice(0, 12).join(", ")}
                                {parsed.domains.length > 12 ? ` … +${parsed.domains.length - 12}` : ""}
                            </p>
                        ) : null}
                        {parsed.invalid.length ? (
                            <ul className="max-h-28 space-y-0.5 overflow-y-auto text-xs text-blocked">
                                {parsed.invalid.slice(0, 20).map((i) => (
                                    <li key={`${i.line}-${i.text}`}>
                                        Line {i.line}: <Mono>{i.text}</Mono> — {i.reason}
                                    </li>
                                ))}
                            </ul>
                        ) : null}
                    </div>
                ) : null}
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        Cancel
                    </Button>
                    <Button
                        disabled={!parsed.domains.length || m.add.isPending}
                        onClick={() =>
                            m.add.mutate(
                                { domains: parsed.domains, applies_to: applies, comment },
                                {
                                    onSuccess: (r) => {
                                        toast.success(
                                            `${formatNumber(r.added)} added · ${formatNumber(r.duplicates)} already listed${r.invalid ? ` · ${r.invalid} rejected` : ""}`,
                                        );
                                        onClose();
                                    },
                                    onError: (e) => toast.error(errorMessage(e)),
                                },
                            )
                        }
                    >
                        {m.add.isPending ? (
                            <Loader2 className="animate-spin" aria-hidden />
                        ) : (
                            <Plus aria-hidden />
                        )}
                        Add {formatNumber(parsed.domains.length)} domain
                        {parsed.domains.length === 1 ? "" : "s"}
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}
