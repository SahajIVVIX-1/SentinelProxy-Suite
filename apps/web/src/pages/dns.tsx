import { zodResolver } from "@hookform/resolvers/zod";
import { Activity, Loader2, Lock, Plus, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { ClientAccessSection } from "@/components/app/client-access";
import { Mono, ToneBadge } from "@/components/data/cells";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import {
    FormField,
    ReadOnlyBanner,
    SaveBar,
    SectionCard,
    SwitchRow,
    UnsavedChangesDialog,
} from "@/components/data/form";
import { PageHeader } from "@/components/data/page-header";
import { SortableList } from "@/components/data/sortable-list";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/data/states";
import { Button } from "@/components/ui/button";
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useUnsavedGuard } from "@/hooks/use-unsaved-guard";
import { errorMessage } from "@/lib/api/errors";
import { applyApiErrors } from "@/lib/form-errors";
import { formatMs } from "@/lib/format";
import { useIsAdmin } from "@/queries/auth";
import {
    type DnsSettings,
    type Rewrite,
    type Upstream,
    type UpstreamTestResult,
    useDnsSettings,
    useGatewaySettings,
    useNetworkMutations,
    useSafeSearch,
    useUpstreams,
} from "@/queries/manage";

export default function DnsPage() {
    const canEdit = useIsAdmin();
    useEffect(() => {
        document.title = "DNS · SentinelProxy";
    }, []);
    return (
        <div className="space-y-6">
            <PageHeader
                title="DNS"
                description="The filtering DNS server, its upstream resolvers and SafeSearch rewrites."
            />
            {canEdit ? null : <ReadOnlyBanner />}
            <SettingsSection canEdit={canEdit} />
            <ClientAccessSection canEdit={canEdit} />
            <UpstreamsSection canEdit={canEdit} />
            <SafeSearchSection canEdit={canEdit} />
        </div>
    );
}

// ------------------------------------------------------------------ settings

const settingsSchema = z
    .object({
        enabled: z.boolean(),
        listen_port: z.coerce.number().int().min(1, "1–65535").max(65535, "1–65535"),
        block_response: z.enum(["nxdomain", "null_ip", "block_page"]),
        query_logging: z.boolean(),
        cache_enabled: z.boolean(),
        cache_max_entries: z.coerce.number().int().min(0).max(1_000_000, "At most 1,000,000"),
        cache_min_ttl_seconds: z.coerce.number().int().min(0).max(86_400, "At most a day"),
        cache_max_ttl_seconds: z.coerce.number().int().min(0).max(604_800, "At most a week"),
    })
    .refine((v) => v.cache_max_ttl_seconds >= v.cache_min_ttl_seconds, {
        path: ["cache_max_ttl_seconds"],
        message: "Must be at least the minimum TTL",
    });
type SettingsForm = z.infer<typeof settingsSchema>;
const SETTINGS_FIELDS = [
    "enabled",
    "listen_port",
    "block_response",
    "query_logging",
    "cache_enabled",
    "cache_max_entries",
    "cache_min_ttl_seconds",
    "cache_max_ttl_seconds",
] as const;

function SettingsSection({ canEdit }: { canEdit: boolean }) {
    const settings = useDnsSettings();
    if (settings.isPending) return <TableSkeleton rows={4} columns={2} />;
    if (settings.isError)
        return <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />;
    return <SettingsCard initial={settings.data} canEdit={canEdit} />;
}

function SettingsCard({ initial, canEdit }: { initial: DnsSettings; canEdit: boolean }) {
    const m = useNetworkMutations();
    // block_page needs the gateway on 80/443 (the API refuses it otherwise)
    const standardPorts = useGatewaySettings().data?.use_standard_ports ?? false;
    const values = useMemo(() => ({ ...initial }) as SettingsForm, [initial]);
    const form = useForm<SettingsForm, unknown, SettingsForm>({
        resolver: zodResolver(settingsSchema) as never,
        values,
        resetOptions: { keepDirtyValues: true },
    });
    const dirty = form.formState.isDirty;
    const blocker = useUnsavedGuard(dirty);
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.dnsSettings.mutate(v, {
            onSuccess: (saved) => {
                form.reset(saved as SettingsForm);
                toast.success("DNS settings saved");
            },
            onError: (err) => applyApiErrors(err, form.setError, SETTINGS_FIELDS),
        }),
    );
    return (
        <SectionCard title="DNS server" description="Changes reach the engine within a second.">
            <form onSubmit={submit} noValidate>
                <fieldset disabled={!canEdit} className="grid min-w-0 grid-cols-1 gap-5 lg:grid-cols-2">
                    <div className="divide-y rounded-lg border px-4 py-1">
                        <Controller
                            control={form.control}
                            name="enabled"
                            render={({ field }) => (
                                <SwitchRow
                                    label="DNS server"
                                    description="Answer DNS queries on this host."
                                    checked={field.value}
                                    onCheckedChange={field.onChange}
                                    disabled={!canEdit}
                                />
                            )}
                        />
                        <Controller
                            control={form.control}
                            name="query_logging"
                            render={({ field }) => (
                                <SwitchRow
                                    label="Query logging"
                                    description="Report queries to the API (Logs, Live, statistics)."
                                    checked={field.value}
                                    onCheckedChange={field.onChange}
                                    disabled={!canEdit}
                                />
                            )}
                        />
                        <Controller
                            control={form.control}
                            name="cache_enabled"
                            render={({ field }) => (
                                <SwitchRow
                                    label="Answer cache"
                                    description="Serve repeated queries from memory."
                                    checked={field.value}
                                    onCheckedChange={field.onChange}
                                    disabled={!canEdit}
                                />
                            )}
                        />
                    </div>
                    <div className="grid gap-4 sm:grid-cols-2">
                        <FormField label="Listen port" error={e.listen_port?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    inputMode="numeric"
                                    aria-invalid={p.invalid}
                                    aria-describedby={p.describedBy}
                                    {...form.register("listen_port")}
                                />
                            )}
                        </FormField>
                        <FormField
                            label="Blocked answer"
                            error={e.block_response?.message}
                            description={
                                standardPorts
                                    ? undefined
                                    : "The block page needs the dashboard gateway on the standard ports 80/443 (System → Dashboard gateway): browsers only connect there."
                            }
                        >
                            {(p) => (
                                <Controller
                                    control={form.control}
                                    name="block_response"
                                    render={({ field }) => (
                                        <Select
                                            value={field.value}
                                            onValueChange={field.onChange}
                                            disabled={!canEdit}
                                        >
                                            <SelectTrigger id={p.id} className="w-full">
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                <SelectItem
                                                    value="block_page"
                                                    disabled={!standardPorts && field.value !== "block_page"}
                                                >
                                                    {standardPorts
                                                        ? "Block page (server IP)"
                                                        : "Block page (needs ports 80/443)"}
                                                </SelectItem>
                                                <SelectItem value="nxdomain">NXDOMAIN</SelectItem>
                                                <SelectItem value="null_ip">0.0.0.0 / ::</SelectItem>
                                            </SelectContent>
                                        </Select>
                                    )}
                                />
                            )}
                        </FormField>
                        <FormField label="Cache size (entries)" error={e.cache_max_entries?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    inputMode="numeric"
                                    aria-invalid={p.invalid}
                                    {...form.register("cache_max_entries")}
                                />
                            )}
                        </FormField>
                        <div className="grid grid-cols-2 gap-3">
                            <FormField label="Min TTL (s)" error={e.cache_min_ttl_seconds?.message}>
                                {(p) => (
                                    <Input
                                        id={p.id}
                                        inputMode="numeric"
                                        aria-invalid={p.invalid}
                                        {...form.register("cache_min_ttl_seconds")}
                                    />
                                )}
                            </FormField>
                            <FormField label="Max TTL (s)" error={e.cache_max_ttl_seconds?.message}>
                                {(p) => (
                                    <Input
                                        id={p.id}
                                        inputMode="numeric"
                                        aria-invalid={p.invalid}
                                        {...form.register("cache_max_ttl_seconds")}
                                    />
                                )}
                            </FormField>
                        </div>
                    </div>
                </fieldset>
                {canEdit ? (
                    <SaveBar
                        dirty={dirty}
                        pending={m.dnsSettings.isPending}
                        onReset={() => form.reset()}
                        error={e.root?.message}
                    />
                ) : null}
            </form>
            <UnsavedChangesDialog blocker={blocker} />
        </SectionCard>
    );
}

// ------------------------------------------------------------------ upstreams

function UpstreamsSection({ canEdit }: { canEdit: boolean }) {
    const upstreams = useUpstreams();
    const m = useNetworkMutations();
    const [order, setOrder] = useState<Upstream[] | null>(null);
    const [adding, setAdding] = useState(false);
    const [deleting, setDeleting] = useState<Upstream | null>(null);
    const [results, setResults] = useState<Record<number, UpstreamTestResult | "pending" | string>>({});
    const items = order ?? upstreams.data ?? [];

    const reorder = (next: Upstream[]) => {
        setOrder(next);
        m.reorderUpstreams.mutate(
            next.map((u) => u.id),
            {
                onSuccess: () => toast.success("Failover order saved"),
                onError: (err) => toast.error(errorMessage(err)),
                onSettled: () => setOrder(null),
            },
        );
    };

    const test = (u: Upstream) => {
        setResults((r) => ({ ...r, [u.id]: "pending" }));
        m.testUpstream.mutate(u.id, {
            onSuccess: (res) => setResults((r) => ({ ...r, [u.id]: res })),
            onError: (err) => setResults((r) => ({ ...r, [u.id]: errorMessage(err) })),
        });
    };

    return (
        <SectionCard
            title="Upstream resolvers"
            description="Tried in this order; the next one is used when one fails. Drag to reorder, or use the arrows."
            actions={
                canEdit ? (
                    <Button size="sm" onClick={() => setAdding(true)}>
                        <Plus aria-hidden /> Add upstream
                    </Button>
                ) : null
            }
        >
            {upstreams.isPending ? (
                <TableSkeleton rows={3} />
            ) : upstreams.isError ? (
                <ErrorState error={upstreams.error} onRetry={() => void upstreams.refetch()} />
            ) : items.length === 0 ? (
                <EmptyState
                    title="No upstreams"
                    description="Without an upstream the DNS server cannot resolve anything."
                    className="border-0"
                />
            ) : (
                <SortableList
                    label="Upstream resolvers in failover order"
                    items={items}
                    getId={(u) => u.id}
                    getLabel={(u) => u.name}
                    disabled={!canEdit || m.reorderUpstreams.isPending}
                    onReorder={reorder}
                    render={(u) => {
                        const r = results[u.id];
                        return (
                            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                                <div className="min-w-40 flex-1">
                                    <p className="text-sm font-medium" data-testid="upstream-name">
                                        {u.name}
                                    </p>
                                    <p className="font-mono text-xs text-muted-foreground">
                                        {u.address}:{u.port} · {u.protocol.toUpperCase()}
                                    </p>
                                </div>
                                <div className="min-w-32 text-xs" aria-live="polite">
                                    {r === "pending" ? (
                                        <span className="inline-flex items-center gap-1 text-muted-foreground">
                                            <Loader2 className="size-3 animate-spin" aria-hidden /> Testing…
                                        </span>
                                    ) : typeof r === "string" ? (
                                        <span className="text-blocked">{r}</span>
                                    ) : r ? (
                                        <span
                                            className={r.ok ? "text-allowed" : "text-blocked"}
                                            title={r.answers.join(", ")}
                                        >
                                            {r.ok
                                                ? `${r.rcode} in ${formatMs(r.latency_ms)}`
                                                : (r.error ?? r.rcode)}
                                        </span>
                                    ) : null}
                                </div>
                                {canEdit ? (
                                    <>
                                        <Button
                                            type="button"
                                            variant="outline"
                                            size="sm"
                                            onClick={() => test(u)}
                                            disabled={r === "pending" || u.protocol !== "udp"}
                                        >
                                            <Activity aria-hidden /> Test
                                        </Button>
                                        <Switch
                                            checked={u.enabled}
                                            aria-label={`${u.enabled ? "Disable" : "Enable"} ${u.name}`}
                                            onCheckedChange={(enabled) =>
                                                m.updateUpstream.mutate(
                                                    { id: u.id, body: { enabled } },
                                                    { onError: (err) => toast.error(errorMessage(err)) },
                                                )
                                            }
                                        />
                                        <Button
                                            type="button"
                                            variant="ghost"
                                            size="icon"
                                            aria-label={`Delete ${u.name}`}
                                            onClick={() => setDeleting(u)}
                                        >
                                            <Trash2 aria-hidden />
                                        </Button>
                                    </>
                                ) : (
                                    <ToneBadge
                                        tone={u.enabled ? "allowed" : "neutral"}
                                        label={u.enabled ? "enabled" : "disabled"}
                                    />
                                )}
                            </div>
                        );
                    }}
                />
            )}
            {adding ? (
                <UpstreamDialog
                    onClose={() => setAdding(false)}
                    nextPriority={(items.at(-1)?.priority ?? 0) + 10}
                />
            ) : null}
            <ConfirmDialog
                open={!!deleting}
                onOpenChange={(open) => !open && setDeleting(null)}
                title={`Delete ${deleting?.name}?`}
                description={`${deleting?.address}:${deleting?.port} is removed from the failover list.`}
                confirmLabel="Delete upstream"
                pending={m.deleteUpstream.isPending}
                onConfirm={() =>
                    deleting &&
                    m.deleteUpstream.mutate(deleting.id, {
                        onSuccess: () => {
                            toast.success(`${deleting.name} deleted`);
                            setDeleting(null);
                        },
                    })
                }
            />
        </SectionCard>
    );
}

const upstreamSchema = z.object({
    name: z.string().trim().min(1, "Enter a name").max(64),
    address: z
        .string()
        .trim()
        .refine(
            (v) => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || /^[0-9a-f:]+$/i.test(v),
            "An IPv4 or IPv6 address",
        ),
    port: z.coerce.number().int().min(1).max(65535),
});
type UpstreamForm = z.infer<typeof upstreamSchema>;

function UpstreamDialog({ onClose, nextPriority }: { onClose: () => void; nextPriority: number }) {
    const m = useNetworkMutations();
    const form = useForm<UpstreamForm, unknown, UpstreamForm>({
        resolver: zodResolver(upstreamSchema) as never,
        defaultValues: { name: "", address: "", port: 53 },
    });
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.createUpstream.mutate(
            { ...v, protocol: "udp", enabled: true, priority: nextPriority, selected: false },
            {
                onSuccess: () => {
                    toast.success(`${v.name} added`);
                    onClose();
                },
                onError: (err) => applyApiErrors(err, form.setError, ["name", "address", "port"]),
            },
        ),
    );
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>Add an upstream</DialogTitle>
                    <DialogDescription>
                        Plain DNS over UDP. It is added at the end of the failover list.
                    </DialogDescription>
                </DialogHeader>
                <form id="upstream-form" onSubmit={submit} noValidate className="grid gap-4">
                    {e.root ? (
                        <p role="alert" className="text-sm text-blocked">
                            {e.root.message}
                        </p>
                    ) : null}
                    <FormField label="Name" error={e.name?.message}>
                        {(p) => (
                            <Input
                                id={p.id}
                                placeholder="Quad9"
                                aria-invalid={p.invalid}
                                {...form.register("name")}
                            />
                        )}
                    </FormField>
                    <div className="grid grid-cols-[1fr_7rem] gap-3">
                        <FormField label="Address" error={e.address?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    className="font-mono"
                                    placeholder="9.9.9.9"
                                    aria-invalid={p.invalid}
                                    {...form.register("address")}
                                />
                            )}
                        </FormField>
                        <FormField label="Port" error={e.port?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    inputMode="numeric"
                                    aria-invalid={p.invalid}
                                    {...form.register("port")}
                                />
                            )}
                        </FormField>
                    </div>
                </form>
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        Cancel
                    </Button>
                    <Button type="submit" form="upstream-form" disabled={m.createUpstream.isPending}>
                        {m.createUpstream.isPending ? <Loader2 className="animate-spin" aria-hidden /> : null}{" "}
                        Add
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}

// ------------------------------------------------------------------ SafeSearch

const PROVIDERS: [RegExp, string][] = [
    [/google/, "Google"],
    [/youtube/, "YouTube"],
    [/bing/, "Bing"],
    [/duckduckgo/, "DuckDuckGo"],
    [/pixabay/, "Pixabay"],
];

export function rewriteProvider(r: Pick<Rewrite, "host" | "target" | "builtin">): string {
    if (!r.builtin) return "Custom";
    const text = `${r.target} ${r.host}`;
    return PROVIDERS.find(([re]) => re.test(text))?.[1] ?? "Other";
}

function SafeSearchSection({ canEdit }: { canEdit: boolean }) {
    const safesearch = useSafeSearch();
    const m = useNetworkMutations();
    const [adding, setAdding] = useState(false);
    const [deleting, setDeleting] = useState<Rewrite | null>(null);
    const groups = useMemo(() => {
        const map = new Map<string, Rewrite[]>();
        for (const r of safesearch.data?.rewrites ?? []) {
            const key = rewriteProvider(r);
            map.set(key, [...(map.get(key) ?? []), r]);
        }
        return [...map.entries()].sort(([a], [b]) =>
            a === "Custom" ? 1 : b === "Custom" ? -1 : a.localeCompare(b),
        );
    }, [safesearch.data]);

    if (safesearch.isPending) return <TableSkeleton rows={4} />;
    if (safesearch.isError)
        return <ErrorState error={safesearch.error} onRetry={() => void safesearch.refetch()} />;

    return (
        <SectionCard
            title="SafeSearch"
            description="Rewrites search engines to their filtered versions for devices whose profile enables SafeSearch."
            actions={
                canEdit ? (
                    <Button size="sm" variant="outline" onClick={() => setAdding(true)}>
                        <Plus aria-hidden /> Custom rewrite
                    </Button>
                ) : null
            }
        >
            <div className="mb-4 rounded-lg border px-4 py-1">
                <SwitchRow
                    label="SafeSearch rewrites"
                    description="Master switch. Profiles still decide which devices get them."
                    checked={safesearch.data.enabled}
                    disabled={!canEdit || m.safeSearch.isPending}
                    onCheckedChange={(enabled) =>
                        m.safeSearch.mutate(enabled, {
                            onSuccess: () => toast.success(`SafeSearch ${enabled ? "on" : "off"}`),
                            onError: (err) => toast.error(errorMessage(err)),
                        })
                    }
                />
            </div>
            <div className="space-y-5">
                {groups.map(([provider, rewrites]) => (
                    <details
                        key={provider}
                        className="group rounded-lg border"
                        open={provider === "Custom" || rewrites.length <= 6}
                    >
                        <summary className="flex cursor-pointer items-center justify-between gap-2 px-4 py-2.5 text-sm font-medium">
                            <span>
                                {provider}{" "}
                                <span className="font-normal text-muted-foreground">
                                    · {rewrites.length} host{rewrites.length === 1 ? "" : "s"}
                                </span>
                            </span>
                            <span className="text-xs text-muted-foreground group-open:hidden">Show</span>
                        </summary>
                        <Table aria-label={`${provider} rewrites`} className="table-fixed">
                            <TableHeader>
                                <TableRow className="hover:bg-transparent">
                                    {(
                                        [
                                            ["Host", "w-[40%]"],
                                            ["Rewritten to", "w-[38%]"],
                                            ["Enabled", "w-[10%]"],
                                            ["", "w-[12%]"],
                                        ] as const
                                    ).map(([h, width]) => (
                                        <TableHead
                                            key={h || "actions"}
                                            className={`${width} text-xs font-medium tracking-wide text-muted-foreground uppercase`}
                                        >
                                            {h || <span className="sr-only">Actions</span>}
                                        </TableHead>
                                    ))}
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {rewrites.map((r) => (
                                    <TableRow key={r.id}>
                                        <TableCell>
                                            <Mono>{r.host}</Mono>
                                        </TableCell>
                                        <TableCell>
                                            <Mono className="text-muted-foreground">{r.target}</Mono>
                                        </TableCell>
                                        <TableCell>
                                            <Switch
                                                checked={r.enabled}
                                                disabled={!canEdit}
                                                aria-label={`${r.enabled ? "Disable" : "Enable"} rewrite for ${r.host}`}
                                                onCheckedChange={(enabled) =>
                                                    m.updateRewrite.mutate(
                                                        { id: r.id, body: { enabled } },
                                                        { onError: (err) => toast.error(errorMessage(err)) },
                                                    )
                                                }
                                            />
                                        </TableCell>
                                        <TableCell className="text-right">
                                            {!canEdit ? null : r.builtin ? (
                                                <span
                                                    className="inline-flex items-center gap-1 text-xs text-muted-foreground"
                                                    title="Built-in rewrites can be disabled, not deleted"
                                                >
                                                    <Lock className="size-3" aria-hidden /> built-in
                                                </span>
                                            ) : (
                                                <Button
                                                    variant="ghost"
                                                    size="icon"
                                                    aria-label={`Delete rewrite for ${r.host}`}
                                                    onClick={() => setDeleting(r)}
                                                >
                                                    <Trash2 aria-hidden />
                                                </Button>
                                            )}
                                        </TableCell>
                                    </TableRow>
                                ))}
                            </TableBody>
                        </Table>
                    </details>
                ))}
            </div>
            {adding ? <RewriteDialog onClose={() => setAdding(false)} /> : null}
            <ConfirmDialog
                open={!!deleting}
                onOpenChange={(open) => !open && setDeleting(null)}
                title={`Delete the rewrite for ${deleting?.host}?`}
                confirmLabel="Delete"
                pending={m.deleteRewrite.isPending}
                onConfirm={() =>
                    deleting &&
                    m.deleteRewrite.mutate(deleting.id, {
                        onSuccess: () => {
                            toast.success("Rewrite deleted");
                            setDeleting(null);
                        },
                    })
                }
            />
        </SectionCard>
    );
}

const HOST = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const rewriteSchema = z.object({
    host: z.string().trim().toLowerCase().regex(HOST, "A host name like search.example"),
    target: z.string().trim().toLowerCase().regex(HOST, "A host name like safe.search.example"),
    comment: z.string().max(200),
});
type RewriteForm = z.infer<typeof rewriteSchema>;

function RewriteDialog({ onClose }: { onClose: () => void }) {
    const m = useNetworkMutations();
    const form = useForm<RewriteForm>({
        resolver: zodResolver(rewriteSchema),
        defaultValues: { host: "", target: "", comment: "" },
    });
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.createRewrite.mutate(
            { ...v, enabled: true },
            {
                onSuccess: () => {
                    toast.success("Rewrite added");
                    onClose();
                },
                onError: (err) => applyApiErrors(err, form.setError, ["host", "target", "comment"]),
            },
        ),
    );
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>Custom SafeSearch rewrite</DialogTitle>
                    <DialogDescription>
                        Queries for the host are answered with the target's addresses (exact host match).
                    </DialogDescription>
                </DialogHeader>
                <form id="rewrite-form" onSubmit={submit} noValidate className="grid gap-4">
                    {e.root ? (
                        <p role="alert" className="text-sm text-blocked">
                            {e.root.message}
                        </p>
                    ) : null}
                    <FormField label="Host" error={e.host?.message}>
                        {(p) => (
                            <Input
                                id={p.id}
                                className="font-mono"
                                placeholder="www.search.example"
                                aria-invalid={p.invalid}
                                {...form.register("host")}
                            />
                        )}
                    </FormField>
                    <FormField label="Rewritten to" error={e.target?.message}>
                        {(p) => (
                            <Input
                                id={p.id}
                                className="font-mono"
                                placeholder="safe.search.example"
                                aria-invalid={p.invalid}
                                {...form.register("target")}
                            />
                        )}
                    </FormField>
                    <FormField label="Comment" optional error={e.comment?.message}>
                        {(p) => <Input id={p.id} {...form.register("comment")} />}
                    </FormField>
                </form>
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        Cancel
                    </Button>
                    <Button type="submit" form="rewrite-form" disabled={m.createRewrite.isPending}>
                        {m.createRewrite.isPending ? <Loader2 className="animate-spin" aria-hidden /> : null}{" "}
                        Add rewrite
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}
