import type { ColumnDef } from "@tanstack/react-table";
import { Download, FilterX } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Navigate, useParams } from "react-router";
import { ActionBadge, ClientCell, DomainCell, Mono, ToneBadge } from "@/components/data/cells";
import { DataTable } from "@/components/data/data-table";
import { DetailSheet, type DetailField } from "@/components/data/detail-sheet";
import { SelectFilter, SinceFilter, TextFilter } from "@/components/data/filter-controls";
import { PageHeader } from "@/components/data/page-header";
import { Button } from "@/components/ui/button";
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SegmentedLinks } from "@/components/data/segmented";
import { useUrlFilters } from "@/hooks/use-url-state";
import { PAGE_SIZE, sinceToFrom } from "@/lib/log-query";
import type { CertLog, DnsLog, EngineLog, LogKind, ProxyLog } from "@/lib/api/types";
import { formatBytes, formatDateTime, formatMs, formatTime } from "@/lib/format";
import { httpStatusTone, levelTone } from "@/lib/status";
import { useIsAdmin } from "@/queries/auth";
import { useLogs } from "@/queries/monitor";

const KINDS: { value: LogKind; label: string }[] = [
    { value: "dns", label: "DNS" },
    { value: "proxy", label: "Proxy" },
    { value: "certs", label: "Certificates" },
    { value: "engine", label: "Engine" },
];

/** URL keys per log kind (all map 1:1 to API query params, except `since`). */
export const FILTER_KEYS: Record<LogKind, readonly string[]> = {
    dns: ["since", "client_ip", "client_mac", "domain", "action", "qtype", "reason"],
    proxy: ["since", "client_ip", "client_mac", "domain", "action", "method", "reason"],
    certs: ["since", "domain"],
    engine: ["since", "level", "component", "q"],
};

const ACTIONS = {
    dns: ["allowed", "blocked", "rewritten", "error"],
    proxy: ["allowed", "blocked", "error"],
};

function isKind(value: string | undefined): value is LogKind {
    return KINDS.some((k) => k.value === value);
}

export default function LogsPage() {
    const { kind: kindParam } = useParams();
    if (!isKind(kindParam)) return <Navigate to={`/logs/dns${window.location.search}`} replace />;
    return <LogsView key={kindParam} kind={kindParam} />;
}

function LogsView({ kind }: { kind: LogKind }) {
    const isAdmin = useIsAdmin();
    const { values, set, reset, params } = useUrlFilters([...FILTER_KEYS[kind], "cursor"]);
    const cursor = params.get("cursor");
    const filterValues = useMemo(() => {
        const out: Record<string, string | undefined> = {};
        for (const key of FILTER_KEYS[kind]) out[key] = (values as Record<string, string | undefined>)[key];
        return out;
    }, [values, kind]);
    const filterKey = JSON.stringify(filterValues);
    // `since` stays relative in the key; useLogs resolves it to `from` when it fetches.
    const query = useMemo(
        () => ({ ...filterValues, cursor: cursor ?? undefined, limit: PAGE_SIZE }),
        [filterValues, cursor],
    );
    const logs = useLogs(kind, query);
    // Cursors of the pages before this one ("Newer"), reset whenever the filters change.
    const [nav, setNav] = useState<{ key: string; stack: string[] }>({ key: filterKey, stack: [] });
    const history = nav.key === filterKey ? nav.stack : [];
    const setHistory = (update: (stack: string[]) => string[]) =>
        setNav((n) => ({ key: filterKey, stack: update(n.key === filterKey ? n.stack : []) }));
    const [selected, setSelected] = useState<unknown>(null);

    useEffect(() => {
        document.title = `${KINDS.find((k) => k.value === kind)?.label} logs · SentinelProxy`;
    }, [kind]);

    const setFilter = useCallback((key: string) => (value: string) => set({ [key]: value }), [set]);
    const anyFilter = Object.values(filterValues).some(Boolean);
    const page = history.length + 1;

    const columns = COLUMNS[kind] as ColumnDef<unknown, unknown>[];
    const exportUrl = (format: "csv" | "ndjson") => {
        const p = new URLSearchParams({ kind, format });
        const from = sinceToFrom(filterValues.since);
        if (from) p.set("from", from);
        return `/api/v1/logs/export?${p.toString()}`;
    };

    return (
        <div className="space-y-4">
            <PageHeader
                title="Logs"
                description="Stored events, newest first. Filters are part of the URL, so you can share any view."
                actions={
                    isAdmin && (kind === "dns" || kind === "proxy") ? (
                        <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                                <Button variant="outline" size="sm">
                                    <Download aria-hidden /> Export
                                </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="w-64">
                                <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
                                    Exports {kind.toUpperCase()} logs for the selected time window (other
                                    filters are not applied). The export is recorded in the audit log.
                                </DropdownMenuLabel>
                                <DropdownMenuSeparator />
                                {/* The window is resolved when clicked; the API answers with a file download. */}
                                <DropdownMenuItem onSelect={() => window.location.assign(exportUrl("csv"))}>
                                    CSV (spreadsheets)
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                    onSelect={() => window.location.assign(exportUrl("ndjson"))}
                                >
                                    NDJSON (SIEM / scripts)
                                </DropdownMenuItem>
                            </DropdownMenuContent>
                        </DropdownMenu>
                    ) : null
                }
            />

            <SegmentedLinks
                label="Log type"
                active={kind}
                items={KINDS.map((k) => ({ value: k.value, label: k.label, to: `/logs/${k.value}` }))}
            />

            <DataTable
                label={`${kind} logs`}
                columns={columns}
                data={logs.data?.items}
                getRowId={(row) => String((row as { id: number }).id)}
                loading={logs.isPending}
                fetching={logs.isFetching && !logs.isPending}
                error={logs.error}
                onRetry={() => void logs.refetch()}
                onRowClick={setSelected}
                initialHidden={kind === "dns" ? ["upstream"] : kind === "proxy" ? ["bytes"] : []}
                empty={{
                    title: anyFilter ? "No events match these filters" : "No events stored yet",
                    description: anyFilter
                        ? "Try a wider time window or remove a filter."
                        : "Events appear here once the engine reports them.",
                    action: anyFilter ? (
                        <Button variant="outline" size="sm" onClick={reset}>
                            <FilterX aria-hidden /> Clear filters
                        </Button>
                    ) : undefined,
                }}
                filters={
                    <>
                        <SinceFilter value={filterValues.since} onChange={setFilter("since")} />
                        {kind === "dns" || kind === "proxy" ? (
                            <>
                                <TextFilter
                                    label="Domain"
                                    placeholder={kind === "dns" ? "Domain" : "Host"}
                                    value={filterValues.domain}
                                    onCommit={setFilter("domain")}
                                    mono
                                    className="w-full min-[480px]:w-44"
                                />
                                <TextFilter
                                    label="Client IP"
                                    value={filterValues.client_ip}
                                    onCommit={setFilter("client_ip")}
                                    mono
                                    className="w-[calc(50%-0.25rem)] min-[480px]:w-32"
                                />
                                <SelectFilter
                                    label="Action"
                                    allLabel="All actions"
                                    value={filterValues.action}
                                    onChange={setFilter("action")}
                                    options={ACTIONS[kind].map((a) => ({
                                        value: a,
                                        label: a[0]!.toUpperCase() + a.slice(1),
                                    }))}
                                    className="w-[calc(50%-0.25rem)] min-[480px]:w-32"
                                />
                                <TextFilter
                                    label="Reason"
                                    value={filterValues.reason}
                                    onCommit={setFilter("reason")}
                                    className="w-[calc(50%-0.25rem)] min-[480px]:w-28"
                                />
                                {kind === "dns" ? (
                                    <TextFilter
                                        label="Query type"
                                        placeholder="Type"
                                        value={filterValues.qtype}
                                        onCommit={setFilter("qtype")}
                                        mono
                                        className="w-[calc(50%-0.25rem)] min-[480px]:w-20"
                                    />
                                ) : (
                                    <TextFilter
                                        label="Method"
                                        value={filterValues.method}
                                        onCommit={setFilter("method")}
                                        mono
                                        className="w-[calc(50%-0.25rem)] min-[480px]:w-24"
                                    />
                                )}
                            </>
                        ) : null}
                        {kind === "certs" ? (
                            <TextFilter
                                label="Host"
                                value={filterValues.domain}
                                onCommit={setFilter("domain")}
                                mono
                                className="w-48"
                            />
                        ) : null}
                        {kind === "engine" ? (
                            <>
                                <SelectFilter
                                    label="Level"
                                    allLabel="All levels"
                                    value={filterValues.level}
                                    onChange={setFilter("level")}
                                    options={[
                                        { value: "warn", label: "Warnings" },
                                        { value: "error", label: "Errors" },
                                    ]}
                                />
                                <TextFilter
                                    label="Component"
                                    value={filterValues.component}
                                    onCommit={setFilter("component")}
                                    className="w-32"
                                />
                                <TextFilter
                                    label="Message contains"
                                    value={filterValues.q}
                                    onCommit={setFilter("q")}
                                    className="w-48"
                                />
                            </>
                        ) : null}
                        {anyFilter ? (
                            <Button variant="ghost" size="sm" onClick={reset}>
                                <FilterX aria-hidden /> Reset
                            </Button>
                        ) : null}
                    </>
                }
                pagination={{
                    page,
                    hasNext: !!logs.data?.next_cursor,
                    hasPrev: !!cursor,
                    onNext: () => {
                        if (!logs.data?.next_cursor) return;
                        setHistory((h) => [...h, cursor ?? ""]);
                        set({ cursor: logs.data.next_cursor });
                    },
                    onPrev: () => {
                        const prev = history.at(-1);
                        setHistory((h) => h.slice(0, -1));
                        set({ cursor: prev || null });
                    },
                    onFirst: () => {
                        setHistory(() => []);
                        set({ cursor: null });
                    },
                }}
            />

            <LogDetail kind={kind} row={selected} onClose={() => setSelected(null)} />
        </div>
    );
}

const time: ColumnDef<{ ts: string }, unknown> = {
    id: "ts",
    header: "Time",
    size: 150,
    enableHiding: false,
    cell: ({ row }) => (
        <Mono className="whitespace-nowrap text-muted-foreground">
            <time dateTime={row.original.ts} title={formatDateTime(row.original.ts)}>
                {formatDateTime(row.original.ts).slice(5)}
            </time>
        </Mono>
    ),
};

const COLUMNS: Record<LogKind, ColumnDef<never, unknown>[]> = {
    dns: [
        time,
        {
            id: "client",
            header: "Client",
            cell: ({ row }) => (
                <ClientCell
                    ip={(row.original as DnsLog).client_ip}
                    mac={(row.original as DnsLog).client_mac}
                />
            ),
        },
        {
            id: "qname",
            header: "Domain",
            enableHiding: false,
            cell: ({ row }) => <DomainCell domain={(row.original as DnsLog).qname} />,
        },
        { id: "qtype", header: "Type", cell: ({ row }) => <Mono>{(row.original as DnsLog).qtype}</Mono> },
        {
            id: "action",
            header: "Action",
            cell: ({ row }) => <ActionBadge action={(row.original as DnsLog).action} />,
        },
        {
            id: "reason",
            header: "Reason",
            cell: ({ row }) => (
                <span className="text-muted-foreground">{(row.original as DnsLog).reason ?? "—"}</span>
            ),
        },
        {
            id: "rcode",
            header: "Response",
            cell: ({ row }) => (
                <Mono className="text-muted-foreground">{(row.original as DnsLog).rcode ?? "—"}</Mono>
            ),
        },
        {
            id: "upstream",
            header: "Upstream",
            cell: ({ row }) => (
                <Mono className="text-muted-foreground">{(row.original as DnsLog).upstream ?? "—"}</Mono>
            ),
        },
        {
            id: "latency",
            header: "Latency",
            cell: ({ row }) => (
                <span className="tabular">{formatMs((row.original as DnsLog).latency_ms)}</span>
            ),
        },
    ] as ColumnDef<never, unknown>[],
    proxy: [
        time,
        {
            id: "client",
            header: "Client",
            cell: ({ row }) => (
                <ClientCell
                    ip={(row.original as ProxyLog).client_ip}
                    mac={(row.original as ProxyLog).client_mac}
                />
            ),
        },
        {
            id: "method",
            header: "Method",
            cell: ({ row }) => <Mono>{(row.original as ProxyLog).method}</Mono>,
        },
        {
            id: "host",
            header: "Host",
            enableHiding: false,
            cell: ({ row }) => <DomainCell domain={(row.original as ProxyLog).host} />,
        },
        {
            id: "action",
            header: "Action",
            cell: ({ row }) => <ActionBadge action={(row.original as ProxyLog).action} />,
        },
        {
            id: "status",
            header: "Status",
            cell: ({ row }) => {
                const status = (row.original as ProxyLog).status;
                return status ? (
                    <ToneBadge tone={httpStatusTone(status)} label={String(status)} />
                ) : (
                    <span className="text-muted-foreground">—</span>
                );
            },
        },
        {
            id: "bytes",
            header: "Bytes",
            cell: ({ row }) => (
                <span className="tabular text-muted-foreground">
                    {formatBytes((row.original as ProxyLog).bytes_in + (row.original as ProxyLog).bytes_out)}
                </span>
            ),
        },
        {
            id: "latency",
            header: "Latency",
            cell: ({ row }) => (
                <span className="tabular">{formatMs((row.original as ProxyLog).latency_ms)}</span>
            ),
        },
    ] as ColumnDef<never, unknown>[],
    certs: [
        time,
        {
            id: "host",
            header: "Host",
            enableHiding: false,
            cell: ({ row }) => <DomainCell domain={(row.original as CertLog).host} />,
        },
        {
            id: "serial",
            header: "Serial",
            cell: ({ row }) => (
                <Mono className="text-muted-foreground">{(row.original as CertLog).serial}</Mono>
            ),
        },
        {
            id: "not_after",
            header: "Expires",
            cell: ({ row }) => (
                <span className="tabular">
                    {formatDateTime((row.original as CertLog).not_after).slice(0, 10)}
                </span>
            ),
        },
    ] as ColumnDef<never, unknown>[],
    engine: [
        time,
        {
            id: "level",
            header: "Level",
            cell: ({ row }) => (
                <ToneBadge
                    tone={levelTone((row.original as EngineLog).level)}
                    label={(row.original as EngineLog).level}
                />
            ),
        },
        {
            id: "component",
            header: "Component",
            cell: ({ row }) => <Mono>{(row.original as EngineLog).component}</Mono>,
        },
        {
            id: "message",
            header: "Message",
            enableHiding: false,
            cell: ({ row }) => <span className="line-clamp-2">{(row.original as EngineLog).message}</span>,
        },
    ] as ColumnDef<never, unknown>[],
};

function LogDetail({ kind, row, onClose }: { kind: LogKind; row: unknown; onClose: () => void }) {
    if (!row) return null;
    let title = "";
    let fields: DetailField[] = [];
    if (kind === "dns") {
        const r = row as DnsLog;
        title = r.qname;
        fields = [
            { label: "Time", value: formatDateTime(r.ts) },
            { label: "Client", value: <ClientCell ip={r.client_ip} mac={r.client_mac} /> },
            { label: "Type", value: <Mono>{r.qtype}</Mono> },
            { label: "Action", value: <ActionBadge action={r.action} /> },
            { label: "Reason", value: r.reason },
            { label: "Matched rule", value: r.rule ? <Mono>{r.rule}</Mono> : null },
            { label: "Response", value: r.rcode },
            { label: "Upstream", value: r.upstream ? <Mono>{r.upstream}</Mono> : null },
            { label: "Latency", value: formatMs(r.latency_ms) },
            { label: "Profile", value: r.profile },
        ];
    } else if (kind === "proxy") {
        const r = row as ProxyLog;
        title = r.host;
        fields = [
            { label: "Time", value: formatDateTime(r.ts) },
            { label: "Client", value: <ClientCell ip={r.client_ip} mac={r.client_mac} /> },
            { label: "Request", value: <Mono>{`${r.method} ${r.host}:${r.port}${r.path ?? ""}`}</Mono> },
            { label: "Action", value: <ActionBadge action={r.action} /> },
            { label: "Reason", value: r.reason },
            { label: "Status", value: r.status },
            { label: "Traffic", value: `${formatBytes(r.bytes_in)} in · ${formatBytes(r.bytes_out)} out` },
            { label: "TLS", value: r.intercepted ? "Inspected (MITM)" : "Tunnelled" },
            { label: "Latency", value: formatMs(r.latency_ms) },
        ];
    } else if (kind === "certs") {
        const r = row as CertLog;
        title = r.host;
        fields = [
            { label: "Issued", value: formatDateTime(r.ts) },
            { label: "Serial", value: <Mono>{r.serial}</Mono> },
            { label: "Expires", value: formatDateTime(r.not_after) },
        ];
    } else {
        const r = row as EngineLog;
        title = `${r.component}: ${r.level}`;
        fields = [
            { label: "Time", value: formatTime(r.ts, true) },
            { label: "Level", value: <ToneBadge tone={levelTone(r.level)} label={r.level} /> },
            { label: "Component", value: <Mono>{r.component}</Mono> },
            { label: "Message", value: r.message },
        ];
    }
    return (
        <DetailSheet
            open
            onOpenChange={(open) => {
                if (!open) onClose();
            }}
            title={title}
            description={`${KINDS.find((k) => k.value === kind)?.label} event`}
            fields={fields}
            raw={row}
        />
    );
}
