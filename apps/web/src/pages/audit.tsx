import type { ColumnDef } from "@tanstack/react-table";
import { Download, FilterX } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Mono, ToneBadge } from "@/components/data/cells";
import { DataTable } from "@/components/data/data-table";
import { DetailSheet } from "@/components/data/detail-sheet";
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
import { useUrlFilters } from "@/hooks/use-url-state";
import { formatDateTime, formatRelative } from "@/lib/format";
import { sinceToFrom } from "@/lib/log-query";
import { type AuditEvent, type AuditQuery, useAuditEvents } from "@/queries/manage";

const KEYS = ["actor", "action", "target", "result", "since", "offset"] as const;
const PAGE = 50;
const RESULT_TONE = { success: "allowed", failure: "error", denied: "blocked" } as const;

/** Builds the API query from URL filters; `since` resolves to an absolute `from` at call time. */
export function auditQuery(values: Partial<Record<(typeof KEYS)[number], string>>, now?: number): AuditQuery {
    return {
        actor: values.actor || undefined,
        action: values.action || undefined,
        target: values.target || undefined,
        result: (values.result as AuditQuery["result"]) || undefined,
        from: sinceToFrom(values.since, now),
        limit: PAGE,
        offset: Number(values.offset ?? 0) || 0,
    };
}

export default function AuditPage() {
    const { values, set, reset } = useUrlFilters(KEYS);
    const [anchor] = useState(() => Date.now());
    const query = useMemo(() => auditQuery(values, anchor), [values, anchor]);
    const events = useAuditEvents(query);
    const [selected, setSelected] = useState<AuditEvent | null>(null);
    useEffect(() => {
        document.title = "Audit · SentinelProxy";
    }, []);
    const anyFilter = KEYS.some((k) => k !== "offset" && values[k]);
    const total = events.data?.total ?? 0;
    const offset = query.offset;

    const exportUrl = (format: "csv" | "ndjson") => {
        const p = new URLSearchParams({ format });
        const q = auditQuery(values);
        for (const [k, v] of Object.entries(q))
            if (v !== undefined && k !== "limit" && k !== "offset") p.set(k, String(v));
        return `/api/v1/audit/events/export?${p.toString()}`;
    };

    const columns: ColumnDef<AuditEvent, unknown>[] = [
        {
            id: "time",
            header: "Time",
            enableHiding: false,
            cell: ({ row }) => (
                <Mono className="whitespace-nowrap text-muted-foreground">
                    <time dateTime={row.original.timestamp} title={formatRelative(row.original.timestamp)}>
                        {formatDateTime(row.original.timestamp).slice(5)}
                    </time>
                </Mono>
            ),
        },
        {
            id: "actor",
            header: "Actor",
            cell: ({ row }) =>
                row.original.actor_username ?? <span className="text-muted-foreground">system</span>,
        },
        {
            id: "action",
            header: "Action",
            enableHiding: false,
            cell: ({ row }) => <Mono>{row.original.action}</Mono>,
        },
        {
            id: "target",
            header: "Target",
            cell: ({ row }) =>
                row.original.target_type ? (
                    <Mono className="text-muted-foreground">
                        {row.original.target_type}
                        {row.original.target_id ? `:${row.original.target_id}` : ""}
                    </Mono>
                ) : (
                    "—"
                ),
        },
        {
            id: "result",
            header: "Result",
            cell: ({ row }) => (
                <ToneBadge tone={RESULT_TONE[row.original.result]} label={row.original.result} />
            ),
        },
        {
            id: "ip",
            header: "IP",
            cell: ({ row }) => <Mono className="text-muted-foreground">{row.original.ip ?? "—"}</Mono>,
        },
    ];

    return (
        <div className="space-y-4">
            <PageHeader
                title="Audit"
                description="Every security-relevant action, with the actor taken from the server-side session. Filters are part of the URL."
                actions={
                    <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                            <Button variant="outline" size="sm">
                                <Download aria-hidden /> Export
                            </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-64">
                            <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
                                Exports the events matching the current filters (max 100,000). The export
                                itself is audited.
                            </DropdownMenuLabel>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem onSelect={() => window.location.assign(exportUrl("csv"))}>
                                CSV
                            </DropdownMenuItem>
                            <DropdownMenuItem onSelect={() => window.location.assign(exportUrl("ndjson"))}>
                                NDJSON
                            </DropdownMenuItem>
                        </DropdownMenuContent>
                    </DropdownMenu>
                }
            />
            <DataTable
                label="Audit events"
                columns={columns}
                data={events.data?.items}
                getRowId={(r) => String(r.id)}
                loading={events.isPending}
                fetching={events.isFetching && !events.isPending}
                error={events.error}
                onRetry={() => void events.refetch()}
                onRowClick={setSelected}
                empty={{
                    title: anyFilter ? "No events match" : "No audit events yet",
                    action: anyFilter ? (
                        <Button variant="outline" size="sm" onClick={reset}>
                            <FilterX aria-hidden /> Clear filters
                        </Button>
                    ) : undefined,
                }}
                filters={
                    <>
                        <SinceFilter value={values.since} onChange={(v) => set({ since: v, offset: null })} />
                        <TextFilter
                            label="Actor"
                            placeholder="Actor"
                            value={values.actor}
                            onCommit={(v) => set({ actor: v, offset: null })}
                            className="w-[calc(50%-0.25rem)] min-[480px]:w-44"
                        />
                        <TextFilter
                            label="Action"
                            placeholder="Action (config.*)"
                            value={values.action}
                            onCommit={(v) => set({ action: v, offset: null })}
                            mono
                            className="w-[calc(50%-0.25rem)] min-[480px]:w-44"
                        />
                        <TextFilter
                            label="Target"
                            placeholder="Target (user:5)"
                            value={values.target}
                            onCommit={(v) => set({ target: v, offset: null })}
                            mono
                            className="w-[calc(50%-0.25rem)] min-[480px]:w-40"
                        />
                        <SelectFilter
                            label="Result"
                            allLabel="All results"
                            value={values.result}
                            onChange={(v) => set({ result: v, offset: null })}
                            options={[
                                { value: "success", label: "Success" },
                                { value: "failure", label: "Failure" },
                                { value: "denied", label: "Denied" },
                            ]}
                            className="w-[calc(50%-0.25rem)] min-[480px]:w-32"
                        />
                        {anyFilter ? (
                            <Button variant="ghost" size="sm" onClick={reset}>
                                <FilterX aria-hidden /> Reset
                            </Button>
                        ) : null}
                    </>
                }
                toolbar={<span className="tabular text-xs text-muted-foreground">{total} events</span>}
                pagination={{
                    page: Math.floor(offset / PAGE) + 1,
                    hasPrev: offset > 0,
                    hasNext: offset + PAGE < total,
                    onNext: () => set({ offset: String(offset + PAGE) }),
                    onPrev: () => set({ offset: offset - PAGE > 0 ? String(offset - PAGE) : null }),
                    onFirst: () => set({ offset: null }),
                }}
            />
            {selected ? (
                <DetailSheet
                    open
                    onOpenChange={(open) => !open && setSelected(null)}
                    title={selected.action}
                    description={`Event #${selected.id}`}
                    fields={[
                        { label: "Time", value: formatDateTime(selected.timestamp) },
                        { label: "Actor", value: selected.actor_username ?? "system" },
                        {
                            label: "Result",
                            value: <ToneBadge tone={RESULT_TONE[selected.result]} label={selected.result} />,
                        },
                        {
                            label: "Target",
                            value: selected.target_type ? (
                                <Mono>{`${selected.target_type}${selected.target_id ? `:${selected.target_id}` : ""}`}</Mono>
                            ) : null,
                        },
                        { label: "IP", value: selected.ip ? <Mono>{selected.ip}</Mono> : null },
                        {
                            label: "User agent",
                            value: selected.user_agent ? (
                                <span className="text-xs">{selected.user_agent}</span>
                            ) : null,
                        },
                        {
                            label: "Request id",
                            value: selected.request_id ? (
                                <Mono className="text-xs">{selected.request_id}</Mono>
                            ) : null,
                        },
                    ]}
                    raw={selected.details ?? {}}
                />
            ) : null}
        </div>
    );
}
