import type { ColumnDef } from "@tanstack/react-table";
import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { ClientCell, Mono } from "@/components/data/cells";
import { DataTable } from "@/components/data/data-table";
import { TextFilter } from "@/components/data/filter-controls";
import { PageHeader } from "@/components/data/page-header";
import { isTimeRange, TimeRangePicker } from "@/components/data/time-range-picker";
import type { ClientStat, TimeRange } from "@/lib/api/types";
import { formatNumber, formatPercent, formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useClients } from "@/queries/monitor";

/** Blocked-share bar: a quick visual of how much of a device's traffic is blocked. */
function BlockedShare({ pct }: { pct: number }) {
    return (
        <span className="flex items-center gap-2">
            <span className="relative h-1.5 w-16 overflow-hidden rounded-full bg-muted" aria-hidden>
                <span
                    className="absolute inset-y-0 left-0 rounded-full bg-blocked"
                    style={{ width: `${Math.min(100, pct)}%` }}
                />
            </span>
            <span
                className={cn(
                    "tabular text-xs",
                    pct >= 25 ? "font-medium text-blocked" : "text-muted-foreground",
                )}
            >
                {formatPercent(pct)}
            </span>
        </span>
    );
}

const columns: ColumnDef<ClientStat, unknown>[] = [
    {
        id: "client",
        header: "Client",
        enableHiding: false,
        cell: ({ row }) => <ClientCell ip={row.original.client_ip} mac={row.original.client_mac} />,
    },
    {
        id: "label",
        header: "Device",
        cell: ({ row }) =>
            row.original.label ? (
                <span className="font-medium">{row.original.label}</span>
            ) : (
                <span className="text-muted-foreground">Unassigned</span>
            ),
    },
    {
        id: "queries",
        header: "Queries",
        cell: ({ row }) => <span className="tabular">{formatNumber(row.original.queries)}</span>,
    },
    {
        id: "blocked",
        header: "Blocked",
        cell: ({ row }) => <span className="tabular">{formatNumber(row.original.blocked)}</span>,
    },
    {
        id: "blocked_pct",
        header: "Blocked %",
        cell: ({ row }) => <BlockedShare pct={row.original.blocked_pct} />,
    },
    {
        id: "last_seen",
        header: "Last seen",
        cell: ({ row }) => (
            <span className="whitespace-nowrap text-muted-foreground">
                {formatRelative(row.original.last_seen)}
            </span>
        ),
    },
];

export default function ClientsPage() {
    const [params, setParams] = useSearchParams();
    const navigate = useNavigate();
    const rangeParam = params.get("range");
    const range: TimeRange = isTimeRange(rangeParam) ? rangeParam : "24h";
    const [search, setSearch] = useState(params.get("q") ?? "");
    const clients = useClients(range);

    useEffect(() => {
        document.title = "Clients · SentinelProxy";
    }, []);

    const rows = useMemo(() => {
        const term = search.trim().toLowerCase();
        const items = clients.data?.items ?? [];
        if (!term) return items;
        return items.filter((c) =>
            [c.client_ip, c.client_mac ?? "", c.label ?? ""].some((v) => v.toLowerCase().includes(term)),
        );
    }, [clients.data, search]);

    const update = (patch: Record<string, string | null>) =>
        setParams((p) => {
            const n = new URLSearchParams(p);
            for (const [k, v] of Object.entries(patch)) {
                if (v) n.set(k, v);
                else n.delete(k);
            }
            return n;
        });

    return (
        <div className="space-y-4">
            <PageHeader
                title="Clients"
                description={
                    clients.data
                        ? `${formatNumber(clients.data.total)} devices sent DNS queries in the last ${range}.`
                        : "Devices on your network, by DNS activity."
                }
                actions={
                    <TimeRangePicker
                        value={range}
                        onChange={(r) => update({ range: r === "24h" ? null : r })}
                    />
                }
            />
            <DataTable
                label="Clients"
                columns={columns}
                data={clients.data ? rows : undefined}
                getRowId={(row) => row.client_ip}
                loading={clients.isPending}
                fetching={clients.isFetching && !clients.isPending}
                error={clients.error}
                onRetry={() => void clients.refetch()}
                onRowClick={(row) =>
                    void navigate(`/clients/${encodeURIComponent(row.client_ip)}?range=${range}`)
                }
                empty={{
                    title: search ? "No clients match" : "No clients in this range",
                    description: search
                        ? "Search matches IP, MAC or device label."
                        : "Devices appear once they send DNS queries.",
                }}
                filters={
                    <TextFilter
                        label="Search clients"
                        placeholder="IP, MAC or device"
                        value={search}
                        onCommit={(value) => {
                            setSearch(value);
                            update({ q: value || null });
                        }}
                        className="w-full sm:w-64"
                    />
                }
                toolbar={
                    clients.data && clients.data.total > clients.data.items.length ? (
                        <Mono className="text-xs text-muted-foreground">
                            top {clients.data.items.length} of {clients.data.total}
                        </Mono>
                    ) : null
                }
            />
        </div>
    );
}
