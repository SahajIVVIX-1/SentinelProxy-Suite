import { Pause, Play, Radio, Trash2, TriangleAlert, WifiOff } from "lucide-react";
import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { ActionBadge, ClientCell, DomainCell, Mono, ToneBadge } from "@/components/data/cells";
import { DetailSheet } from "@/components/data/detail-sheet";
import { PageHeader } from "@/components/data/page-header";
import { EmptyState } from "@/components/data/states";
import { VirtualTable, type VirtualColumn } from "@/components/data/virtual-table";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SegmentedButtons } from "@/components/data/segmented";
import { useLiveChannel } from "@/hooks/use-live-channel";
import { formatMs, formatNumber, formatTime } from "@/lib/format";
import type { ConnectionState, LiveEvent } from "@/lib/live-socket";
import { httpStatusTone } from "@/lib/status";
import { cn } from "@/lib/utils";

export interface LiveDns {
    ts: string;
    client_ip: string;
    client_mac?: string | null;
    qname: string;
    qtype: string;
    action: string;
    reason?: string | null;
    rcode?: string | null;
    latency_ms?: number | null;
}

export interface LiveProxy {
    ts: string;
    client_ip: string;
    method: string;
    host: string;
    port: number;
    path?: string | null;
    status?: number | null;
    action: string;
    intercepted?: boolean;
}

export interface LiveFilters {
    client: string;
    action: string;
    text: string;
}

/** Client-side filtering of buffered live events. */
export function filterLive<T extends { client_ip: string; action: string }>(
    events: LiveEvent<T>[],
    filters: LiveFilters,
    textOf: (row: T) => string,
): LiveEvent<T>[] {
    const client = filters.client.trim();
    const text = filters.text.trim().toLowerCase();
    return events.filter(({ data }) => {
        if (filters.action !== "all" && data.action !== filters.action) return false;
        if (client && !data.client_ip.startsWith(client)) return false;
        if (text && !textOf(data).toLowerCase().includes(text)) return false;
        return true;
    });
}

const STATE_LABEL: Record<ConnectionState, string> = {
    idle: "Idle",
    connecting: "Connecting…",
    open: "Streaming",
    reconnecting: "Reconnecting…",
    unauthorized: "Not authorized",
};

const dnsColumns: VirtualColumn<LiveEvent<LiveDns>>[] = [
    {
        id: "ts",
        header: "Time",
        width: "5.5rem",
        cell: (e) => <Mono className="text-muted-foreground">{formatTime(e.data.ts)}</Mono>,
    },
    {
        id: "client",
        header: "Client",
        hideBelow: "sm",
        cell: (e) => <ClientCell ip={e.data.client_ip} mac={e.data.client_mac} />,
    },
    {
        id: "qname",
        header: "Domain",
        cell: (e) => <DomainCell domain={e.data.qname} />,
    },
    { id: "qtype", header: "Type", width: "4rem", hideBelow: "md", cell: (e) => <Mono>{e.data.qtype}</Mono> },
    { id: "action", header: "Action", width: "6.5rem", cell: (e) => <ActionBadge action={e.data.action} /> },
    {
        id: "reason",
        header: "Reason / response",
        hideBelow: "lg",
        cell: (e) => (
            <span className="truncate text-muted-foreground">{e.data.reason ?? e.data.rcode ?? "—"}</span>
        ),
    },
    {
        id: "latency",
        header: "Latency",
        width: "5rem",
        hideBelow: "sm",
        className: "justify-end tabular",
        cell: (e) => formatMs(e.data.latency_ms),
    },
];

const proxyColumns: VirtualColumn<LiveEvent<LiveProxy>>[] = [
    {
        id: "ts",
        header: "Time",
        width: "5.5rem",
        cell: (e) => <Mono className="text-muted-foreground">{formatTime(e.data.ts)}</Mono>,
    },
    {
        id: "client",
        header: "Client",
        hideBelow: "sm",
        cell: (e) => <ClientCell ip={e.data.client_ip} />,
    },
    {
        id: "method",
        header: "Method",
        width: "4.5rem",
        hideBelow: "md",
        cell: (e) => <Mono>{e.data.method}</Mono>,
    },
    {
        id: "host",
        header: "Host",
        cell: (e) => (
            <DomainCell domain={e.data.port === 443 ? e.data.host : `${e.data.host}:${e.data.port}`} />
        ),
    },
    { id: "action", header: "Action", width: "6.5rem", cell: (e) => <ActionBadge action={e.data.action} /> },
    {
        id: "status",
        header: "Status",
        width: "4.5rem",
        hideBelow: "sm",
        cell: (e) =>
            e.data.status ? (
                <ToneBadge tone={httpStatusTone(e.data.status)} label={String(e.data.status)} />
            ) : (
                <span className="text-muted-foreground">—</span>
            ),
    },
    {
        id: "mitm",
        header: "TLS",
        width: "5.5rem",
        hideBelow: "lg",
        cell: (e) => (
            <span className="text-muted-foreground">{e.data.intercepted ? "inspected" : "tunnel"}</span>
        ),
    },
];

export default function LivePage() {
    const [params, setParams] = useSearchParams();
    const tab = params.get("tab") === "proxy" ? "proxy" : "dns";
    const [filters, setFilters] = useState<LiveFilters>({ client: "", action: "all", text: "" });
    const deferred = useDeferredValue(filters);
    const [selected, setSelected] = useState<LiveEvent<LiveDns> | LiveEvent<LiveProxy> | null>(null);
    const dns = useLiveChannel<LiveDns>(["live.dns"]);
    const proxy = useLiveChannel<LiveProxy>(["live.proxy"]);
    const live = tab === "dns" ? dns : proxy;

    useEffect(() => {
        document.title = "Live · SentinelProxy";
    }, []);

    const dnsRows = useMemo(
        () => filterLive(dns.events, deferred, (d) => `${d.qname} ${d.reason ?? ""}`),
        [dns.events, deferred],
    );
    const proxyRows = useMemo(
        () => filterLive(proxy.events, deferred, (p) => `${p.host} ${p.path ?? ""}`),
        [proxy.events, deferred],
    );
    const rows = tab === "dns" ? dnsRows : proxyRows;
    const filtered = filters.client || filters.text || filters.action !== "all";

    const empty = (
        <EmptyState
            className="m-3"
            icon={live.state === "unauthorized" ? <WifiOff aria-hidden /> : <Radio aria-hidden />}
            title={
                live.state === "unauthorized"
                    ? "Live stream not authorized"
                    : filtered && live.events.length
                      ? "No events match the filters"
                      : "Waiting for events"
            }
            description={
                live.state === "unauthorized"
                    ? "Sign in again to resume the stream."
                    : filtered && live.events.length
                      ? "Clear the filters to see everything."
                      : "Events appear here within a second of the engine reporting them."
            }
        />
    );

    return (
        <div className="space-y-4">
            <PageHeader
                title="Live"
                description="Real-time DNS queries and proxy requests. The newest 2,000 events per stream stay in memory."
                actions={
                    <>
                        <ConnectionBadge state={live.state} />
                        <Button
                            variant={live.paused ? "default" : "outline"}
                            size="sm"
                            onClick={live.paused ? live.resume : live.pause}
                            aria-pressed={live.paused}
                        >
                            {live.paused ? <Play aria-hidden /> : <Pause aria-hidden />}
                            {live.paused
                                ? `Resume${live.pendingWhilePaused ? ` (${formatNumber(live.pendingWhilePaused)} new)` : ""}`
                                : "Pause"}
                        </Button>
                        <Button
                            variant="ghost"
                            size="sm"
                            onClick={live.clear}
                            aria-label="Clear the buffered events"
                        >
                            <Trash2 aria-hidden /> <span className="hidden sm:inline">Clear</span>
                        </Button>
                    </>
                }
            />

            <div className="overflow-hidden rounded-lg border bg-card">
                <div className="flex flex-wrap items-center gap-2 border-b p-3">
                    <SegmentedButtons
                        label="Stream"
                        value={tab}
                        onChange={(value) => {
                            setSelected(null);
                            setParams((p) => {
                                const n = new URLSearchParams(p);
                                if (value === "dns") n.delete("tab");
                                else n.set("tab", value);
                                return n;
                            });
                        }}
                        items={[
                            {
                                value: "dns",
                                label: (
                                    <>
                                        DNS
                                        <span className="tabular text-xs text-muted-foreground">
                                            {formatNumber(dns.events.length)}
                                        </span>
                                    </>
                                ),
                            },
                            {
                                value: "proxy",
                                label: (
                                    <>
                                        Proxy
                                        <span className="tabular text-xs text-muted-foreground">
                                            {formatNumber(proxy.events.length)}
                                        </span>
                                    </>
                                ),
                            },
                        ]}
                    />
                    <div className="flex w-full min-w-0 flex-wrap items-center gap-2 sm:w-auto sm:flex-1 sm:justify-end">
                        <Input
                            aria-label="Filter by client IP"
                            placeholder="Client IP"
                            className="h-8 w-full font-mono text-xs min-[480px]:w-36"
                            value={filters.client}
                            onChange={(event) => setFilters((f) => ({ ...f, client: event.target.value }))}
                        />
                        <Select
                            value={filters.action}
                            onValueChange={(action) => setFilters((f) => ({ ...f, action }))}
                        >
                            <SelectTrigger
                                size="sm"
                                className="w-[calc(50%-0.25rem)] min-[480px]:w-32"
                                aria-label="Filter by action"
                            >
                                <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                                <SelectItem value="all">All actions</SelectItem>
                                <SelectItem value="allowed">Allowed</SelectItem>
                                <SelectItem value="blocked">Blocked</SelectItem>
                                {tab === "dns" ? <SelectItem value="rewritten">Rewritten</SelectItem> : null}
                                <SelectItem value="error">Error</SelectItem>
                            </SelectContent>
                        </Select>
                        <Input
                            aria-label={tab === "dns" ? "Filter by domain" : "Filter by host"}
                            placeholder={tab === "dns" ? "Domain contains…" : "Host contains…"}
                            className="h-8 w-[calc(50%-0.25rem)] min-[480px]:w-48"
                            value={filters.text}
                            onChange={(event) => setFilters((f) => ({ ...f, text: event.target.value }))}
                        />
                    </div>
                </div>

                <div
                    className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b px-3 py-1.5 text-xs text-muted-foreground"
                    aria-live="polite"
                >
                    <span>
                        Showing{" "}
                        <span className="tabular font-medium text-foreground">
                            {formatNumber(rows.length)}
                        </span>
                        {filtered ? ` of ${formatNumber(live.events.length)}` : ""} events
                    </span>
                    {live.dropped > 0 ? (
                        <span
                            className="inline-flex items-center gap-1 text-warn"
                            data-testid="dropped-indicator"
                        >
                            <TriangleAlert className="size-3.5" aria-hidden />
                            {formatNumber(live.dropped)} events skipped (high traffic or buffer full)
                        </span>
                    ) : null}
                    {live.paused ? (
                        <span className="font-medium text-info">Paused: the table is frozen</span>
                    ) : null}
                </div>

                {tab === "dns" ? (
                    <VirtualTable
                        label="Live DNS queries"
                        rows={dnsRows}
                        columns={dnsColumns}
                        getKey={(e, i) => `${e.ts}-${i}-${e.data.qname}`}
                        onRowClick={setSelected}
                        empty={empty}
                    />
                ) : (
                    <VirtualTable
                        label="Live proxy requests"
                        rows={proxyRows}
                        columns={proxyColumns}
                        getKey={(e, i) => `${e.ts}-${i}-${e.data.host}`}
                        onRowClick={setSelected}
                        empty={empty}
                    />
                )}
            </div>

            <LiveDetail event={selected} onClose={() => setSelected(null)} />
        </div>
    );
}

function ConnectionBadge({ state }: { state: ConnectionState }) {
    return (
        <span
            data-testid="live-connection"
            data-state={state}
            className={cn(
                "inline-flex h-8 items-center gap-2 rounded-md border px-2.5 text-xs font-medium",
                state === "open"
                    ? "border-online/30 text-online"
                    : state === "unauthorized"
                      ? "border-offline/30 text-offline"
                      : "border-warn/30 text-warn",
            )}
        >
            <span
                className={cn(
                    "size-2 rounded-full",
                    state === "open"
                        ? "bg-online"
                        : state === "unauthorized"
                          ? "bg-offline"
                          : "animate-pulse bg-warn",
                )}
                aria-hidden
            />
            {STATE_LABEL[state]}
        </span>
    );
}

function LiveDetail({
    event,
    onClose,
}: {
    event: LiveEvent<LiveDns> | LiveEvent<LiveProxy> | null;
    onClose: () => void;
}) {
    if (!event) return <DetailSheet open={false} onOpenChange={onClose} title="" fields={[]} raw={null} />;
    const isDns = event.channel === "live.dns";
    const d = event.data as LiveDns & LiveProxy;
    const fields = isDns
        ? [
              { label: "Time", value: formatTime(d.ts, true) },
              { label: "Client", value: <ClientCell ip={d.client_ip} mac={d.client_mac} /> },
              { label: "Type", value: <Mono>{d.qtype}</Mono> },
              { label: "Action", value: <ActionBadge action={d.action} /> },
              { label: "Reason", value: d.reason },
              { label: "Response", value: d.rcode ? <Mono>{d.rcode}</Mono> : null },
              { label: "Latency", value: formatMs(d.latency_ms) },
          ]
        : [
              { label: "Time", value: formatTime(d.ts, true) },
              { label: "Client", value: <ClientCell ip={d.client_ip} /> },
              { label: "Request", value: <Mono>{`${d.method} ${d.host}:${d.port}${d.path ?? ""}`}</Mono> },
              { label: "Action", value: <ActionBadge action={d.action} /> },
              { label: "Status", value: d.status ?? null },
              { label: "TLS", value: d.intercepted ? "Inspected (MITM)" : "Tunnelled" },
          ];
    return (
        <DetailSheet
            open
            onOpenChange={(open) => {
                if (!open) onClose();
            }}
            title={isDns ? d.qname : d.host}
            description={isDns ? "DNS query" : "Proxy request"}
            fields={fields}
            raw={event.data}
        />
    );
}
