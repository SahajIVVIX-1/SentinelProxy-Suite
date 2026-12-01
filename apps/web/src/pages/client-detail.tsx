import type { ColumnDef } from "@tanstack/react-table";
import { ArrowLeft, ExternalLink } from "lucide-react";
import { useEffect, useMemo } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { BarList } from "@/components/data/bar-list";
import { ActionBadge, CopyButton, DomainCell, Mono } from "@/components/data/cells";
import { DataTable } from "@/components/data/data-table";
import { PageHeader } from "@/components/data/page-header";
import { StatCard } from "@/components/data/stat-card";
import { ErrorState } from "@/components/data/states";
import { isTimeRange, TimeRangePicker } from "@/components/data/time-range-picker";
import { TrafficChart } from "@/components/data/traffic-chart";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { DnsLog, TimeRange } from "@/lib/api/types";
import { formatDateTime, formatMs, formatNumber, formatPercent } from "@/lib/format";
import { useClients, useClientStats, useLogs } from "@/queries/monitor";

const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]*:[0-9a-f:.]*$/i;

const recentColumns: ColumnDef<DnsLog, unknown>[] = [
    {
        id: "ts",
        header: "Time",
        cell: ({ row }) => (
            <Mono className="whitespace-nowrap text-muted-foreground">
                {formatDateTime(row.original.ts).slice(5)}
            </Mono>
        ),
    },
    {
        id: "qname",
        header: "Domain",
        enableHiding: false,
        cell: ({ row }) => <DomainCell domain={row.original.qname} />,
    },
    { id: "qtype", header: "Type", cell: ({ row }) => <Mono>{row.original.qtype}</Mono> },
    { id: "action", header: "Action", cell: ({ row }) => <ActionBadge action={row.original.action} /> },
    {
        id: "reason",
        header: "Reason",
        cell: ({ row }) => <span className="text-muted-foreground">{row.original.reason ?? "—"}</span>,
    },
];

export default function ClientDetailPage() {
    const { ip: rawIp = "" } = useParams();
    const ip = decodeURIComponent(rawIp);
    const [params, setParams] = useSearchParams();
    const rangeParam = params.get("range");
    const range: TimeRange = isTimeRange(rangeParam) ? rangeParam : "24h";
    const valid = IP_RE.test(ip);
    const stats = useClientStats(ip, range);
    const clients = useClients(range);
    const recent = useLogs(
        "dns",
        useMemo(() => ({ client_ip: ip, limit: 25 }), [ip]),
    );
    const info = clients.data?.items.find((c) => c.client_ip === ip);
    const data = stats.data;

    useEffect(() => {
        document.title = `${ip} · Clients · SentinelProxy`;
    }, [ip]);

    if (!valid) {
        return <ErrorState title="Not a client address" error={new Error(`"${ip}" is not an IP address.`)} />;
    }

    return (
        <div className="space-y-6">
            <Button asChild variant="ghost" size="sm" className="-ml-2">
                <Link to={`/clients${range === "24h" ? "" : `?range=${range}`}`}>
                    <ArrowLeft aria-hidden /> Clients
                </Link>
            </Button>
            <PageHeader
                title={info?.label ? `${info.label}` : ip}
                description={
                    <span className="group/cell inline-flex flex-wrap items-center gap-x-3 gap-y-1">
                        <Mono className="text-foreground">{ip}</Mono>
                        <CopyButton value={ip} label="Copy IP" className="opacity-100" />
                        {info?.client_mac ? <Mono>{info.client_mac}</Mono> : null}
                        {info && !info.label ? <span>Not assigned to a policy profile</span> : null}
                    </span>
                }
                actions={
                    <TimeRangePicker
                        value={range}
                        onChange={(r) =>
                            setParams((p) => {
                                const n = new URLSearchParams(p);
                                if (r === "24h") n.delete("range");
                                else n.set("range", r);
                                return n;
                            })
                        }
                    />
                }
            />

            {stats.isError && !data ? (
                <ErrorState error={stats.error} onRetry={() => void stats.refetch()} />
            ) : null}

            <section
                aria-label="Client figures"
                className="grid grid-cols-1 gap-4 min-[480px]:grid-cols-2 xl:grid-cols-4"
            >
                <StatCard
                    label="DNS queries"
                    loading={stats.isPending}
                    value={formatNumber(data?.dns_total)}
                    hint={`last ${range}`}
                />
                <StatCard
                    label="Blocked"
                    tone="blocked"
                    loading={stats.isPending}
                    value={formatPercent(data?.dns_blocked_pct)}
                    hint={data ? `${formatNumber(data.dns_blocked)} queries` : undefined}
                />
                <StatCard
                    label="Proxy requests"
                    loading={stats.isPending}
                    value={formatNumber(data?.proxy_total)}
                    hint={data ? `${formatPercent(data.proxy_blocked_pct)} blocked` : undefined}
                />
                <StatCard
                    label="Latency p50 / p95"
                    loading={stats.isPending}
                    value={`${formatMs(data?.upstream_latency_ms.p50)} / ${formatMs(data?.upstream_latency_ms.p95)}`}
                />
            </section>

            <Card className="gap-4">
                <CardHeader>
                    <CardTitle>Queries over time</CardTitle>
                    <CardDescription>This client only</CardDescription>
                </CardHeader>
                <CardContent>
                    <TrafficChart
                        series={data?.series}
                        bucketSeconds={data?.bucket_seconds ?? 3600}
                        loading={stats.isPending}
                        height={220}
                    />
                </CardContent>
            </Card>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Top domains</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <BarList
                            label="Top domains"
                            items={data?.top_domains}
                            loading={stats.isPending}
                            barClassName="bg-chart-allowed/20"
                            renderKey={(k) => <DomainCell domain={k} />}
                        />
                    </CardContent>
                </Card>
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Top blocked</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <BarList
                            label="Top blocked domains"
                            items={data?.top_blocked_domains}
                            loading={stats.isPending}
                            barClassName="bg-chart-blocked/20"
                            emptyTitle="Nothing blocked"
                            renderKey={(k) => <DomainCell domain={k} />}
                        />
                    </CardContent>
                </Card>
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Block reasons</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <BarList
                            label="Block reasons"
                            items={data?.block_reasons}
                            loading={stats.isPending}
                            barClassName="bg-chart-blocked/15"
                            emptyTitle="Nothing blocked"
                        />
                    </CardContent>
                </Card>
            </div>

            <section aria-labelledby="recent-heading" className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                    <h2 id="recent-heading" className="text-base font-semibold">
                        Recent DNS queries
                    </h2>
                    <Button asChild variant="outline" size="sm">
                        <Link to={`/logs/dns?client_ip=${encodeURIComponent(ip)}`}>
                            All logs <ExternalLink aria-hidden />
                        </Link>
                    </Button>
                </div>
                <DataTable
                    label="Recent DNS queries"
                    columns={recentColumns}
                    data={recent.data?.items}
                    getRowId={(r) => String(r.id)}
                    loading={recent.isPending}
                    error={recent.error}
                    onRetry={() => void recent.refetch()}
                    empty={{ title: "No queries stored for this client" }}
                />
            </section>
        </div>
    );
}
