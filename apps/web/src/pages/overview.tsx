import { Activity, ArrowRight, Gauge, MonitorSmartphone, ShieldBan, Sparkles, Timer } from "lucide-react";
import { useEffect } from "react";
import { Link, useSearchParams } from "react-router";
import { BarList } from "@/components/data/bar-list";
import { DomainCell, Mono } from "@/components/data/cells";
import { PageHeader } from "@/components/data/page-header";
import { StatCard } from "@/components/data/stat-card";
import { ErrorState } from "@/components/data/states";
import { isTimeRange, TimeRangePicker } from "@/components/data/time-range-picker";
import { TrafficChart } from "@/components/data/traffic-chart";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import type { SeriesPoint, TimeRange } from "@/lib/api/types";
import { formatMs, formatNumber, formatPercent, formatRelative } from "@/lib/format";
import { ENGINE_HEALTH_LABEL, engineHealth } from "@/lib/status";
import { useEngineStatus, useOverview, usePendingSuggestions } from "@/queries/monitor";

/** Second half of the range vs the first half (the API has no previous-period endpoint). */
export function halfOverHalf(series: SeriesPoint[] | undefined): number | null {
    if (!series || series.length < 4) return null;
    const mid = Math.floor(series.length / 2);
    const first = series.slice(0, mid).reduce((s, p) => s + p.dns_total, 0);
    const second = series.slice(mid).reduce((s, p) => s + p.dns_total, 0);
    if (first === 0) return null;
    return ((second - first) / first) * 100;
}

export default function OverviewPage() {
    const [params, setParams] = useSearchParams();
    const rangeParam = params.get("range");
    const range: TimeRange = isTimeRange(rangeParam) ? rangeParam : "24h";
    const overview = useOverview(range);
    const engine = useEngineStatus();
    const suggestions = usePendingSuggestions();
    const data = overview.data;
    const loading = overview.isPending;
    const health = engineHealth(engine.data);

    useEffect(() => {
        document.title = "Overview · SentinelProxy";
    }, []);

    const trend = halfOverHalf(data?.series);

    return (
        <div className="space-y-6">
            <PageHeader
                title="Overview"
                description="DNS and proxy activity across your network."
                actions={
                    <TimeRangePicker
                        value={range}
                        onChange={(next) =>
                            setParams((p) => {
                                const n = new URLSearchParams(p);
                                if (next === "24h") n.delete("range");
                                else n.set("range", next);
                                return n;
                            })
                        }
                    />
                }
            />

            {overview.isError && !data ? (
                <ErrorState error={overview.error} onRetry={() => void overview.refetch()} />
            ) : null}

            <section
                aria-label="Key figures"
                className="grid grid-cols-1 gap-4 min-[480px]:grid-cols-2 xl:grid-cols-4"
            >
                <StatCard
                    label="DNS queries"
                    icon={<Activity aria-hidden />}
                    loading={loading}
                    value={<span data-testid="kpi-queries">{formatNumber(data?.dns_total)}</span>}
                    delta={
                        trend === null
                            ? null
                            : { value: trend, label: "second half of the range vs the first half" }
                    }
                    hint={`last ${range}`}
                />
                <StatCard
                    label="Blocked"
                    icon={<ShieldBan aria-hidden />}
                    loading={loading}
                    tone="blocked"
                    value={formatPercent(data?.dns_blocked_pct)}
                    hint={data ? `${formatNumber(data.dns_blocked)} queries blocked` : undefined}
                />
                <StatCard
                    label="Active clients"
                    icon={<MonitorSmartphone aria-hidden />}
                    loading={loading}
                    value={formatNumber(data?.active_clients)}
                    hint={
                        <Link
                            to="/clients"
                            className="underline-offset-2 hover:text-foreground hover:underline"
                        >
                            View clients
                        </Link>
                    }
                />
                <StatCard
                    label="Engine"
                    icon={<Gauge aria-hidden />}
                    loading={engine.isPending}
                    tone={health === "unknown" ? "default" : health}
                    value={<span className="capitalize">{health === "unknown" ? "Unknown" : health}</span>}
                    hint={
                        engine.data
                            ? engine.data.last_heartbeat_at
                                ? `heartbeat ${formatRelative(engine.data.last_heartbeat_at)}`
                                : "no heartbeat yet"
                            : ENGINE_HEALTH_LABEL[health]
                    }
                />
            </section>

            <Card className="gap-4">
                <CardHeader>
                    <CardTitle>Queries over time</CardTitle>
                    <CardDescription>Allowed, rewritten (SafeSearch) and blocked DNS queries</CardDescription>
                </CardHeader>
                <CardContent>
                    <TrafficChart
                        series={data?.series}
                        bucketSeconds={data?.bucket_seconds ?? 3600}
                        loading={loading}
                    />
                </CardContent>
            </Card>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Top queried domains</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <BarList
                            label="Top queried domains"
                            items={data?.top_domains}
                            loading={loading}
                            barClassName="bg-chart-allowed/20"
                            renderKey={(key) => <DomainCell domain={key} />}
                        />
                    </CardContent>
                </Card>
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Top blocked domains</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <BarList
                            label="Top blocked domains"
                            items={data?.top_blocked_domains}
                            loading={loading}
                            barClassName="bg-chart-blocked/20"
                            emptyTitle="Nothing blocked in this range"
                            renderKey={(key) => <DomainCell domain={key} />}
                        />
                    </CardContent>
                </Card>
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Top clients</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <BarList
                            label="Top clients"
                            items={data?.top_clients}
                            loading={loading}
                            barClassName="bg-chart-2/20"
                            renderKey={(key) => (
                                <Link
                                    to={`/clients/${encodeURIComponent(key)}`}
                                    className="hover:text-primary hover:underline"
                                >
                                    <Mono>{key}</Mono>
                                </Link>
                            )}
                        />
                    </CardContent>
                </Card>
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Block reasons</CardTitle>
                        <CardDescription>DNS and proxy combined</CardDescription>
                    </CardHeader>
                    <CardContent>
                        <BarList
                            label="Block reasons"
                            items={data?.block_reasons}
                            loading={loading}
                            barClassName="bg-chart-blocked/15"
                            emptyTitle="Nothing blocked in this range"
                        />
                    </CardContent>
                </Card>
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Upstream latency</CardTitle>
                        <CardDescription>DNS answers from upstream resolvers</CardDescription>
                        <CardAction>
                            <Timer className="size-4 text-muted-foreground" aria-hidden />
                        </CardAction>
                    </CardHeader>
                    <CardContent>
                        {loading ? (
                            <Skeleton className="h-20" />
                        ) : (
                            <dl className="grid grid-cols-2 gap-4">
                                <div>
                                    <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                                        p50
                                    </dt>
                                    <dd className="tabular mt-1 text-2xl font-semibold">
                                        {formatMs(data?.upstream_latency_ms.p50)}
                                    </dd>
                                </div>
                                <div>
                                    <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                                        p95
                                    </dt>
                                    <dd className="tabular mt-1 text-2xl font-semibold">
                                        {formatMs(data?.upstream_latency_ms.p95)}
                                    </dd>
                                </div>
                                <div className="col-span-2">
                                    <dt className="sr-only">Samples</dt>
                                    <dd className="text-xs text-muted-foreground">
                                        {formatNumber(data?.upstream_latency_ms.samples ?? 0)} upstream
                                        answers sampled
                                    </dd>
                                </div>
                            </dl>
                        )}
                    </CardContent>
                </Card>
                <Card className="gap-3">
                    <CardHeader>
                        <CardTitle>Adaptive suggestions</CardTitle>
                        <CardDescription>Domains the analyzer thinks you may want to block</CardDescription>
                        <CardAction>
                            <Sparkles className="size-4 text-muted-foreground" aria-hidden />
                        </CardAction>
                    </CardHeader>
                    <CardContent className="flex items-end justify-between gap-4">
                        {suggestions.isPending ? (
                            <Skeleton className="h-10 w-16" />
                        ) : (
                            <p className="tabular text-3xl font-semibold" data-testid="pending-suggestions">
                                {formatNumber(suggestions.data ?? 0)}
                                <span className="ml-2 text-sm font-normal text-muted-foreground">
                                    pending
                                </span>
                            </p>
                        )}
                        <Link
                            to="/adaptive"
                            className="inline-flex items-center gap-1 text-sm font-medium text-primary underline-offset-2 hover:underline"
                        >
                            Review <ArrowRight className="size-4" aria-hidden />
                        </Link>
                    </CardContent>
                </Card>
            </div>
        </div>
    );
}
