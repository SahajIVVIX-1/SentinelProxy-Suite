import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import {
    type ChartConfig,
    ChartContainer,
    ChartLegend,
    ChartLegendContent,
    ChartTooltip,
    ChartTooltipContent,
} from "@/components/ui/chart";
import { Skeleton } from "@/components/ui/skeleton";
import type { SeriesPoint } from "@/lib/api/types";
import { formatBucket, formatDateTime, formatNumber } from "@/lib/format";
import { EmptyState } from "./states";

const config = {
    allowed: { label: "Allowed", color: "var(--chart-allowed)" },
    blocked: { label: "Blocked", color: "var(--chart-blocked)" },
    rewritten: { label: "Rewritten", color: "var(--chart-rewritten)" },
} satisfies ChartConfig;

export function toTrafficRows(series: SeriesPoint[]) {
    return series.map((p) => ({
        bucket: p.bucket,
        blocked: p.dns_blocked,
        rewritten: p.dns_rewritten ?? 0,
        allowed: Math.max(0, p.dns_total - p.dns_blocked - (p.dns_rewritten ?? 0)),
    }));
}

/** DNS queries over time, stacked allowed / blocked / rewritten. */
export default function TrafficChartImpl({
    series,
    bucketSeconds,
    loading,
    height = 260,
}: {
    series: SeriesPoint[] | undefined;
    bucketSeconds: number;
    loading?: boolean;
    height?: number;
}) {
    if (loading && !series) return <Skeleton style={{ height }} />;
    const rows = toTrafficRows(series ?? []);
    const total = rows.reduce((s, r) => s + r.allowed + r.blocked + r.rewritten, 0);
    if (total === 0) {
        return (
            <EmptyState
                title="No DNS queries in this range"
                description="Queries appear here as soon as the engine reports them."
                className="border-0"
            />
        );
    }
    return (
        <ChartContainer
            config={config}
            className="w-full"
            style={{ height }}
            aria-label={`DNS queries over time: ${formatNumber(total)} in total`}
        >
            <AreaChart data={rows} margin={{ left: 0, right: 8, top: 8 }}>
                <defs>
                    {(["allowed", "blocked", "rewritten"] as const).map((key) => (
                        <linearGradient key={key} id={`fill-${key}`} x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor={`var(--color-${key})`} stopOpacity={0.45} />
                            <stop offset="100%" stopColor={`var(--color-${key})`} stopOpacity={0.05} />
                        </linearGradient>
                    ))}
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="3 3" />
                <XAxis
                    dataKey="bucket"
                    tickLine={false}
                    axisLine={false}
                    minTickGap={28}
                    tickMargin={8}
                    tickFormatter={(value: string) => formatBucket(value, bucketSeconds)}
                />
                <YAxis
                    width={44}
                    tickLine={false}
                    axisLine={false}
                    allowDecimals={false}
                    tickFormatter={(v: number) => formatNumber(v)}
                />
                <ChartTooltip
                    cursor={{ strokeDasharray: "3 3" }}
                    content={
                        <ChartTooltipContent
                            indicator="dot"
                            labelFormatter={(_, payload) => formatDateTime(payload?.[0]?.payload?.bucket)}
                        />
                    }
                />
                <ChartLegend content={<ChartLegendContent />} />
                {(["allowed", "rewritten", "blocked"] as const).map((key) => (
                    <Area
                        key={key}
                        dataKey={key}
                        type="monotone"
                        stackId="dns"
                        stroke={`var(--color-${key})`}
                        strokeWidth={1.5}
                        fill={`url(#fill-${key})`}
                        isAnimationActive={false}
                    />
                ))}
            </AreaChart>
        </ChartContainer>
    );
}
