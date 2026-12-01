import { lazy, Suspense } from "react";
import { Skeleton } from "@/components/ui/skeleton";
import type { SeriesPoint } from "@/lib/api/types";

// Recharts is ~100 KB gzip: load it after the page's first paint instead of blocking it.
const Impl = lazy(() => import("./traffic-chart-impl"));

export interface TrafficChartProps {
    series: SeriesPoint[] | undefined;
    bucketSeconds: number;
    loading?: boolean;
    height?: number;
}

export function TrafficChart(props: TrafficChartProps) {
    return (
        <Suspense fallback={<Skeleton style={{ height: props.height ?? 260 }} />}>
            <Impl {...props} />
        </Suspense>
    );
}
