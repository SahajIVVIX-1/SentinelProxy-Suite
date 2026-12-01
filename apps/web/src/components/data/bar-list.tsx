import type { ReactNode } from "react";
import { Skeleton } from "@/components/ui/skeleton";
import type { CountItem } from "@/lib/api/types";
import { formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";
import { EmptyState } from "./states";

/** Ranked list with proportional bars (lighter than a chart for top-N data, and fully accessible). */
export function BarList({
    items,
    loading,
    barClassName = "bg-chart-1/25",
    renderKey,
    emptyTitle = "No data in this range",
    label,
}: {
    items: CountItem[] | undefined;
    loading?: boolean;
    barClassName?: string;
    renderKey?: (key: string) => ReactNode;
    emptyTitle?: string;
    label: string;
}) {
    if (loading && !items) {
        return (
            <div className="space-y-2" aria-busy="true">
                {Array.from({ length: 6 }, (_, i) => (
                    <Skeleton key={i} className="h-7" />
                ))}
            </div>
        );
    }
    if (!items || items.length === 0) return <EmptyState title={emptyTitle} className="border-0 py-8" />;
    const max = Math.max(...items.map((i) => i.count), 1);
    const total = items.reduce((sum, i) => sum + i.count, 0);
    return (
        <ol className="space-y-1" aria-label={label}>
            {items.map((item) => (
                <li key={item.key} className="relative flex h-7 items-center gap-3 rounded px-2 text-sm">
                    <span
                        aria-hidden
                        className={cn("absolute inset-y-0 left-0 rounded", barClassName)}
                        style={{ width: `${Math.max(2, (item.count / max) * 100)}%` }}
                    />
                    <span className="relative min-w-0 flex-1 truncate">
                        {renderKey ? renderKey(item.key) : item.key}
                    </span>
                    <span className="tabular relative shrink-0 text-xs font-medium">
                        {formatNumber(item.count)}
                        <span className="sr-only"> of {total}</span>
                    </span>
                </li>
            ))}
        </ol>
    );
}
