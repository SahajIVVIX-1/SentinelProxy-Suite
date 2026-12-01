import { ArrowDownRight, ArrowUpRight, Minus } from "lucide-react";
import type { ReactNode } from "react";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

export interface StatDelta {
    /** Relative change in percent (e.g. +12.5). */
    value: number;
    /** Whether an increase is good (green) or bad (red). Default: neutral coloring. */
    goodWhen?: "up" | "down";
    label?: string;
}

export function StatCard({
    label,
    value,
    hint,
    icon,
    delta,
    loading,
    tone,
    className,
}: {
    label: string;
    value: ReactNode;
    hint?: ReactNode;
    icon?: ReactNode;
    delta?: StatDelta | null;
    loading?: boolean;
    tone?: "default" | "allowed" | "blocked" | "warn" | "offline" | "online" | "drift";
    className?: string;
}) {
    return (
        <Card className={cn("gap-0 p-4", className)}>
            <div className="flex items-start justify-between gap-2">
                <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">{label}</p>
                {icon ? <span className="text-muted-foreground [&_svg]:size-4">{icon}</span> : null}
            </div>
            {loading ? (
                <Skeleton className="mt-3 h-8 w-24" />
            ) : (
                <p
                    className={cn(
                        "tabular mt-2 text-2xl font-semibold tracking-tight",
                        tone === "blocked" && "text-blocked",
                        tone === "allowed" && "text-allowed",
                        tone === "warn" && "text-warn",
                        tone === "online" && "text-online",
                        tone === "offline" && "text-offline",
                        tone === "drift" && "text-drift",
                    )}
                >
                    {value}
                </p>
            )}
            <div className="mt-1 flex min-h-5 items-center gap-2 text-xs text-muted-foreground">
                {delta && !loading ? <DeltaBadge delta={delta} /> : null}
                {hint ? <span className="truncate">{hint}</span> : null}
            </div>
        </Card>
    );
}

function DeltaBadge({ delta }: { delta: StatDelta }) {
    const flat = Math.abs(delta.value) < 0.05;
    const up = delta.value > 0;
    const good =
        flat || !delta.goodWhen
            ? null
            : (up && delta.goodWhen === "up") || (!up && delta.goodWhen === "down");
    const Icon = flat ? Minus : up ? ArrowUpRight : ArrowDownRight;
    return (
        <span
            className={cn(
                "tabular inline-flex items-center gap-0.5 font-medium",
                good === true && "text-allowed",
                good === false && "text-blocked",
            )}
            title={delta.label}
        >
            <Icon className="size-3.5" aria-hidden />
            {flat ? "0%" : `${up ? "+" : ""}${delta.value.toFixed(1)}%`}
            <span className="sr-only">{delta.label ?? "change"}</span>
        </span>
    );
}
